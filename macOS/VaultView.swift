import AppKit
import SwiftUI

private final class VaultSession: @unchecked Sendable {
    let phone = PhoneAuthorization()
    private var watchdog: RuntimeGuard?
    @MainActor var task: Task<Void, Never>?
    @MainActor var started = false
    @MainActor var transferring = false
    @MainActor private(set) var cancellation: String?
    @MainActor var cancelled: Bool { cancellation != nil }

    func guardPreview() throws {
        try phone.queue.sync {
            try Task.checkCancellation()
            guard phone.isValid, watchdog == nil else { throw PhoneError.order }
            watchdog = try RuntimeGuard(phone: phone)
            guard watchdog?.isActive == true else { throw PhoneError.order }
        }
    }

    var canDisplay: Bool {
        phone.queue.sync { phone.isValid && watchdog?.isActive == true }
    }

    @MainActor func revoke(_ reason: String) {
        guard !cancelled else { return }
        cancellation = reason
        task?.cancel()
        phone.queue.async { [self] in
            watchdog?.invalidate()
            phone.reset()
        }
    }

    func cleared() {
        phone.queue.async { [self] in
            watchdog?.finish()
            watchdog = nil
        }
    }
}

@MainActor final class VaultWarnings: ObservableObject {
    static let shared = VaultWarnings()
    @Published var pending: [String] = []
    fileprivate var transfers = 0
    var busy: Bool { transfers > 0 }

    func allowExit() -> Bool {
        if busy {
            let alert = NSAlert()
            alert.messageText = "正在核对文件交付结果"
            alert.informativeText = "已请求停止操作。请等待核对完成后再退出。"
            alert.runModal()
            return false
        }
        while let message = pending.first {
            let alert = NSAlert()
            alert.messageText = "请核对文件交付结果"
            alert.informativeText = message
            alert.addButton(withTitle: "返回应用")
            alert.addButton(withTitle: "已知晓")
            guard alert.runModal() == .alertSecondButtonReturn else { return false }
            pending.removeFirst()
        }
        return true
    }
}

@MainActor private struct VaultPreview: NSViewRepresentable {
    let label: NSTextField

    init(_ text: String) {
        label = NSTextField(wrappingLabelWithString: text)
        label.font = .monospacedSystemFont(ofSize: NSFont.systemFontSize, weight: .regular)
        label.isEditable = false
        label.isSelectable = false
        label.allowsEditingTextAttributes = false
        label.allowsExpansionToolTips = false
        label.lineBreakMode = .byCharWrapping
        label.maximumNumberOfLines = 0
    }

    func makeNSView(context: Context) -> NSTextField { label }
    func updateNSView(_ view: NSTextField, context: Context) {}

    func sizeThatFits(_ proposal: ProposedViewSize, nsView: NSTextField, context: Context) -> CGSize? {
        guard let width = proposal.width, width > 0 else { return nil }
        nsView.preferredMaxLayoutWidth = width
        return CGSize(width: width, height: nsView.intrinsicContentSize.height)
    }

    func clear() {
        label.isHidden = true
        label.stringValue = ""
        label.window?.displayIfNeeded()
    }
}

@MainActor private final class VaultController: ObservableObject {
    let store: MachineStore
    let epoch: UUID
    let pin: PhonePin
    private let requireNewWork: @Sendable () throws -> Void
    @Published var items: [VaultItem] = []
    @Published var selection: Set<Data> = []
    @Published var names: [Data: String] = [:]
    @Published var status = "每次操作均需手机单独批准。原文件名仅保存在手机上。"
    @Published private(set) var approvalCode: String?
    @Published private(set) var preview: VaultPreview?
    @Published private var session: VaultSession?
    @Published private var panel: NSOpenPanel?

    init(store: MachineStore, epoch: UUID, pin: PhonePin) {
        self.store = store
        self.epoch = epoch
        self.pin = pin
        let fingerprint = pin.fingerprint
        requireNewWork = {
            try Task.checkCancellation()
            try PhoneContinuationGroup.shared.requireNewWork(in: epoch, phone: fingerprint)
        }
    }

    var selected: [VaultItem] { items.filter { selection.contains($0.id) } }
    var busy: Bool { session != nil || panel != nil }

    private func canBegin() -> Bool {
        guard !busy else { return false }
        do {
            try requireNewWork()
            return true
        } catch {
            status = error.localizedDescription
            return false
        }
    }

    func refresh() {
        do {
            try requireNewWork()
            guard try store.phonePinData() == pin.stored else { throw PhoneError.pairing }
            let snapshot = try VaultDirectory.library(in: store.root).list()
            try requireNewWork()
            items = snapshot
            selection.formIntersection(items.map(\.id))
        } catch {
            items = []
            selection = []
            status += " 刷新失败：" + error.localizedDescription
        }
    }

    func stop(_ reason: String) {
        let current = session
        current?.revoke(reason)
        approvalCode = nil
        preview?.clear()
        preview = nil
        current?.cleared()
        let picker = panel
        panel = nil
        names = [:]
        selection = []
        if session?.transferring != true { session = nil }
        status = session == nil ? reason : "正在取消并核对交付结果…"
        picker?.cancel(nil)
    }

    func beginExport() {
        guard canBegin() else { return }
        names = Dictionary(uniqueKeysWithValues: selected.map { ($0.id, $0.shortID + ".bin") })
    }

    func choose(exporting: Bool) {
        guard canBegin() else { return }
        let files = selected
        let targets = names
        let picker = NSOpenPanel()
        picker.canChooseDirectories = exporting
        picker.canChooseFiles = !exporting
        picker.canCreateDirectories = false
        picker.allowsMultipleSelection = false
        picker.resolvesAliases = false
        picker.message = exporting ? "选择本人控制的本地 APFS 文件夹，请勿选择同步目录。批准后在同目录匿名暂存明文，逐项发布，不覆盖已有文件。" : "选择要保护的文件。原件会保留在原位置。"
        picker.prompt = exporting ? "选择并申请导出" : "申请保护"
        panel = picker
        picker.begin { [weak self, weak picker] response in
            guard let self, let picker, self.panel === picker else { return }
            self.panel = nil
            self.names = [:]
            guard response == .OK, let url = picker.url else { self.status = "已取消，未发起授权。"; return }
            do {
                try self.requireNewWork()
                self.start(exporting ? .export(files, url, targets) : .protect(try VaultDirectory.Selection(url)))
            } catch {
                self.status = error.localizedDescription
            }
        }
    }

    func start(_ intent: VaultIntent) {
        guard canBegin() else { return }
        let group = PhoneContinuationGroup.shared
        let pending: PhoneContinuationGroup.PresenceIntent?
        if case .protect = intent {
            do { pending = try group.beginIntent(in: epoch, phone: pin.fingerprint) }
            catch { status = error.localizedDescription; return }
        } else {
            pending = nil
        }
        let session = VaultSession()
        self.session = session
        status = pending == nil ? "正在核对文件和目标…" : "正在验证安全机，尚未读取文件…"
        session.task = Task.detached(priority: .userInitiated) { [weak self, store, requireNewWork, pin] in
            do {
                if let pending { try await group.waitForNormalPresence(pending) }
                try requireNewWork()
                guard try store.phonePinData() == pin.stored else { throw PhoneError.pairing }
                let transfer = try VaultTransfer(root: store.root, intent: intent) {
                    try requireNewWork()
                    if let pending { try group.requireFresh(pending) }
                }
                try requireNewWork()
                await self?.authorize(session, pin, transfer)
            } catch {
                await self?.reject(session, error.localizedDescription)
            }
        }
    }

    private func reject(_ current: VaultSession, _ reason: String) {
        guard session === current, !current.cancelled else { return }
        stop(reason)
    }

    private func authorize(_ current: VaultSession, _ pin: PhonePin, _ transfer: VaultTransfer) {
        guard session === current, !current.cancelled else { return }
        do { try requireNewWork() }
        catch { return reject(current, error.localizedDescription) }
        status = "正在连接手机…"
        current.phone.connect(pin: pin, workspace: transfer.workspace, permission: transfer.permission,
                              manifest: transfer.approval, requiring: epoch, prompt: { [weak self, weak current] code in
            guard let self, let current, self.session === current, !current.started, !current.cancelled else { return }
            self.approvalCode = code
            self.status = "请在手机核对操作和完整清单，再决定是否批准。"
        }, approved: { [weak self, weak current] in
            guard let self, let current, self.session === current, !current.cancelled else { return }
            guard !current.started else { self.stop("重复授权，已中止。"); return }
            self.approvalCode = nil
            current.started = true
            do {
                try self.requireNewWork()
                let link = try current.phone.diskLink(for: transfer.workspace)
                self.execute(current, transfer, link)
            } catch { self.reject(current, error.localizedDescription) }
        }, rejected: { [weak self, weak current] reason in
            if let current { self?.reject(current, reason) }
        })
    }

    private func execute(_ current: VaultSession, _ transfer: VaultTransfer, _ link: PhoneBlockLink) {
        status = "正在交付，请保持手机解锁并停留在审批页。"
        current.transferring = true
        VaultWarnings.shared.transfers += 1
        current.task = Task.detached(priority: .userInitiated) { [self] in
            var completed: [String] = []
            let result = Result {
                try requireNewWork()
                if transfer.permission == .previewFile { try current.guardPreview() }
                return try transfer.run(link: link, completed: &completed, requireNewWork: requireNewWork)
            }
            await finish(current, transfer.permission, link, result, completed)
        }
    }

    private func finish(_ current: VaultSession, _ permission: PhonePermission, _ link: PhoneBlockLink,
                        _ result: Result<String?, Error>, _ completed: [String]) {
        defer { VaultWarnings.shared.transfers -= 1 }
        guard session === current else { return }
        current.transferring = false
        current.task = nil
        let delivered = completed.joined(separator: "、")
        do {
            let text = try result.get()
            try link.check()
            guard !current.cancelled else { throw CancellationError() }
            if let text {
                try requireNewWork()
                let display = VaultPreview(text)
                guard current.canDisplay, link.live else { display.clear(); throw PhoneError.order }
                preview = display
                status = "仅在持续授权时预览。结束预览后，导出需另行批准。"
                return
            }
            stop(permission == .protectFile ? "已保护 \(delivered)，原件未删除。" : "已导出 \(completed.count) 项：\(delivered)。副本不再受保护。")
        } catch {
            let report = VaultInterruption(error, cancellation: current.cancellation, permission: permission, completed: completed)
            stop(report.message)
            if report.needsAcknowledgement { VaultWarnings.shared.pending.append(report.message) }
        }
        refresh()
    }
}

@MainActor struct VaultView: View {
    @Environment(\.dismiss) private var dismiss
    @StateObject private var model: VaultController
    @ObservedObject private var warnings = VaultWarnings.shared

    init(store: MachineStore, epoch: UUID, pin: PhonePin) {
        _model = StateObject(wrappedValue: VaultController(store: store, epoch: epoch, pin: pin))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Label("文件保护库", systemImage: "lock.doc").font(.title2.weight(.semibold))
                Spacer()
                Button("关闭") { model.stop("已关闭。"); dismiss() }.keyboardShortcut(.cancelAction)
            }
            Text("独立于系统盘 · 每个文件为不可变版本 1 · 1 字节至 1 MiB · 每批最多导出 4 个")
                .font(.callout).foregroundStyle(.secondary)
            if let preview = model.preview {
                ScrollView {
                    preview.allowsHitTesting(false).privacySensitive()
                        .frame(maxWidth: .infinity, alignment: .leading).padding()
                }.background(.background, in: RoundedRectangle(cornerRadius: 8))
            } else if !model.names.isEmpty {
                exportForm
            } else {
                fileList
            }
            HStack {
                if let code = model.approvalCode {
                    VerificationCode(code: code)
                } else if model.busy && model.preview == nil {
                    ProgressView().controlSize(.small)
                }
                Text(verbatim: model.busy ? model.status : warnings.pending.first ?? model.status)
                    .font(.callout).fixedSize(horizontal: false, vertical: true).privacySensitive()
                Spacer()
                if model.busy {
                    Button(model.preview == nil ? "取消操作" : "结束预览") { model.stop("本次操作已结束。") }
                } else if !warnings.pending.isEmpty {
                    Button("已知晓") { warnings.pending.removeFirst() }
                }
            }.frame(minHeight: 38)
            Divider()
            Label("仅限测试数据。强制退出后请核对目标；已导出的明文副本不可撤回。", systemImage: "exclamationmark.triangle.fill")
                .foregroundStyle(.orange).font(.callout)
        }
        .padding(22).frame(width: 640, height: 480)
        .onAppear { model.refresh() }
        .onDisappear { model.stop("已关闭。") }
        .onReceive(NotificationCenter.default.publisher(for: Notification.Name("GrapheneAnchor.lock"))) { _ in
            model.stop("已锁定并清空预览，使用文件须重新申请。")
        }
    }

    private var fileList: some View {
        VStack(alignment: .leading) {
            List(selection: $model.selection) {
                ForEach(model.items) { item in
                    HStack {
                        Image(systemName: "doc.badge.lock").foregroundStyle(.secondary)
                        Text(verbatim: item.name).font(.body.monospaced())
                        Spacer()
                        Text("\(item.size) 字节").foregroundStyle(.secondary).monospacedDigit()
                    }.tag(item.id).padding(.vertical, 3)
                }
            }
            .overlay {
                if model.items.isEmpty {
                    ContentUnavailableView("尚无受保护文件", systemImage: "lock.doc", description: Text("导入后按随机 ID 列出，原件仍在原位置。"))
                }
            }
            HStack {
                Button("导入文件…") { model.choose(exporting: false) }
                Spacer()
                Button("预览文本（≤64 KiB）") {
                    if let item = model.selected.first { model.start(.preview(item)) }
                }.disabled(model.selected.count != 1 || (model.selected.first?.size ?? 0) > VaultItem.previewLimit)
                Button("明文导出 \(model.selected.count) 项…", action: model.beginExport)
                    .disabled(!(1...VaultItem.batchLimit).contains(model.selected.count))
            }
        }.disabled(model.busy || !warnings.pending.isEmpty)
    }

    private var exportForm: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("指定每份明文副本的新文件名，再选择共同的目标文件夹。").font(.headline)
            ForEach(model.selected) { item in
                HStack {
                    Text(verbatim: item.shortID).font(.body.monospaced())
                    TextField("导出文件名", text: Binding(get: { model.names[item.id] ?? "" }, set: { model.names[item.id] = $0 }))
                        .disableAutocorrection(true)
                }
            }
            Spacer()
            HStack {
                Button("返回") { model.names = [:] }
                Spacer()
                Button("选取文件夹并申请导出…") { model.choose(exporting: true) }
                    .disabled(!model.names.values.allSatisfy(VaultDirectory.validName))
            }
        }.disabled(model.busy || !warnings.pending.isEmpty)
    }
}

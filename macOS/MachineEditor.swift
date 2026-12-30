import AppKit
import SwiftUI
import UniformTypeIdentifiers

struct InstallationDraft {
    let settings: MachineSettings
    let image: URL
    let phoneFingerprint: Data

    init(settings: MachineSettings, image: URL, phoneFingerprint: Data) {
        self.settings = MachineSettings(name: settings.name, sharedNetwork: settings.sharedNetwork,
                                        timeZoneID: settings.timeZoneID, clock: settings.clock, networkTime: settings.networkTime,
                                        freezePolicy: settings.freezePolicy)
        self.image = image
        self.phoneFingerprint = phoneFingerprint
    }
}

struct MachineEditorTarget: Identifiable {
    let id = UUID()
    let record: MachineRecord?
    var retry: InstallationDraft?

    var creating: Bool { record == nil }
}

struct VerificationCode: View {
    let code: String

    var body: some View {
        VStack(spacing: 6) {
            Text(verbatim: code)
                .font(.system(size: 28, weight: .medium, design: .monospaced))
                .foregroundStyle(Color.primary)
                .fixedSize()
                .privacySensitive()
                .accessibilityLabel("核对码")
                .accessibilityValue(Text(verbatim: code).speechSpellsOutCharacters())
            Text("请核对全部 8 位。任一位不一致，请拒绝请求。")
                .font(.callout).multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true)
        }
    }
}

extension FreezePolicy {
    var title: String {
        switch self {
        case .stop: return "立即停机，丢弃未保存的进度"
        case .snapshot: return "尝试保存加密快照后停机"
        }
    }
}

struct FreezePolicyNotice: View {
    let policy: FreezePolicy

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            switch policy {
            case .stop:
                Text("隔离后强制停机，相当于断电。未保存的进度会丢失，系统盘保留，但正在写入的数据可能损坏。下次须由原安全机批准后冷启动。")
            case .snapshot:
                Text("先隔离，再尝试保存。磁盘异常、Mac 休眠、保存失败或超时将丢弃进度并强制停机。")
                Text("快照仅限本次会话，退出即丢弃。恢复须原安全机重新批准。启动前需额外预留约 10 GiB 内存。")
                Text("快照由本机密钥加密，暂存在专用内存盘，不能防范已被控制的 Mac。")
                    .foregroundStyle(.secondary)
            }
            Text("P0 仅限可丢弃的测试数据。关机不能证明内存已擦除。")
                .foregroundStyle(.secondary)
        }
        .font(.callout)
        .fixedSize(horizontal: false, vertical: true)
    }
}

struct PhoneDiskInfo: View {
    let volumeID: Data?
    var restoringSnapshot = false

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            if restoringSnapshot {
                Label("已保存加密快照，退出应用即丢弃", systemImage: "lock.fill")
                Text("恢复前须由原安全机重新批准读写整个系统盘，并验证原卷已接通。")
                    .font(.callout).fixedSize(horizontal: false, vertical: true)
            } else {
                Label("系统盘仅由 Android 手机按块解密（实验）", systemImage: "lock.fill")
                Text("创建、启动和恢复时，需在手机上批准访问整个系统盘。运行期间手机须保持在线。无法用密码恢复数据。")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            if let volumeID {
                Text("卷 ID 前 16 位（供审批时核对）").font(.callout)
                Text(volumeID.prefix(8).map { String(format: "%02X", $0) }.joined())
                    .font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

struct PhoneDiskApproval: View {
    @ObservedObject var desktop: Desktop
    let code: String

    var body: some View {
        if code.isEmpty {
            ProgressView("正在连接 Android…")
        } else {
            VerificationCode(code: code)
            Text("还请核对卷 ID。本次授权允许读写整个系统盘。")
                .multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true)
        }
        Button("取消请求") { desktop.disconnect(silent: false) }.keyboardShortcut(.cancelAction)
    }
}

struct MachineEditor: View {
    @ObservedObject var desktop: Desktop
    let target: MachineEditorTarget
    @State private var draft: MachineSettings
    @State private var image = ImageChoice.automatic
    @State private var issue: String?
    @FocusState private var editingName: Bool

    init(desktop: Desktop, target: MachineEditorTarget) {
        self.desktop = desktop
        self.target = target
        var initial = target.record?.settings ?? MachineSettings()
        if let retry = target.retry {
            initial = retry.settings
            _image = State(initialValue: .local(retry.image, retry.image.lastPathComponent))
        } else if target.creating {
            let base = initial.name
            var number = 2
            while desktop.records.contains(where: { $0.settings.name.caseInsensitiveCompare(initial.name) == .orderedSame }) {
                initial.name = "\(base) \(number)"
                number += 1
            }
        }
        _draft = State(initialValue: initial)
    }

    private var disabled: Bool {
        desktop.editorSubmission != nil || draft.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ||
        (target.creating && image == .automatic)
    }

    private var submitTitle: String {
        guard target.creating else { return "保存" }
        return image == .download ? "下载并申请创建" : "请求手机授权并创建"
    }

    private var installationNotice: some View {
        Text("安装时手机须保持在线，默认请解锁并将授权页留在前台。只有在手机解锁时手动开启限时后台验证（最长 20 分钟），锁屏后才能继续已批准的安装，锁屏期间不能续时。验证到期、断连或未开启时锁屏，安装会中止，需重新申请并从头安装。")
            .font(.callout).fixedSize(horizontal: false, vertical: true)
    }

    var body: some View {
        content.task(id: image) {
            guard target.creating, image == .automatic else { return }
            do {
                try desktop.requireNewWork()
                let local = try await RestoreImages.findLocal()
                guard !Task.isCancelled, image == .automatic else { return }
                try desktop.requireNewWork()
                image = local
            } catch {
                guard !Task.isCancelled, image == .automatic else { return }
                image = .download
                issue = error.localizedDescription
            }
        }
        .onDisappear {
            if desktop.editor == nil || desktop.editor?.id == target.id { desktop.editorSubmission?.cancel() }
        }
    }

    @ViewBuilder private var content: some View {
        if let record = target.record, !record.isPhoneDisk || record.problem != nil {
            VStack(spacing: 18) {
                Text(record.problem ?? "旧版工作区只能在访达中显示或永久删除。")
                Button("关闭") { desktop.editor = nil }.keyboardShortcut(.cancelAction)
            }
            .padding(36).frame(width: 460)
        } else if let installation = desktop.installation {
            VStack(spacing: 18) {
                Image(systemName: "desktopcomputer").font(.system(size: 40)).foregroundStyle(Color.accentColor)
                switch installation {
                case .downloading(let progress):
                    Text("正在从 Apple 下载 macOS").font(.title2.bold())
                    Text(draft.name).lineLimit(1)
                    ProgressView(value: progress).progressViewStyle(.linear).accessibilityLabel("下载进度")
                    Text(progress.map { "\(Int($0 * 100))% · 下载完成后请求手机授权" } ?? "正在准备下载…")
                        .monospacedDigit().foregroundStyle(.secondary)
                    Button("取消下载") { desktop.editorSubmission?.cancel() }.keyboardShortcut(.cancelAction)
                case .approving(let code, let label):
                    Text("请在 Android 上批准创建工作区").font(.title2.bold())
                    Text(draft.name).lineLimit(1)
                    Text("新建卷 ID \(label)").monospaced()
                    installationNotice
                    PhoneDiskApproval(desktop: desktop, code: code)
                case .installing(let progress):
                    Text("正在安装 macOS").font(.title2.bold())
                    Text(draft.name).lineLimit(1)
                    ProgressView(value: progress).accessibilityLabel("安装进度")
                    Text("\(Int(progress * 100))%").monospacedDigit().foregroundStyle(.secondary)
                    installationNotice
                }
            }
            .padding(36).frame(width: 460)
        } else {
            VStack(spacing: 0) {
                Text(target.creating ? "新建工作区" : "重命名与设置")
                    .font(.title2.bold())
                    .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 22).padding(.vertical, 16)
                Divider()
                Form {
                    Section {
                        TextField("名称", text: $draft.name).focused($editingName)
                        if target.creating { imageChoice }
                    } footer: {
                        if target.creating {
                            if target.retry != nil {
                                Text("已填入上次的设置。本次将新建卷并从头安装，需在手机上重新核对并批准。")
                                    .foregroundStyle(.primary)
                            }
                            if image == .download {
                                Text("将下载并缓存适用于本机的 macOS 镜像（数十 GB），以后新建时可复用。")
                            }
                            Text("4 核 · 8 GiB 内存 · 64 GiB 系统盘。安装完成后再设置客机登录密码。")
                        }
                    }
                    Section {
                        Picker("冻结时", selection: Binding(
                            get: { draft.effectiveFreezePolicy },
                            set: { draft.freezePolicy = $0 }
                        )) {
                            ForEach(FreezePolicy.allCases, id: \.self) { policy in
                                Text(policy.title)
                            }
                        }
                        .pickerStyle(.radioGroup)
                    } footer: {
                        FreezePolicyNotice(policy: draft.effectiveFreezePolicy)
                    }
                    Section {
                        Picker("网络", selection: $draft.sharedNetwork) {
                            Text("共享本机网络 (NAT)").tag(true)
                            Text("离线（不配置网卡）").tag(false)
                        }
                        ZonePicker(selection: $draft.timeZoneID)
                        Picker("时钟格式", selection: $draft.clock) {
                            Text("跟随本机").tag(ClockStyle.system)
                            Text("12 小时制").tag(ClockStyle.twelve)
                            Text("24 小时制").tag(ClockStyle.twentyFour)
                        }
                        LabeledContent("控制端预览") {
                            Text(draft.zone.identifier).foregroundStyle(.secondary)
                            WorkspaceClock(settings: draft)
                        }
                        Picker("客机自动校时", selection: $draft.networkTime) {
                            Text("保留原设置").tag(nil as Bool?)
                            Text("开启（需要网络）").tag(true as Bool?)
                            Text("关闭").tag(false as Bool?)
                        }
                    } footer: {
                        Text("控制端使用本机当前时间。客机时间设置须在启动时附带设置工具，登录后确认应用。")
                    }
                    Section {
                        PhoneDiskInfo(volumeID: draft.phoneVolumeID)
                        if target.creating { installationNotice }
                    }
                }
                .formStyle(.grouped)
                .disabled(desktop.editorSubmission != nil)
                Divider()
                HStack {
                    if !target.creating, desktop.editorSubmission != nil {
                        ProgressView("正在验证安全机…").controlSize(.small)
                    } else if let issue {
                        Text(issue).font(.callout).foregroundStyle(.red).lineLimit(3).help(issue)
                    } else {
                        Label("仅限测试数据 · 宿主机可能读取明文", systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.orange).font(.callout)
                    }
                    Spacer()
                    Button("取消") {
                        desktop.editorSubmission?.cancel()
                        desktop.editor = nil
                    }.keyboardShortcut(.cancelAction).disabled(target.creating && desktop.editorSubmission != nil)
                    Button(submitTitle, action: submit)
                        .keyboardShortcut(.defaultAction).disabled(disabled)
                }
                .padding(16)
            }
            .frame(width: 544, height: 580)
            .onAppear { editingName = true }
        }
    }

    private var imageChoice: some View {
        LabeledContent("安装来源") {
            switch image {
            case .automatic:
                ProgressView().controlSize(.small)
                Text("正在查找本机镜像…").foregroundStyle(.secondary)
            case .local(let source, let title):
                Label(title, systemImage: "internaldrive")
                    .lineLimit(1).truncationMode(.middle).help(source.path)
            case .download:
                Label("从 Apple 下载", systemImage: "icloud.and.arrow.down")
            }
            Menu("更改") {
                Button("自动查找本机镜像") { issue = nil; image = .automatic }
                Button("从 Apple 下载") { issue = nil; image = .download }
                Button("选择本地镜像…", action: chooseImage)
            }
            .fixedSize()
        }
    }

    private func chooseImage() {
        do { try desktop.requireNewWork() }
        catch { issue = error.localizedDescription; return }
        let picker = NSOpenPanel()
        picker.title = "选择 macOS 恢复镜像"
        picker.canChooseDirectories = false
        picker.allowsMultipleSelection = false
        picker.allowedContentTypes = [UTType(filenameExtension: "ipsw") ?? .data]
        picker.directoryURL = .downloadsDirectory
        if picker.runModal() == .OK, let url = picker.url {
            do { try desktop.requireNewWork() }
            catch { issue = error.localizedDescription; return }
            issue = nil
            image = .local(url, url.lastPathComponent)
        }
    }

    private func submit() {
        guard !disabled else { return }
        let intent: PhoneContinuationGroup.PresenceIntent?
        do {
            if target.creating {
                try desktop.requireNewWork()
                intent = nil
            } else {
                intent = try desktop.beginLocalChange()
            }
        }
        catch { issue = error.localizedDescription; return }
        let source = image
        let settings = draft
        issue = nil
        desktop.editorSubmission = Task {
            defer { desktop.editorSubmission = nil }
            do {
                try await desktop.save(settings, target: target, source: source, intent: intent)
            } catch {
                guard desktop.editor?.id == target.id else { return }
                issue = Task.isCancelled || error is CancellationError ? nil : error.localizedDescription
                if target.creating, source == .download { image = .automatic }
            }
        }
    }
}

private struct ZonePicker: View {
    @Binding var selection: String?
    @State private var choosing = false
    @State private var search = ""

    private static let zones: [(id: String, title: String)] = {
        let city = DateFormatter()
        city.locale = Locale(identifier: "zh_CN")
        city.dateFormat = "VVV"
        let now = Date()
        return TimeZone.knownTimeZoneIdentifiers.map { identifier in
            city.timeZone = TimeZone(identifier: identifier)
            return (identifier, city.string(from: now))
        }
    }()

    var body: some View {
        LabeledContent("时区") {
            Button(selection ?? "跟随本机") { search = ""; choosing = true }
                .popover(isPresented: $choosing, arrowEdge: .bottom) {
                    VStack(alignment: .leading, spacing: 8) {
                        TextField("搜索时区，例如 Shanghai、纽约或 UTC", text: $search)
                            .textFieldStyle(.roundedBorder)
                        List {
                            row(nil, title: "跟随本机 · \(TimeZone.autoupdatingCurrent.identifier)")
                            row("UTC", title: "UTC · 协调世界时")
                            ForEach(Self.zones.filter { zone in
                                search.isEmpty || zone.title.contains(search) ||
                                zone.id.localizedCaseInsensitiveContains(search.replacingOccurrences(of: " ", with: "_"))
                            }, id: \.id) { zone in
                                row(zone.id, title: "\(zone.id) · \(zone.title)")
                            }
                        }
                        .listStyle(.plain)
                    }
                    .padding(12).frame(width: 380, height: 300)
                }
        }
    }

    private func row(_ id: String?, title: String) -> some View {
        Button {
            selection = id
            choosing = false
        } label: {
            HStack {
                Text(title)
                Spacer()
                if selection == id { Image(systemName: "checkmark").foregroundStyle(Color.accentColor) }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

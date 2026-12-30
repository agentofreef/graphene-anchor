import AppKit
import SwiftUI
import Virtualization

private struct Screen: NSViewRepresentable {
    let display: VZVirtualMachineView
    func makeNSView(context: Context) -> VZVirtualMachineView { display }
    func updateNSView(_ view: VZVirtualMachineView, context: Context) {}
}

private struct Panel: View {
    @ObservedObject var desktop: Desktop

    var body: some View {
        Group {
            if desktop.hasPendingCleanup {
                VStack(spacing: 18) { status }
                    .multilineTextAlignment(.center).padding(32)
            } else if desktop.needsBinding {
                PhonePairingView(desktop: desktop, store: desktop.store)
            } else if desktop.inLibrary {
                Manager(desktop: desktop)
            } else {
                session
            }
        }
        .sheet(item: $desktop.tool) { tool in
            VaultView(store: desktop.store, epoch: tool.id, pin: tool.pin)
        }
    }

    private var session: some View {
        VStack(spacing: 0) {
            HStack(spacing: 14) {
                Label(desktop.selected?.settings.name ?? "自动测量 · 测试副本", systemImage: "desktopcomputer")
                    .font(.headline).lineLimit(1)
                Text(desktop.probing ? "模拟测量 · 仅限测试数据" : "手机加密盘 · 仅限测试数据")
                    .foregroundStyle(.orange)
                Spacer()
                if let record = desktop.selected {
                    WorkspaceClock(settings: record.settings)
                }
                if case .running = desktop.state {
                    Label(desktop.probing ? "模拟测量" : "Android 持续验证中", systemImage: "checkmark.circle.fill")
                        .foregroundStyle(.green)
                }
                if !desktop.probing {
                    if case .running = desktop.state {
                        Button("保护库", action: desktop.openVault)
                    }
                    Button(desktop.disconnectTitle) { desktop.disconnect(silent: false) }
                        .disabled(!desktop.canDisconnect)
                }
            }
            .padding(.horizontal, 20).frame(height: 50)
            Divider()
            if desktop.hasTimeMedia, case .running = desktop.state {
                Label("在虚拟机中打开「访达 → AnchorTime → 应用时间设置.command」，核对后确认。", systemImage: "clock")
                    .font(.callout).foregroundStyle(.secondary).padding(6)
            }
            if case .running = desktop.state, let error = desktop.networkError {
                Label("本机网络共享中断：\(error)  若恢复后仍离线，请在客机内正常关机，再重新申请启动。", systemImage: "network.slash")
                    .foregroundStyle(.orange).padding(8)
            }
            ZStack {
                Screen(display: desktop.display)
                if case .running = desktop.state {
                    EmptyView()
                } else {
                    Rectangle().fill(.background)
                    GeometryReader { bounds in
                        ScrollView {
                            VStack(spacing: 16) {
                                Image(systemName: "lock.desktopcomputer").font(.system(size: 36)).foregroundStyle(.secondary)
                                status
                            }
                            .multilineTextAlignment(.center).padding(24)
                            .frame(maxWidth: .infinity, minHeight: bounds.size.height)
                        }
                    }
                }
            }
        }
        .frame(minWidth: 720, minHeight: 460)
    }

    @ViewBuilder private var status: some View {
        switch desktop.state {
        case .locked:
            Text("工作区已锁定").font(.title.bold())
        case .activating:
            if let code = desktop.approvalCode {
                if code.isEmpty {
                    ProgressView("正在验证 Android 测试端…")
                } else {
                    Text("在 Android 上确认本次系统盘读写").font(.title2.bold())
                    if let label = desktop.selected?.settings.volumeLabel {
                        Text("卷 ID \(label)").monospaced()
                    }
                    VerificationCode(code: code)
                }
            } else {
                ProgressView("正在启动或恢复 macOS…")
            }
        case .freezing:
            ProgressView("正在隔离工作区，等待虚拟机暂停…")
        case .saving(let report):
            ProgressView("虚拟机已暂停，正在保存加密快照…")
            Text(report.summary).monospacedDigit()
            Text("暂存于本机内存盘。保存失败将立即停机，未保存的进度会丢失。")
                .font(.callout).foregroundStyle(.secondary)
        case .stopping:
            ProgressView("正在停止虚拟机，等待关机确认…")
        case .overdue:
            Text("未能按时确认冻结。保持隔离，守护进程将强制结束未响应的控制端。").foregroundStyle(.red)
        case .paused(let report):
            Text(report.saveDuration == nil ? "虚拟机已冻结" : "虚拟机已停止，快照已保存").font(.title.bold())
            if let elapsed = report.saveDuration, let stopped = report.stoppedAfter, let bytes = report.snapshotBytes {
                let timing = String(format: "加密保存 %.2f 秒 · 从检测到停机 %.2f 秒", elapsed / .seconds(1), stopped / .seconds(1))
                Text("快照 \(MachineStorage.format(bytes)) · \(timing)")
                    .font(.headline).monospacedDigit().fixedSize(horizontal: false, vertical: true)
            }
            Text(report.summary).monospacedDigit()
            if !report.withinBudget { Text("冻结超过 10 秒，需排查故障").foregroundStyle(.red) }
            if report.needsOptimization { Text("冻结超过 500 ms，待优化").foregroundStyle(.orange) }
            if let reason = desktop.stopReason { Text(reason).foregroundStyle(.red) }
            if let record = desktop.selected {
                if record.isEncrypted {
                    Text("快照仅限本次会话，由本机密钥保护。退出应用即丢弃，停机不保证内存已擦除。")
                        .foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
                }
                TimelineView(.periodic(from: .now, by: 1)) { _ in
                    if let issue = desktop.resumeIssue {
                        if desktop.stopReason != issue.rawValue { Text(issue.rawValue).foregroundStyle(.red) }
                    } else if !desktop.hasBinding {
                        if desktop.verifyingBinding {
                            ProgressView("正在核验安全机…")
                        } else {
                            if let issue = desktop.bindingIssue { Text(issue).foregroundStyle(.secondary) }
                            Button("重新验证原安全机", action: desktop.verifyBinding)
                        }
                    } else {
                        LaunchControls(desktop: desktop, record: record, resuming: true)
                            .frame(maxWidth: 380).id(desktop.inputID)
                    }
                }
                if record.isEncrypted {
                    Button("丢弃快照并关闭工作区…", role: .destructive, action: desktop.confirmPowerOff)
                }
            }
        case .securing:
            ProgressView("正在关闭系统盘并清理临时内存卷…")
        case .detachFailed(let reason):
            Text("未能清理临时内存卷").font(.title.bold()).foregroundStyle(.red)
            Text(reason)
            Button("重试卸载", action: desktop.closeDisk)
        case .stopped:
            Text("测试机已关机，环境已保留。")
        case .failed(let reason):
            Text("无法确认工作区状态").font(.title.bold()).foregroundStyle(.red)
            Text(reason)
            Text("未收到安全回执，不应当作已冻结。关闭窗口可选择强制退出。")
        case .running:
            EmptyView()
        }
    }
}

enum InstallationPhase {
    case downloading(Double?)
    case approving(String, String)
    case installing(Double)
}

struct DesktopTool: Identifiable {
    let id: UUID
    let pin: PhonePin
}

@main @MainActor
final class Desktop: NSObject, NSApplicationDelegate, NSWindowDelegate, ObservableObject, NSMenuItemValidation {
    @Published private(set) var state = LabState.locked
    @Published private(set) var networkError: String?
    @Published private(set) var stopReason: String?
    @Published private(set) var approvalCode: String?
    @Published private(set) var records: [MachineRecord] = []
    @Published private(set) var hasUnidentifiedWorkspaces = false
    @Published private(set) var selection: URL?
    @Published private(set) var inputID = UUID()
    @Published private(set) var storage: [URL: MachineStorage]?
    @Published private(set) var installation: InstallationPhase?
    @Published private var interruptedInstallation: InstallationDraft?
    @Published var editorSubmission: Task<Void, Never>?
    @Published var editor: MachineEditorTarget?
    @Published var removal: MachineRecord?
    @Published var tool: DesktopTool?
    @Published private(set) var bindingIssue: String?
    @Published private(set) var verifyingBinding = false
    @Published private var matched: PhonePin?
    private let presence = PhoneAuthorization()
    private var bindingID = UUID()
    let display = VZVirtualMachineView()
    let preferQuickSetup: Bool
    fileprivate let store: MachineStore
    private var window: NSWindow!
    private var workspace: Workspace?
    private var phone = PhoneAuthorization()
    private var requestID: UUID?
    private var disk: PhoneDisk?
    private var sessionSnapshot: SessionSnapshot?
    private var pendingCleanup: PlatformCleanupFailure?
    fileprivate var hasPendingCleanup: Bool { pendingCleanup != nil }
    private var unlocking: Task<Void, Never>?
    private var quitAfterClosing = false
    private var timeMedia: GuestTimeMedia?
    private var sessionID = UUID()
    private var probe: Probe?
    private var probeArguments: [String]?
    var hasTimeMedia: Bool { timeMedia != nil }
    var probing: Bool { probe != nil }
    var resumeIssue: PhoneStorage.ResumeIssue? {
        guard case .paused = state, !probing else { return nil }
        return disk?.resumeIssue
    }
    var selected: MachineRecord? { records.first { $0.id == selection } }
    var hasBinding: Bool {
        guard let matched, presence.queue.sync(execute: { presence.isValid }) else { return false }
        return (try? store.phonePinData()) == matched.stored
    }
    var needsBinding: Bool {
        if case .locked = state { return !probing && !hasBinding }
        return false
    }
    var canPair: Bool {
        needsBinding && !verifyingBinding && !hasPendingCleanup && installation == nil &&
            requestID == nil && unlocking == nil && workspace == nil && disk == nil
    }
    var inLibrary: Bool {
        if case .locked = state { return !probing && !hasPendingCleanup && hasBinding }
        return false
    }

    private var canLockLibrary: Bool {
        inLibrary && workspace == nil && disk == nil && unlocking == nil && installation == nil && editor == nil && removal == nil && tool == nil
    }

    func requireNewWork() throws {
        guard let matched, hasBinding, let epoch = PhonePower.shared.currentEpoch else { throw PhoneError.order }
        try PhoneContinuationGroup.shared.requireNewWork(in: epoch, phone: matched.fingerprint)
    }

    func beginLocalChange() throws -> PhoneContinuationGroup.PresenceIntent {
        guard let matched, hasBinding, let epoch = PhonePower.shared.currentEpoch else { throw PhoneError.order }
        return try PhoneContinuationGroup.shared.beginIntent(in: epoch, phone: matched.fingerprint)
    }

    private var canManage: Bool {
        canLockLibrary && (try? requireNewWork()) != nil
    }

    private func requestNewWork() -> Bool {
        do {
            try requireNewWork()
            return true
        } catch {
            if let window { NSAlert(error: error).beginSheetModal(for: window) }
            return false
        }
    }

    private var verifiedDraft: InstallationDraft? {
        guard let draft = interruptedInstallation, canManage, draft.phoneFingerprint == matched?.fingerprint else { return nil }
        return draft
    }

    var interruptedInstallationName: String? { verifiedDraft?.settings.name }

    func openPairing() {
        guard canLockLibrary else { return }
        clearBinding(nil)
    }

    func resetBinding(matching previous: Data) throws {
        guard canPair else { throw PhoneError.order }
        try store.updatePhonePin(nil, replacing: previous)
        clearBinding(nil)
    }

    func verifyBinding() {
        verifyBinding(using: nil, replacing: nil)
    }

    func verifyBinding(using candidate: PhonePin?, replacing previous: Data?) {
        guard !verifyingBinding, !hasBinding, !hasPendingCleanup, installation == nil, requestID == nil else { return }
        do {
            if let candidate {
                guard let previous, canPair, try store.phonePinData() == previous else { throw PhoneError.pairing }
                try candidate.requireSameDevice(as: PhonePin(stored: previous))
            }
            let pin = try candidate ?? store.phonePin()
            let scope = try PhoneProof.randomBytes()
            if let disk {
                guard case .paused = state, let selected, disk.id == selected.settings.phoneVolumeID else { throw PhoneError.order }
                try selected.settings.requirePhone(pin)
            }
            let token = UUID()
            bindingID = token
            bindingIssue = nil
            verifyingBinding = true
            presence.connect(pin: pin, workspace: scope, permission: .presence, prompt: { _ in }, approved: { [weak self] in
                guard let self, bindingID == token else { return }
                verifyingBinding = false
                do {
                    guard presence.queue.sync(execute: { self.presence.isValid }) else { throw PhoneError.order }
                    if candidate != nil, pin.stored != previous {
                        try store.updatePhonePin(pin, replacing: previous)
                    }
                    try presence.monitorBinding(store)
                    if let draft = interruptedInstallation, draft.phoneFingerprint != pin.fingerprint {
                        interruptedInstallation = nil
                    }
                    matched = pin
                    guard hasBinding else { throw PhoneError.pairing }
                    if let arguments = probeArguments { try startProbe(arguments) }
                    else if inLibrary { try reloadLibrary() }
                } catch { clearBinding(error.localizedDescription) }
            }, rejected: { [weak self] reason in
                guard let self, bindingID == token else { return }
                clearBinding(reason)
            })
        } catch { clearBinding(error.localizedDescription) }
    }

    func clearBinding(_ reason: String?) {
        bindingID = UUID()
        verifyingBinding = false
        matched = nil
        bindingIssue = reason
        presence.queue.sync { presence.reset() }
        lockTools()
        editor = nil
        removal = nil
        inputID = UUID()
        if let probe { probe.abort(reason ?? "安全机已断开"); return }
        if probeArguments != nil {
            fputs("测量需要已绑定且在线的安全机：\(reason ?? "连接失败")\n", stderr)
            exit(1)
        }
        if case .locked = state {
            records = []
            hasUnidentifiedWorkspaces = false
            selection = nil
            storage = nil
        }
        if canDisconnect || installation != nil || unlocking != nil {
            display.isHidden = true
            display.virtualMachine = nil
            disconnect(silent: false)
        }
    }

    func openVault() {
        guard !probing, tool == nil, let epoch = PhonePower.shared.currentEpoch, let matched else { return }
        if case .running = state {
            guard phone.queue.sync(execute: { phone.isValid }) else { return }
        } else if !canLockLibrary { return }
        guard requestNewWork() else { return }
        tool = DesktopTool(id: epoch, pin: matched)
    }

    private var isolated: Bool {
        guard !VaultWarnings.shared.busy else { return false }
        if case .installing = installation { return false }
        guard sessionSnapshot == nil, unlocking == nil, pendingCleanup == nil, disk == nil else { return false }
        guard let workspace else { return true }
        return display.isHidden && display.virtualMachine == nil && workspace.confirmedIsolated
    }

    var disconnectTitle: String {
        if approvalCode != nil { return "取消请求" }
        if case .activating = state { return "取消本次操作" }
        return sessionSnapshot == nil ? "立即停机" : "冻结并保存"
    }

    var canDisconnect: Bool {
        switch state {
        case .activating, .running: return true
        default: return false
        }
    }

    private init(store: MachineStore, quick: Bool) {
        self.store = store
        preferQuickSetup = quick
        super.init()
    }

    private func makeWorkspace(at folder: URL, sharedNetwork: Bool, expected: MachineRecord? = nil) throws -> Workspace {
        let volume = probe?.disk.volume
        let config = try store.configuration(at: folder, sharedNetwork: sharedNetwork, volume: volume,
                                             phoneDisk: disk, expected: expected)
        try timeMedia?.attach(to: config)
        if sessionSnapshot != nil {
            do { try config.validateSaveRestoreSupport() }
            catch { throw LabError("此配置不支持保存快照。请关闭附加设备或将冻结策略改为立即停机。") }
        }
        if let expected { try store.requireCurrent(expected, volume: volume) }
        let session = UUID()
        sessionID = session
        let authority: RuntimeAuthorization = probing ? MockAuthorization() : phone
        return Workspace(configuration: config, phone: authority, disk: disk, snapshot: sessionSnapshot,
                         screenDetached: { [weak self] in
            guard let self, sessionID == session else { return false }
            return display.isHidden && display.virtualMachine == nil && window.firstResponder !== display
        }, networkFailure: { [weak self] error in
            guard self?.sessionID == session else { return }
            self?.networkError = error
        }) { [weak self] next in
            guard self?.sessionID == session else { return }
            self?.show(next)
        }
    }

    static func main() {
        RuntimeGuard.handleCommand()
        let bundled = Bundle.main.bundleURL.pathExtension == "app"
        do {
            try PhoneMemory.prepare()
            let arguments = bundled ? [] : Array(CommandLine.arguments.dropFirst())
            if arguments == ["memory-check"] { try PhoneMemory.audit(); return }
            if arguments == ["vault-check"] { try VaultDiagnostics.run(); return }
            if arguments == ["protocol-check"] {
                try PhonePower.shared.start()
                try AuthorizationDiagnostics.run()
                return
            }
            let quick = arguments == ["quick"]
            if quick, let executable = Bundle.main.executableURL,
               let existing = NSWorkspace.shared.runningApplications.first(where: {
                   $0.processIdentifier != getpid() && $0.activationPolicy == .regular &&
                   ($0.executableURL == executable || $0.bundleIdentifier == "local.grapheneanchor.GrapheneAnchorLab")
               }) {
                if existing.activate(options: [.activateAllWindows]) {
                    print("Lab 已打开，已请求显示现有窗口。")
                } else {
                    print("Lab 已打开，请从程序坞切换到现有窗口。")
                }
                return
            }
            let store = try MachineStore()
            if try PhonePairing.handleCommand(arguments, store: store) { return }
            if arguments == ["phone-check"] || arguments == ["enroll"] {
                try PhonePower.shared.start()
                PhoneAuthorization.check(try store.phonePin(), enroll: arguments == ["enroll"])
            }
            let app = NSApplication.shared
            let desktop = Desktop(store: store, quick: bundled || quick)
            try PhonePower.shared.start(inactive: { [weak desktop] in desktop?.hostInactive() },
                                        isolated: { [weak desktop] in desktop?.isolated == true })
            if !arguments.isEmpty && !quick {
                guard arguments.first == "probe" else { throw LabError("未知命令。") }
                desktop.probeArguments = arguments
            }
            app.setActivationPolicy(desktop.probeArguments != nil ? .accessory : .regular)
            app.delegate = desktop
            withExtendedLifetime(desktop) { app.run() }
        } catch {
            if bundled {
                NSApplication.shared.setActivationPolicy(.regular)
                NSApp.activate()
                NSAlert(error: error).runModal()
            }
            fputs("启动失败：\(error.localizedDescription)\n", stderr)
            exit(1)
        }
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        display.automaticallyReconfiguresDisplay = probeArguments == nil
        display.isHidden = true
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1040, height: 680),
                          styleMask: [.titled, .closable, .resizable, .miniaturizable], backing: .buffered, defer: false)
        window.title = "GrapheneAnchor Lab"
        window.sharingType = .none
        window.isRestorable = false
        window.contentMinSize = NSSize(width: 820, height: 540)
        window.collectionBehavior = .fullScreenPrimary
        window.delegate = self
        window.contentView = NSHostingView(rootView: Panel(desktop: self))
        window.center()
        for name in [NSWorkspace.willSleepNotification, NSWorkspace.didWakeNotification,
                     NSWorkspace.screensDidSleepNotification, NSWorkspace.sessionDidResignActiveNotification] {
            NSWorkspace.shared.notificationCenter.addObserver(self, selector: #selector(hostInactive), name: name, object: nil)
        }
        if probeArguments == nil {
            installMenu()
            window.makeKeyAndOrderFront(nil)
            NSApp.activate()
        }
        if probeArguments != nil { verifyBinding() }
    }

    private func startProbe(_ arguments: [String]) throws {
        try requireNewWork()
        guard let original = try store.machines().first(where: { $0.folder == store.bundle }),
              original.problem == nil, !original.isEncrypted, original.settings.passwordCheck == nil else {
            throw LabError("自动测量仅限未加密、未设置工作区密码的旧版默认测试机。")
        }
        let copy = try Probe(store: store, original: original, arguments: arguments)
        probe = copy
        try requireNewWork()
        let machine = try makeWorkspace(at: copy.folder, sharedNetwork: false)
        workspace = machine
        window.orderFront(nil)
        copy.start(machine)
    }

    @objc private func hostInactive() {
        if !probing { discardWorkspace() }
        PhonePower.shared.revoke()
        clearBinding("主机状态已改变，请重新验证安全机。")
        display.isHidden = true
        window?.makeFirstResponder(nil)
        display.virtualMachine = nil
    }

    private func lockTools() {
        NotificationCenter.default.post(name: Notification.Name("GrapheneAnchor.lock"), object: nil)
        tool = nil
    }

    private func reloadLibrary(selecting preferred: URL? = nil) throws {
        guard inLibrary, let matched else { throw PhoneError.pairing }
        if preferred == nil { try requireNewWork() }
        let snapshot = try store.machines()
        let updated = snapshot.filter { $0.problem == nil && (!$0.isPhoneDisk || $0.settings.phoneFingerprint == matched.fingerprint) }
        guard hasBinding else { throw PhoneError.pairing }
        if preferred == nil { try requireNewWork() }
        hasUnidentifiedWorkspaces = snapshot.contains { $0.problem != nil }
        let id = preferred ?? selection
        if updated != records {
            storage = nil
            records = updated
            inputID = UUID()
        }
        selection = updated.first { $0.id == id }?.id ?? updated.first { $0.isPhoneDisk && $0.problem == nil }?.id ?? updated.first?.id
    }

    func applicationDidBecomeActive(_ notification: Notification) {
        if matched != nil && !hasBinding { clearBinding("安全机身份或连接已更改。") }
        guard canManage else { return }
        do { try reloadLibrary() }
        catch { NSAlert(error: error).beginSheetModal(for: window) }
    }

    func measureStorage() async {
        guard inLibrary, let epoch = PhonePower.shared.currentEpoch, let fingerprint = matched?.fingerprint,
              (try? requireNewWork()) != nil else { return }
        let snapshot = records
        let sizes = await Task.detached(priority: .utility) { [store] in
            var result: [URL: MachineStorage] = [:]
            for record in snapshot where record.problem == nil {
                guard (try? PhoneContinuationGroup.shared.requireNewWork(in: epoch, phone: fingerprint)) != nil else { break }
                result[record.id] = try? store.storage(for: record)
            }
            return result
        }.value
        guard !Task.isCancelled, inLibrary, records == snapshot, PhonePower.shared.accepts(epoch),
              (try? requireNewWork()) != nil else { return }
        storage = sizes
    }

    func select(_ id: URL?) {
        guard let id, id != selection, canLockLibrary, requestNewWork(), records.contains(where: { $0.id == id }) else { return }
        selection = id
        stopReason = nil
        inputID = UUID()
    }

    func supportsSetup(_ record: MachineRecord) -> Bool {
        MachineStore.supportsQuickSetup && (try? requireNewWork()) != nil && store.hasPendingFirstBoot(at: record.folder)
    }

    @objc func createMachine() {
        guard canLockLibrary, requestNewWork() else { return }
        inputID = UUID()
        editor = MachineEditorTarget(record: nil)
    }

    func reviewInstallationDraft() {
        guard requestNewWork(), let draft = verifiedDraft else { return }
        inputID = UUID()
        editor = MachineEditorTarget(record: nil, retry: draft)
    }

    func discardInstallationDraft() {
        guard requestNewWork(), verifiedDraft != nil else { return }
        interruptedInstallation = nil
    }

    @objc func editMachine() {
        guard canLockLibrary, requestNewWork(), let selected, selected.problem == nil, selected.isPhoneDisk else { return }
        inputID = UUID()
        editor = MachineEditorTarget(record: selected)
    }

    @objc private func revealSelectedDisk() {
        if let selected { reveal(selected, disk: true) }
    }

    func reveal(_ record: MachineRecord, disk: Bool) {
        guard canLockLibrary, requestNewWork(), record.problem == nil, records.contains(record) else { return }
        do {
            try store.requireCurrent(record)
            guard canLockLibrary, requestNewWork(), records.contains(record) else { return }
            NSWorkspace.shared.activateFileViewerSelecting([disk ? record.diskURL : record.folder])
        } catch {
            guard canManage else { return }
            NSAlert(error: error).beginSheetModal(for: window)
        }
    }

    @objc private func removeSelectedMachine() {
        if let selected { requestRemoval(of: selected) }
    }

    func requestRemoval(of record: MachineRecord) {
        guard canLockLibrary, requestNewWork(), record.problem == nil, records.contains(record) else { return }
        inputID = UUID()
        removal = record
    }

    func deletePermanently(_ record: MachineRecord, password: String, confirmationID: UUID,
                           intent: PhoneContinuationGroup.PresenceIntent) async throws {
        func validateRemoval() throws {
            try Task.checkCancellation()
            guard inputID == confirmationID, removal == record, inLibrary, workspace == nil, disk == nil,
                  unlocking == nil, requestID == nil, installation == nil, editor == nil, tool == nil,
                  record.problem == nil, records.contains(record) else {
                throw LabError("工作区已变更或正在使用中。")
            }
            try requireNewWork()
        }
        try validateRemoval()
        if let check = record.settings.passwordCheck {
            try await Task.detached(priority: .userInitiated) {
                try WorkspacePassword.verify(password, against: check)
            }.value
        }
        let group = PhoneContinuationGroup.shared
        try await group.waitForNormalPresence(intent)
        try validateRemoval()
        try group.requireFresh(intent)
        guard let index = records.firstIndex(of: record) else { throw PhoneError.order }
        do {
            try store.deletePermanently(record) {
                try validateRemoval()
                try group.requireFresh(intent)
            }
        } catch let failure {
            guard (try? requireNewWork()) != nil else { throw failure }
            let previous = selected
            do {
                try reloadLibrary()
                if records.contains(record) { storage?[record.id] = try? store.storage(for: record) }
            } catch {
                records[index].problem = "删除失败，无法刷新工作区：\(error.localizedDescription)"
                storage?[record.id] = nil
            }
            if selected != previous { stopReason = nil }
            throw failure
        }
        records.remove(at: index)
        storage?[record.id] = nil
        if selection == record.id {
            selection = records.first { $0.problem == nil }?.id ?? records.first?.id
            stopReason = nil
        }
        removal = nil
    }

    func save(_ settings: MachineSettings, target: MachineEditorTarget, source: ImageChoice,
              intent: PhoneContinuationGroup.PresenceIntent?) async throws {
        try Task.checkCancellation()
        try requireNewWork()
        guard let epoch = PhonePower.shared.currentEpoch, inLibrary, let matched, workspace == nil, disk == nil,
              target.id == editor?.id, removal == nil, installation == nil else {
            throw LabError("工作区正在使用中。")
        }
        let record: MachineRecord
        if let original = target.record {
            guard let intent else { throw PhoneError.order }
            let group = PhoneContinuationGroup.shared
            try await group.waitForNormalPresence(intent)
            func validateEdit() throws {
                guard editor?.id == target.id, editor?.record == original, records.contains(original),
                      inLibrary, workspace == nil, disk == nil, unlocking == nil, requestID == nil,
                      removal == nil, tool == nil, installation == nil else { throw PhoneError.order }
                try requireNewWork()
                try group.requireFresh(intent)
            }
            try validateEdit()
            record = try store.save(settings, for: original, authorize: validateEdit)
        } else {
            if let draft = target.retry, draft.phoneFingerprint != matched.fingerprint { throw PhoneError.pairing }
            let creation = try settings.newPhoneVolume(for: matched)
            defer { installation = nil }
            let local: URL
            switch source {
            case .automatic:
                throw LabError("请等待本机镜像检查完成。")
            case .local(let file, _):
                local = file
            case .download:
                _ = try store.installationTarget(creation, defaultOnly: false)
                try requireNewWork()
                installation = .downloading(nil)
                local = try await RestoreImages.download { [weak self] progress in
                    guard let self, editor?.id == target.id, case .downloading = installation else { return }
                    installation = .downloading(progress)
                }
            }
            try Task.checkCancellation()
            try requireNewWork()
            guard inLibrary, editor?.id == target.id else { throw CancellationError() }
            guard let label = creation.volumeLabel else { throw PhoneError.order }
            installation = .approving("", label)
            let installer = Installer(phone: phone)
            do {
                record = try await installer.install(store: store, source: local, settings: creation, epoch: epoch, prompt: { [weak self] code in
                    guard let self, editor?.id == target.id, case .approving = installation else { return }
                    guard editorSubmission?.isCancelled == false else { phone.queue.sync { self.phone.revoke() }; return }
                    installation = .approving(code, label)
                }) { [weak self] fraction in
                    guard let self, editor?.id == target.id else { return }
                    installation = .installing(fraction)
                }
            } catch {
                let lost = !hasBinding || (installer.authorizationLost && !Task.isCancelled)
                if local.isFileURL, lost {
                    interruptedInstallation = InstallationDraft(settings: settings, image: local, phoneFingerprint: matched.fingerprint)
                }
                if let failure = error as? PlatformCleanupFailure {
                    blockUntilCleanup(failure)
                } else if lost, self.matched != nil {
                    clearBinding("创建已中断，请重新验证原安全机。")
                }
                throw error
            }
            interruptedInstallation = nil
            RestoreImages.remember(local)
        }
        try reloadLibrary(selecting: record.id)
        stopReason = nil
        inputID = UUID()
        editor = nil
    }

    func authorize(_ record: MachineRecord, guestPassword: String?, includeTimeTool: Bool) throws {
        try requireNewWork()
        guard let epoch = PhonePower.shared.currentEpoch, hasBinding, !probing, tool == nil, editor == nil, removal == nil, installation == nil, unlocking == nil, requestID == nil, selected == record,
              record.isPhoneDisk, record.problem == nil else { throw LabError("工作区已变更或不支持手机加密。") }
        if case .paused = state {
            guard workspace != nil, sessionSnapshot != nil, let disk, disk.id == record.settings.phoneVolumeID else {
                throw LabError("无法确认快照或磁盘状态。")
            }
            if let issue = disk.resumeIssue {
                if issue == .coldBootRequired { discardWorkspace() }
                throw LabError(issue.rawValue)
            }
        } else {
            guard inLibrary, workspace == nil, disk == nil else { throw LabError("工作区正在使用中。") }
        }
        do { try store.requireCurrent(record) }
        catch {
            if workspace != nil { discardWorkspace() }
            throw error
        }
        let pin = try store.phonePin()
        try record.settings.requirePhone(pin)
        let scope = try record.authorizationScope()
        var options: VZMacOSVirtualMachineStartOptions?
        if let guestPassword {
            guard supportsSetup(record) else { throw LabError("无法确认首次开机，请重新打开应用。") }
            options = try MachineStore.quickStartOptions(password: guestPassword)
        }
        try requireNewWork()
        let previous = state
        let request = UUID()
        requestID = request
        stopReason = nil
        approvalCode = ""
        state = .activating
        phone.connect(pin: pin, workspace: scope, permission: .openVolume, requiring: epoch, prompt: { [weak self] code in
            guard self?.requestID == request else { return }
            self?.approvalCode = code
        }, approved: { [weak self] in
            guard let self, requestID == request else { return }
            approvalCode = nil
            do {
                try requireNewWork()
                try store.requireCurrent(record)
                let link = try phone.diskLink(for: scope)
                if let workspace {
                    guard let disk else { throw PhoneError.order }
                    try requireNewWork()
                    try disk.resume(with: link)
                    requestID = nil
                    networkError = nil
                    workspace.authorize()
                } else {
                    openAuthorized(record, link: link, options: options, includeTimeTool: includeTimeTool)
                }
            } catch {
                phone.queue.sync { self.phone.reset() }
                requestID = nil
                stopReason = error.localizedDescription
                if workspace != nil { discardWorkspace() }
                else { state = previous }
            }
        }, rejected: { [weak self] reason in
            guard let self, requestID == request else { return }
            requestID = nil
            approvalCode = nil
            stopReason = reason
            if let unlocking { unlocking.cancel() }
            else { state = previous }
        })
    }

    private func openAuthorized(_ record: MachineRecord, link: PhoneBlockLink,
                                options: VZMacOSVirtualMachineStartOptions?, includeTimeTool: Bool) {
        state = .activating
        unlocking = Task { [self] in
            defer { unlocking = nil }
            do {
                try Task.checkCancellation()
                try requireNewWork()
                guard let epoch = PhonePower.shared.currentEpoch, let fingerprint = matched?.fingerprint else { throw PhoneError.order }
                disk = try await Task.detached { [store] in
                    try store.requireCurrent(record)
                    try PhoneContinuationGroup.shared.requireNewWork(in: epoch, phone: fingerprint)
                    return try PhoneDisk(in: record.folder, link: link)
                }.value
                try Task.checkCancellation()
                if record.settings.effectiveFreezePolicy == .snapshot {
                    try requireNewWork()
                    sessionSnapshot = try await Task.detached {
                        try SessionSnapshot(memorySize: MachineStore.guestMemorySize)
                    }.value
                    try Task.checkCancellation()
                }
                try store.requireCurrent(record)
                try start(record, options: options, includeTimeTool: includeTimeTool)
            } catch let failure as PlatformCleanupFailure {
                blockUntilCleanup(failure)
            } catch {
                finishSession(reason: Task.isCancelled ? "授权已撤销，未启动。" : error.localizedDescription)
            }
        }
    }

    private func start(_ record: MachineRecord, options: VZMacOSVirtualMachineStartOptions?, includeTimeTool: Bool) throws {
        try requireNewWork()
        guard phone.queue.sync(execute: { phone.isValid }) else { throw LabError("手机授权已失效。") }
        timeMedia = includeTimeTool ? try GuestTimeMedia(settings: record.settings) : nil
        do {
            let prepared = try makeWorkspace(at: record.folder, sharedNetwork: record.settings.sharedNetwork, expected: record)
            try requireNewWork()
            workspace = prepared
        } catch {
            timeMedia = nil
            throw error
        }
        state = .activating
        requestID = nil
        networkError = nil
        stopReason = nil
        if !window.styleMask.contains(.fullScreen) { window.toggleFullScreen(nil) }
        workspace?.authorize(startOptions: options) { [store] in store.finishFirstBoot(at: record.folder) }
    }

    func disconnect(silent: Bool) {
        if installation != nil {
            editorSubmission?.cancel()
            phone.queue.sync { phone.revoke() }
            return
        }
        unlocking?.cancel()
        if requestID != nil { phone.queue.sync { phone.revoke() } }
        else { workspace?.disconnect(silent: silent) }
    }

    private func show(_ next: LabState) {
        guard let workspace else { return }
        if case .securing = state {
            if case .stopped(let reason) = next { finishSession(reason: reason) }
            return
        }
        if case .running = next {
            guard hasBinding else { workspace.disconnect(silent: false); return }
            display.virtualMachine = workspace.machine
            display.isHidden = false
            if !probing { window.makeFirstResponder(display) }
        } else {
            display.isHidden = true
            window.makeFirstResponder(nil)
            display.virtualMachine = nil
            lockTools()
        }
        state = next
        if !probing, case .freezing = next, hasBinding { clearBinding(nil) }
        if case .paused(let report) = next { print(report.summary); fflush(stdout) }
        probe?.observe(next, workspace: workspace, display: display)
        if !probing {
            switch next {
            case .stopped(let reason): finishSession(reason: reason)
            case .locked: finishSession(reason: nil)
            default: break
            }
        }
    }

    private func finishSession(reason: String?) {
        phone.queue.sync { phone.reset() }
        phone = PhoneAuthorization()
        requestID = nil
        approvalCode = nil
        sessionID = UUID()
        workspace = nil
        timeMedia = nil
        stopReason = reason
        inputID = UUID()
        if disk != nil || sessionSnapshot != nil { closeDisk() } else { returnToLibrary() }
    }

    private func returnToLibrary() {
        state = .locked
        if !hasBinding && !quitAfterClosing {
            clearBinding(nil)
        }
        if quitAfterClosing {
            NSApp.reply(toApplicationShouldTerminate: true)
        } else if window.styleMask.contains(.fullScreen) {
            window.toggleFullScreen(nil)
        }
    }

    private func blockUntilCleanup(_ failure: PlatformCleanupFailure) {
        pendingCleanup = failure
        requestID = nil
        approvalCode = nil
        phone.queue.sync { phone.reset() }
        clearBinding(nil)
        closeDisk()
    }

    private func closingFailed(_ failure: LabState) {
        state = failure
        if quitAfterClosing {
            quitAfterClosing = false
            NSApp.reply(toApplicationShouldTerminate: false)
        }
    }

    func closeDisk() {
        guard workspace == nil, pendingCleanup != nil || disk != nil || sessionSnapshot != nil else { return }
        let pending = pendingCleanup
        let image = sessionSnapshot
        let volume = disk
        state = .securing
        Task { [self] in
            let failures = await Task.detached {
                func attempt(_ close: () throws -> Void) -> String? {
                    do { try close(); return nil }
                    catch { return error.localizedDescription }
                }
                return (volume: attempt { try volume?.close() },
                        snapshot: attempt { try image?.close() },
                        earlier: attempt { try pending?.retryDetach() })
            }.value
            if failures.volume == nil { disk = nil }
            if failures.snapshot == nil { sessionSnapshot = nil }
            if failures.earlier == nil { pendingCleanup = nil }
            if let message = failures.volume ?? failures.snapshot ?? failures.earlier {
                closingFailed(.detachFailed(message))
            } else {
                returnToLibrary()
            }
        }
    }

    func confirmPowerOff() {
        guard case .paused = state, sessionSnapshot != nil else { return }
        let alert = NSAlert()
        alert.messageText = "丢弃本次快照？"
        alert.informativeText = "应用进度将丢失，不会删除系统盘。下次需要重新批准并冷启动。"
        alert.addButton(withTitle: "取消")
        alert.addButton(withTitle: "丢弃快照").hasDestructiveAction = true
        let original = sessionID
        alert.beginSheetModal(for: window) { [weak self] response in
            guard let self, response == .alertSecondButtonReturn,
                  self.sessionID == original, case .paused = self.state else { return }
            self.discardWorkspace()
        }
    }

    private func discardWorkspace() {
        guard let workspace, !probing else { return }
        requestID = nil
        approvalCode = nil
        display.isHidden = true
        window?.makeFirstResponder(nil)
        display.virtualMachine = nil
        workspace.discardSession()
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        NSApp.terminate(nil)
        return false
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        lockTools()
        if VaultWarnings.shared.busy || !VaultWarnings.shared.pending.isEmpty {
            disconnect(silent: false)
            guard VaultWarnings.shared.allowExit() else { return .terminateCancel }
        }
        if let installation {
            let alert = NSAlert()
            switch installation {
            case .downloading:
                alert.messageText = "正在下载 macOS"
                alert.informativeText = "请先取消下载，或等待安装完成后再退出。"
            case .installing:
                alert.messageText = "正在安装 macOS"
                alert.informativeText = "请等待安装完成再退出，以免损坏新工作区。"
            case .approving:
                alert.messageText = "正在等待手机确认"
                alert.informativeText = "请先取消创建请求。"
            }
            alert.runModal()
            return .terminateCancel
        }
        if let probe {
            probe.abort("测试被中止")
            return .terminateLater
        }
        if let unlocking {
            unlocking.cancel()
            phone.queue.sync { phone.reset() }
            quitAfterClosing = true
            return .terminateLater
        }
        if requestID != nil, workspace == nil {
            phone.queue.sync { phone.reset() }
            requestID = nil
            return .terminateNow
        }
        switch state {
        case .locked, .stopped: return .terminateNow
        case .freezing, .saving, .stopping, .overdue:
            quitAfterClosing = true
            discardWorkspace()
            return .terminateLater
        case .securing:
            quitAfterClosing = true
            return .terminateLater
        case .detachFailed:
            quitAfterClosing = true
            closeDisk()
            return .terminateLater
        default: break
        }
        let original = sessionID
        let alert = NSAlert()
        if case .paused = state {
            alert.messageText = "退出并丢弃加密快照？"
            alert.informativeText = "未保存的应用进度将丢失。系统盘会保留。"
        } else {
            alert.messageText = "结束本次工作区并退出？"
            alert.informativeText = "强制退出相当于断电，可能损坏数据。不会保存运行状态。"
        }
        alert.addButton(withTitle: "取消")
        alert.addButton(withTitle: "结束并退出").hasDestructiveAction = true
        guard alert.runModal() == .alertSecondButtonReturn else { return .terminateCancel }
        guard sessionID == original, workspace != nil else {
            if case .locked = state { return .terminateNow }
            return .terminateCancel
        }
        quitAfterClosing = true
        discardWorkspace()
        return .terminateLater
    }

    private func installMenu() {
        let bar = NSMenu()
        func submenu(_ title: String) -> NSMenu {
            let menu = NSMenu(title: title)
            bar.addItem(withTitle: title, action: nil, keyEquivalent: "").submenu = menu
            return menu
        }
        let app = submenu("GrapheneAnchor Lab")
        app.addItem(withTitle: "关于 GrapheneAnchor Lab", action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)), keyEquivalent: "")
        app.addItem(.separator())
        app.addItem(withTitle: "隐藏 GrapheneAnchor Lab", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        app.addItem(withTitle: "退出 GrapheneAnchor Lab", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        let machines = submenu("工作区")
        machines.addItem(withTitle: "新建工作区…", action: #selector(createMachine), keyEquivalent: "n").target = self
        machines.addItem(withTitle: "重命名与设置…", action: #selector(editMachine), keyEquivalent: ",").target = self
        machines.addItem(withTitle: "在访达中显示系统盘", action: #selector(revealSelectedDisk), keyEquivalent: "r").target = self
        machines.addItem(.separator())
        machines.addItem(withTitle: "永久删除工作区…", action: #selector(removeSelectedMachine), keyEquivalent: "\u{8}").target = self
        let edit = submenu("编辑")
        edit.addItem(withTitle: "剪切", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        edit.addItem(withTitle: "复制", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        edit.addItem(withTitle: "粘贴", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        edit.addItem(withTitle: "全选", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        let windows = submenu("窗口")
        windows.addItem(withTitle: "最小化", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        windows.addItem(withTitle: "关闭窗口", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        NSApp.windowsMenu = windows
        NSApp.mainMenu = bar
    }

    func validateMenuItem(_ menuItem: NSMenuItem) -> Bool {
        guard canManage else { return false }
        if menuItem.action == #selector(editMachine) { return selected?.isPhoneDisk == true && selected?.problem == nil }
        return menuItem.action == #selector(createMachine) || (selected != nil && selected?.problem == nil)
    }
}

import AppKit
import Combine
import SwiftUI
import Virtualization

// Normal input stays on AppKit's native path. Account only for keys that
// reach the VM view, never host shortcuts intercepted by menus or sheets.
private final class GuestKeyboardDisplay: VZVirtualMachineView {
    let keys = GuestFocusKeys()

    private func remember(_ event: NSEvent) {
        guard !capturesSystemKeys, virtualMachine != nil, window?.isKeyWindow == true,
              event.window === window, !isHiddenOrHasHiddenAncestor else { return }
        keys.noteDelivered(event.type, code: event.keyCode, flags: event.modifierFlags)
    }

    override func keyDown(with event: NSEvent) { remember(event); super.keyDown(with: event) }
    override func keyUp(with event: NSEvent) { remember(event); super.keyUp(with: event) }
    override func flagsChanged(with event: NSEvent) { remember(event); super.flagsChanged(with: event) }
}

private struct Screen: NSViewRepresentable {
    let viewport: GuestViewport
    func makeNSView(context: Context) -> GuestViewport { viewport }
    func updateNSView(_ view: GuestViewport, context: Context) {}
}

private struct Panel: View {
    @ObservedObject var desktop: Desktop

    var body: some View {
        Group {
            if desktop.needsBinding && !desktop.hasPendingCleanup {
                VStack(spacing: 4) {
                    if let timing = desktop.lastSaveTime {
                        Text(timing).font(.headline).monospacedDigit().padding(.top, 12)
                    }
                    PhonePairingView(desktop: desktop, store: desktop.store)
                }
            } else if desktop.inLibrary {
                Manager(desktop: desktop)
            } else if desktop.showingSession {
                session
            } else {
                VStack(spacing: 18) {
                    AnchorIcon(size: 72)
                    Text("GrapheneAnchor").font(.title.bold())
                    if !desktop.hasBinding {
                        Label("应用已锁定", systemImage: "lock.fill").foregroundStyle(.secondary)
                    }
                    status
                }
                .multilineTextAlignment(.center).padding(32)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Color(nsColor: .windowBackgroundColor))
        .sheet(item: $desktop.tool, onDismiss: desktop.focusDesktop) { tool in
            VaultView(store: desktop.store, epoch: tool.id, pin: tool.pin) {
                guard desktop.tool?.id == tool.id, desktop.reportLogin == tool.login else { return nil }
                return tool.login
            }
        }
    }

    private var session: some View {
        VStack(spacing: 0) {
            if let access = desktop.access, case .running = desktop.state {
                WorkspaceAccessStatus(access: access)
            }
            if desktop.hasTimeMedia, case .running = desktop.state {
                Label("在虚拟机中打开「访达 → AnchorTime → 应用时间设置.command」，核对后确认。", systemImage: "clock")
                    .font(.callout).foregroundStyle(.secondary).padding(6)
            }
            if case .running = desktop.state, let error = desktop.networkError {
                Label("虚拟机未接通共享网络。请先保存工作，再在虚拟机内正常关机并重新启动。", systemImage: "network.slash")
                    .help(error)
                    .foregroundStyle(.orange).padding(8)
            }
            ZStack {
                if case .running = desktop.state {
                    Screen(viewport: desktop.viewport)
                        .id(desktop.sessionID)
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                        .onAppear(perform: desktop.focusDesktop)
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
            ProgressView("正在结束操作…")
        case .activating:
            if !desktop.showingSession {
                ProgressView("正在取消启动…")
            } else if let code = desktop.approvalCode {
                if code.isEmpty {
                    ProgressView("正在验证手机…")
                } else {
                    Text(desktop.restoringSnapshot ? "请在手机批准恢复快照" : "请在手机批准启动工作区").font(.title2.bold())
                    if let settings = desktop.runtime?.settings {
                        PhoneDiskInfo(format: settings.phoneFormat, volumeLabel: settings.volumeLabel,
                                      restoringSnapshot: desktop.restoringSnapshot)
                            .frame(maxWidth: 420).multilineTextAlignment(.leading)
                    }
                    VerificationCode(code: code)
                }
            } else {
                ProgressView("正在启动或恢复 macOS…")
            }
            if desktop.showingSession && desktop.canEndSession {
                Button(desktop.disconnectTitle, action: desktop.endSession).keyboardShortcut(.cancelAction)
            }
        case .freezing:
            ProgressView("正在冻结…")
        case .saving, .archiving:
            ProgressView("正在保存快照…")
        case .stopping:
            ProgressView("正在停机…")
        case .overdue:
            Text("冻结超时").foregroundStyle(.red)
        case .paused:
            Text("已冻结").font(.title.bold())
        case .securing:
            ProgressView("正在关闭系统盘并清理临时内存卷…")
        case .detachFailed:
            Text("未能清理临时内存卷").font(.title.bold()).foregroundStyle(.red)
            Text("请保持应用打开并重试。")
            Button("重试卸载", action: desktop.closeDisk)
        case .stopped:
            Text("测试机已关机，环境已保留。")
        case .failed:
            Text("无法确认工作区状态").font(.title.bold()).foregroundStyle(.red)
            Text("未收到安全回执，不应当作已冻结。关闭窗口可选择强制退出。")
        case .running:
            ProgressView("正在隔离工作区…")
        }
    }
}

enum InstallationPhase {
    case downloading(Double?)
    case approving(String, String)
    case installing(Double)
}

struct DesktopTool: Identifiable {
    let login: PhoneReports.Login
    let id: UUID
    let pin: PhonePin
}

// NSMenuItem asks its target whether it works during an app-modal loop.
// Only the lock command opts in, never workspace or file operations.
@MainActor private final class ModalLockTarget: NSObject {
    weak var desktop: Desktop?
    @objc var worksWhenModal: Bool { true }
    @objc func lock(_ sender: Any?) { desktop?.lockApplication() }
}

@MainActor private final class GuestRun {
    var id = UUID()
    var navigation = ManagerNavigation<MachineRecord>()
    var state = LabState.locked
    var reachedRunning = false
    var networkError: String?
    var hardware: GuestHardware?
    var workspace: Workspace?
    var phone = PhoneAuthorization()
    var disk: PhoneDisk?
    var snapshot: SessionSnapshot?
    var timeMedia: GuestTimeMedia?
    var access: WorkspaceAccess?
    var busyChanges: AnyCancellable?
    var pendingCleanup: PlatformCleanupFailure?
    let folderCleanup = WorkspaceFolderCleanup()
    var resumeFullScreen: UUID?
    let metrics = GuestMetrics()
    let display = GuestKeyboardDisplay()
    lazy var viewport = GuestViewport(display: display)
    var hasPendingCleanup: Bool { pendingCleanup != nil || (workspace == nil && folderCleanup.pending) }
    var isolated: Bool {
        guard snapshot == nil, !hasPendingCleanup, disk == nil else { return false }
        guard let workspace else { return true }
        return display.isHidden && display.virtualMachine == nil && workspace.confirmedIsolated
    }

    init() {
        display.isHidden = true
        display.automaticallyReconfiguresDisplay = true
    }
}

@main @MainActor
final class Desktop: NSObject, NSApplicationDelegate, NSWindowDelegate, ObservableObject, NSMenuItemValidation, NSToolbarItemValidation {
    // One manager and login. Only the selected run can display a guest or receive input.
    @Published private var slots = GuestSlots(first: GuestRun())
    private var active: GuestRun { slots.active }
    private var runs: [GuestRun] { slots.all }
    private(set) var state: LabState {
        get { active.state }
        set { setState(newValue, for: active) }
    }

    private func setState(_ value: LabState, for run: GuestRun) {
        objectWillChange.send()
        run.state = value
        if run === active { updateWindow() }
    }

    var networkError: String? { active.networkError }
    var access: WorkspaceAccess? { active.access }
    var occupiedRecords: [MachineRecord] { runs.compactMap { $0.navigation.runtime } }

    func isRunning(_ record: MachineRecord) -> Bool {
        guard let guest = run(for: record), case .running = guest.state else { return false }
        return true
    }
    func access(for record: MachineRecord) -> WorkspaceAccess? { run(for: record)?.access }
    private func run(for record: MachineRecord) -> GuestRun? {
        runs.first { $0.navigation.runtime == record }
    }
    var multipleGuests: Bool { slots.other != nil }
    var companion: MachineRecord? { slots.other?.navigation.runtime }
    private var hasCleanupFailure: Bool {
        runs.contains { if case .detachFailed = $0.state { return true }; return false }
    }

    @Published private var workspaceNotices: [URL: WorkspaceNotice] = [:]
    @Published private(set) var lastSaveTime: String?
    private func noticeTarget(for record: MachineRecord) -> WorkspaceNotice.Target? {
        WorkspaceNotice.Target(workspace: record.id, phone: record.settings.phoneFingerprint,
                               volume: record.settings.phoneVolumeID)
    }

    private func report(_ reason: String, phase: WorkspaceNotice.Phase, for record: MachineRecord) {
        guard let target = noticeTarget(for: record) else { return }
        let notice = WorkspaceNotice(target: target, phase: phase, reason: reason)
        workspaceNotices[record.id] = hasBinding ? notice : notice.afterLock()
    }

    func libraryNotice(for record: MachineRecord) -> String? {
        guard let notice = workspaceNotices[record.id], let matched,
              matched.fingerprint == record.settings.phoneFingerprint,
              notice.target == noticeTarget(for: record) else { return nil }
        return notice.message
    }

    private func restoreNotice(for pin: PhonePin) {
        var restored: [URL: WorkspaceNotice] = [:]
        for record in records where record.settings.phoneFingerprint == pin.fingerprint {
            restored[record.id] = workspaceNotices[record.id]?.afterLogin(matching: noticeTarget(for: record))
        }
        workspaceNotices = restored
        if let first = records.first(where: { restored[$0.id] != nil }) { navigation.select(first.id) }
    }

    @Published private(set) var approvalCode: String?
    @Published private(set) var records: [MachineRecord] = []
    @Published private(set) var hasUnidentifiedWorkspaces = false
    private var navigation: ManagerNavigation<MachineRecord> {
        get { active.navigation }
        set {
            objectWillChange.send()
            active.navigation = newValue
            updateWindow()
        }
    }
    var selection: URL? { navigation.selection }
    var runtime: MachineRecord? { navigation.runtime }
    @Published private(set) var backupInProgress = false
    private var backupController: VolumeBackupController?
    private var quitAfterBackup = false
    @Published private var backupWarnings = PhoneReports()

    fileprivate var reportLogin: PhoneReports.Login? {
        guard let matched, (try? requireNewWork()) != nil else { return nil }
        return PhoneReports.Login(phone: matched.fingerprint, binding: bindingID)
    }

    var backupWarning: PhoneReports.Presentation? {
        guard backupWarnings.count > 0, inLibrary else { return nil }
        return backupWarnings.first(for: reportLogin)
    }

    func acknowledgeBackupWarning(_ warning: PhoneReports.Presentation) {
        guard inLibrary else { return }
        backupWarnings.acknowledge(warning, current: reportLogin)
    }

    private var coldVolumes = Set<URL>()
    @Published private var discardingSnapshot: Task<Void, Never>?
    @Published var sidebarVisible = true
    private let managerToolbar = ManagerToolbar()
    private let modalLock = ModalLockTarget()
    private var shortcutMonitor: Any?
    private weak var lockMenuItem: NSMenuItem?
    private weak var trackingMenu: NSMenu?
    private var menuDepth = 0
    private var responderObservation: NSKeyValueObservation?
    private var focusKeys: GuestFocusKeys { display.keys }
    @Published private var focusedSession: UUID?
    var guestFocusEnabled: Bool { focusedSession == sessionID }
    @Published private(set) var inputID = UUID()
    @Published private(set) var storage: [URL: MachineStorage]?
    @Published private(set) var installation: InstallationPhase?
    @Published private var interruptedInstallation: InstallationDraft?
    @Published var editorSubmission: Task<Void, Never>?
    @Published var editor: MachineEditorTarget?
    @Published var showCreationIssue = false
    @Published var removal: MachineRecord?
    @Published var tool: DesktopTool?
    @Published private(set) var bindingIssue: String?
    @Published private(set) var verifyingBinding = false
    @Published private var matched: PhonePin?
    private let presence = PhoneAuthorization()
    private var bindingID = UUID()
    fileprivate var display: GuestKeyboardDisplay { active.display }
    fileprivate var viewport: GuestViewport { active.viewport }
    var metrics: GuestMetrics { active.metrics }
    private var spaceGesture = GuestSpaceGesture()
    private let gesturePrompt = GuestControlPrompt()
    let preferQuickSetup: Bool
    fileprivate let store: MachineStore
    private var window: NSWindow!
    private var workspace: Workspace? { active.workspace }
    private var phone: PhoneAuthorization { active.phone }
    private var disk: PhoneDisk? { active.disk }
    private var sessionSnapshot: SessionSnapshot? { active.snapshot }
    fileprivate var sessionID: UUID { active.id }
    private var resumeFullScreen: UUID? {
        get { active.resumeFullScreen }
        set { active.resumeFullScreen = newValue }
    }
    fileprivate var hasPendingCleanup: Bool { runs.contains { $0.hasPendingCleanup } }
    // Only one start, restore or installation request may be pending at once.
    private var requestID: UUID?
    private var unlocking: Task<Void, Never>?
    private var quitAfterClosing = false
    private var changingFullScreen = false
    private var probe: Probe?
    private var probeArguments: [String]?
    var hasTimeMedia: Bool { active.timeMedia != nil }
    var probing: Bool { probe != nil }
    @ViewBuilder var verificationStatus: some View {
        if matched != nil && !probing {
            VerificationStatus(read: presence.verificationStatus).id(bindingID)
        }
    }
    var workspaceVerification: (() async -> PhoneVerificationStatus?)? {
        guard case .running = state, !probing, matched != nil else { return nil }
        return phone.verificationStatus
    }
    var restoringSnapshot: Bool { runtime?.hasSavedSnapshot == true }
    var selected: MachineRecord? { records.first { $0.id == selection } }
    var hasBinding: Bool {
        guard let matched, presence.queue.sync(execute: { presence.isValid }) else { return false }
        return (try? store.phonePinData()) == matched.stored
    }
    var needsBinding: Bool {
        if case .locked = state { return !probing && matched == nil && !multipleGuests }
        return false
    }
    var canPair: Bool {
        needsBinding && !backupInProgress && !verifyingBinding && !hasPendingCleanup && installation == nil &&
            requestID == nil && unlocking == nil && workspace == nil && disk == nil
    }
    var inLibrary: Bool {
        guard navigation.page == .library, !probing, !hasPendingCleanup, hasBinding else { return false }
        switch state {
        case .locked: return runtime == nil
        case .running: return runtime != nil
        default: return false
        }
    }

    var showingSession: Bool {
        if probing { return true }
        guard runtime != nil, hasBinding else { return false }
        switch state {
        case .activating: return navigation.page == .starting
        case .running: return navigation.page == .desktop
        default: return false
        }
    }

    private var unobstructed: Bool {
        !backupInProgress && !quitAfterClosing && installation == nil && editorSubmission == nil &&
            discardingSnapshot == nil &&
            editor == nil && removal == nil && tool == nil && window?.attachedSheet == nil && NSApp.modalWindow == nil
    }

    private var idleLibrary: Bool {
        inLibrary && unobstructed && !VaultWarnings.shared.busy && !multipleGuests && runtime == nil && workspace == nil && disk == nil &&
            sessionSnapshot == nil && unlocking == nil && requestID == nil
    }

    var canSelect: Bool { inLibrary && unobstructed }

    var canControlDesktop: Bool {
        guard case .running = state else { return false }
        return navigation.page == .desktop && !probing && unobstructed && hasBinding
    }

    var canBrowse: Bool { canControlDesktop && !changingFullScreen && access?.busy != true }

    var canReturn: Bool { runtime != nil && canSelect && !changingFullScreen }
    func canReturn(to record: MachineRecord) -> Bool {
        guard canReturn, let run = run(for: record), case .running = run.state else { return false }
        return true
    }

    var canSwitchGuest: Bool {
        guard canBrowse, let other = slots.other, case .running = other.state else { return false }
        return other.navigation.page == .library
    }

    @objc func switchGuest() {
        guard canSwitchGuest, let other = slots.other, let record = other.navigation.runtime,
              workspace?.canDisplay == true else { return }
        pauseGuestCapture()
        detachDisplay()
        guard navigation.browse() else { return }
        resumeFullScreen = window.styleMask.contains(.fullScreen) ? sessionID : nil
        returnToGuest(record)
    }

    @objc func browseMachines() {
        guard canBrowse, let workspace else { return }
        guard workspace.canDisplay else { return clearBinding(nil) }
        pauseGuestCapture()
        detachDisplay()
        sidebarVisible = true
        guard navigation.browse() else { return }
        resumeFullScreen = window.styleMask.contains(.fullScreen) ? sessionID : nil
        if resumeFullScreen != nil { window.toggleFullScreen(nil) }
    }

    @objc func returnToDesktop() {
        if let selected, run(for: selected) != nil { return returnToGuest(selected) }
        if let runtime { returnToGuest(runtime) }
    }

    func returnToGuest(_ record: MachineRecord) {
        guard canReturn(to: record), let run = run(for: record), let machine = run.workspace,
              run.navigation.page == .library else { return }
        guard machine.canDisplay, run.disk.map(record.matches) == true, hasBinding else { return clearBinding(nil) }
        guard slots.focus(run) else { return }
        presentDesktop(record, workspace: machine, entry: .userReturn)
    }

    private func presentDesktop(_ record: MachineRecord, workspace: Workspace,
                                entry: ManagerNavigation<MachineRecord>.Entry) {
        let live = self.workspace === workspace && hasBinding && disk.map(record.matches) == true &&
            workspace.canDisplay
        guard navigation.showDesktop(for: record, live: live, entry: entry) else {
            if !live { clearBinding(nil) }
            return
        }
        showCreationIssue = false
        display.virtualMachine = workspace.machine
        display.isHidden = false
        if case .userReturn = entry, resumeFullScreen == sessionID, !window.styleMask.contains(.fullScreen) {
            window.toggleFullScreen(nil)
        }
        resumeFullScreen = nil
        focusDesktop()
    }

    func focusDesktop() {
        let session = sessionID
        DispatchQueue.main.async { [weak self] in
            guard let self, sessionID == session, navigation.page == .desktop, unobstructed,
                  display.window === window, !display.isHidden else { return }
            guard hasBinding, workspace?.canDisplay == true else { return clearBinding(nil) }
            window.makeFirstResponder(display)
            updateLockEquivalent()
            updateGuestCapture()
        }
    }

    private func detachDisplay() {
        gesturePrompt.cancel()
        // On revocation detach immediately. Never synthesize releases into an invalid guest.
        spaceGesture.reset()
        display.capturesSystemKeys = false
        focusKeys.discard()
        viewport.hidePad()
        if focusedSession != nil { focusedSession = nil }
        display.isHidden = true
        window?.makeFirstResponder(nil)
        display.virtualMachine = nil
        updateLockEquivalent()
    }

    var canRestoreVolume: Bool { canManage && !hasUnidentifiedWorkspaces }

    func canExportVolume(_ record: MachineRecord) -> Bool {
        guard canManage, records.contains(record), record.problem == nil, !record.hasSavedSnapshot,
              record.isEncrypted, record.settings.passwordCheck == nil, record.settings.phoneFormat == .ga05,
              let volume = record.settings.phoneVolumeID, volume.count == 32, volume.contains(where: { $0 != 0 }),
              let matched, record.settings.phoneFingerprint == matched.fingerprint else { return false }
        return coldVolumes.contains(record.id)
    }

    func exportVolume(_ record: MachineRecord) {
        guard canExportVolume(record) else { return }
        beginVolumeBackup(.export(record))
    }

    func restoreVolume() {
        guard canRestoreVolume else { return }
        beginVolumeBackup(.restore)
    }

    private func beginVolumeBackup(_ action: BackupJob.Action) {
        guard canManage, backupController == nil, let window, let matched,
              let epoch = PhonePower.shared.currentEpoch else { return }
        let login = bindingID
        let controller = VolumeBackupController(action: action, window: window, store: store,
            pin: matched, epoch: epoch, lockApplication: { [weak self] in
                guard let self, self.bindingID == login else { return }
                self.lockApplication()
            }, completion: { [weak self] restored, warning in
                guard let self else { return }
                self.backupController = nil
                self.backupInProgress = false
                // Cleanup can finish after lock. Keep only the sanitized notice
                // for the original phone, never the previous job or its URL.
                if let warning {
                    self.backupWarnings.append(warning, phone: matched.fingerprint)
                }
                let quitting = self.quitAfterBackup
                self.quitAfterBackup = false
                if quitting && warning == nil {
                    DispatchQueue.main.async { NSApp.terminate(nil) }
                    return
                }
                guard self.bindingID == login, self.hasBinding, self.inLibrary else { return }
                do {
                    try self.reloadLibrary(selecting: restored?.id)
                    if let restored {
                        guard self.records.contains(restored) else { throw backupChanged }
                        self.workspaceNotices[restored.id] = nil
                    }
                } catch {
                    if restored != nil {
                        self.backupWarnings.append(BackupPublicationUnconfirmed(exporting: false).localizedDescription,
                                                   phone: matched.fingerprint)
                    }
                    self.clearBinding("无法确认工作区列表，请重新验证。")
                }
            })
        backupController = controller
        backupInProgress = true
        controller.present()
    }

    private func cancelVolumeBackup() { backupController?.dismiss() }

    @objc func exportSelectedVolume() {
        guard let selected, canExportVolume(selected) else { return }
        exportVolume(selected)
    }

    @objc func restoreBackup() {
        guard canRestoreVolume else { return }
        restoreVolume()
    }

    func requireNewWork() throws {
        guard let matched, hasBinding, let epoch = PhonePower.shared.currentEpoch else { throw PhoneError.order }
        try PhoneContinuationGroup.shared.requireNewWork(in: epoch, phone: matched.fingerprint)
    }

    func beginLocalChange() throws -> PhoneContinuationGroup.PresenceIntent {
        guard let matched, hasBinding, let epoch = PhonePower.shared.currentEpoch else { throw PhoneError.order }
        return try PhoneContinuationGroup.shared.beginIntent(in: epoch, phone: matched.fingerprint)
    }

    func canLaunch(_ record: MachineRecord) -> Bool {
        guard record.isPhoneDisk, record.problem == nil, selected == record, canSelect,
              !changingFullScreen, !multipleGuests, !VaultWarnings.shared.busy, requestID == nil,
              unlocking == nil, (try? requireNewWork()) != nil else { return false }
        if let current = runtime {
            guard case .running = state, access?.busy != true, !record.sharesDisk(with: current),
                  workspace?.canDisplay == true else { return false }
            return true
        }
        return idleLibrary
    }

    private func checkResources(_ record: MachineRecord, alongside current: MachineRecord?) throws {
        try record.settings.validateResources()
        guard let current else { return }
        try current.settings.validateResources()
        guard !record.sharesDisk(with: current) else { throw LabError("该系统盘已在运行。") }
    }

    var canManage: Bool {
        idleLibrary && (try? requireNewWork()) != nil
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

    @objc func lockApplication() {
        guard !probing else { return }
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
        guard canPair else { return }
        do {
            if let candidate {
                guard let previous, canPair, try store.phonePinData() == previous else { throw PhoneError.pairing }
                try candidate.requireSameDevice(as: PhonePin(stored: previous))
            }
            let pin = try candidate ?? store.phonePin()
            guard disk == nil, workspace == nil else { throw PhoneError.order }
            guard let epoch = PhonePower.shared.currentEpoch else { throw PhoneError.order }
            let token = UUID()
            bindingID = token
            bindingIssue = nil
            verifyingBinding = true
            if pin.isBluetooth, pin.bluetoothPorts == nil {
                PhoneBluetooth.shared.stop()
                PhoneBluetooth.shared.prepare(material: pin.material, ticket: nil) { [weak self] result in
                    guard let self, bindingID == token, verifyingBinding else { return }
                    do {
                        let peer = try result.get()
                        guard peer.receipt == nil, PhonePower.shared.accepts(epoch),
                              try store.phonePinData() == (previous ?? pin.stored) else { throw PhoneError.pairing }
                        let route = try BluetoothPorts(control: peer.controlPort, data: peer.dataPort)
                        let active = try PhonePin(bluetooth: pin.material, ports: route)
                        try connectPresence(active, replacing: previous, token: token, epoch: epoch)
                    } catch { clearBinding(error.localizedDescription) }
                }
                return
            }
            try connectPresence(pin, replacing: previous, token: token, epoch: epoch)
        } catch { clearBinding(error.localizedDescription) }
    }

    func cancelBindingVerification() {
        if verifyingBinding { clearBinding("已取消验证。") }
    }

    private func connectPresence(_ pin: PhonePin, replacing previous: Data?, token: UUID, epoch: UUID) throws {
        if pin.isBluetooth {
            PhoneBluetooth.shared.onDisconnect = { [weak self] in
                guard let self, bindingID == token else { return }
                PhonePower.shared.revoke(ifCurrent: epoch)
                clearBinding(PhoneBluetooth.shared.disconnectReason ?? "蓝牙已断开，请重新验证。")
            }
        } else {
            PhoneBluetooth.shared.stop()
        }
        let scope = try PhoneProof.randomBytes()
        presence.connect(pin: pin, workspace: scope, permission: .presence, requiring: epoch, prompt: { _ in }, approved: { [weak self] in
                guard let self, bindingID == token else { return }
                verifyingBinding = false
                do {
                    guard presence.queue.sync(execute: { self.presence.isValid }) else { throw PhoneError.order }
                    if let previous, pin.stored != previous {
                        try store.updatePhonePin(pin, replacing: previous)
                    }
                    try presence.monitorBinding(store)
                    if let draft = interruptedInstallation, draft.phoneFingerprint != pin.fingerprint {
                        interruptedInstallation = nil
                    }
                    lastSaveTime = nil
                    matched = pin
                    guard hasBinding else { throw PhoneError.pairing }
                    if let arguments = probeArguments { try startProbe(arguments) }
                    else {
                        navigation.unlock()
                        try reloadLibrary()
                        try presence.libraryReady(epoch: epoch)
                        restoreNotice(for: pin)
                    }
                } catch {
                    clearBinding(matched == nil ? error.localizedDescription : "无法确认工作区列表，请重新验证。")
                }
            }, rejected: { [weak self] reason in
                guard let self, bindingID == token else { return }
                clearBinding(reason)
            })
    }

    func clearBinding(_ reason: String?) {
        let wasUnlocked = matched != nil
        if wasUnlocked { PhonePower.shared.revoke() }
        bindingID = UUID()
        matched = nil
        // The presence callback can invalidate the launch request before its
        // rejection callback arrives. Capture the original record while available.
        if navigation.page == .starting, let runtime, workspaceNotices[runtime.id] == nil {
            report("操作已中断", phase: restoringSnapshot ? .restoring : .starting, for: runtime)
        }
        workspaceNotices = workspaceNotices.compactMapValues { $0.afterLock() }
        resumeFullScreen = nil
        showCreationIssue = false
        // Neither display can outlive its common login. Detach both before
        // beginning cleanup; a snapshot on one VM must not delay the other.
        navigation.lock()
        detachDisplay()
        if let other = slots.other {
            other.navigation.lock()
            other.display.isHidden = true
            other.display.capturesSystemKeys = false
            other.display.virtualMachine = nil
            other.display.keys.discard()
            other.resumeFullScreen = nil
        }
        coldVolumes.removeAll()
        records = []
        storage = nil
        hasUnidentifiedWorkspaces = false
        inputID = UUID()
        approvalCode = nil
        verifyingBinding = false
        bindingIssue = reason
        discardingSnapshot?.cancel()
        discardingSnapshot = nil
        cancelVolumeBackup()
        for run in runs { closeAccess(run) }
        editorSubmission?.cancel()
        editor = nil
        removal = nil
        lockTools()
        dismissPanels(replaceContent: wasUnlocked)
        presence.queue.sync { presence.reset() }
        PhoneBluetooth.shared.onDisconnect = nil
        PhoneBluetooth.shared.stop()
        if let probe { probe.abort(reason ?? "安全机已断开"); return }
        if probeArguments != nil {
            fputs("测量需要已绑定且在线的安全机：\(reason ?? "连接失败")\n", stderr)
            exit(1)
        }
        slots.other?.workspace?.disconnect(silent: false)
        if requestID != nil && unlocking == nil && workspace == nil {
            // No VM owns this pending approval. Invalidate queued callbacks too.
            requestID = nil
            phone.queue.sync { phone.reset() }
            returnToLibrary(active)
        } else if canDisconnect || installation != nil || unlocking != nil {
            disconnect(silent: false)
        }
    }

    private func dismissPanels(replaceContent: Bool) {
        trackingMenu?.cancelTracking()
        if let modal = NSApp.modalWindow {
            if let picker = modal as? NSSavePanel { picker.cancel(nil) }
            else { NSApp.abortModal() }
            modal.orderOut(nil)
        }
        // SwiftUI sheets, nested alerts and AppKit pickers have separate windows.
        func dismissSheets(on parent: NSWindow) {
            for sheet in parent.sheets {
                dismissSheets(on: sheet)
                sheet.orderOut(nil)
                if sheet.sheetParent === parent { parent.endSheet(sheet, returnCode: .cancel) }
            }
        }
        guard let window else { return }
        dismissSheets(on: window)
        guard replaceContent else { return }
        // Drop any field editors, popovers and cached view state synchronously.
        window.contentView = NSHostingView(rootView: Panel(desktop: self))
    }

    var canPresentVault: Bool {
        guard !probing, unobstructed, matched != nil, access?.busy != true, (try? requireNewWork()) != nil else { return false }
        if case .running = state {
            return phone.queue.sync { phone.isValid }
        }
        return idleLibrary
    }

    @objc func openVault() {
        guard canPresentVault, let epoch = PhonePower.shared.currentEpoch, let matched, requestNewWork() else { return }
        let login = PhoneReports.Login(phone: matched.fingerprint, binding: bindingID)
        tool = DesktopTool(login: login, id: epoch, pin: matched)
    }

    private var isolated: Bool {
        guard !backupInProgress, !VaultWarnings.shared.busy else { return false }
        if case .installing = installation { return false }
        return unlocking == nil && runs.allSatisfy { $0.isolated }
    }

    var disconnectTitle: String {
        if multipleGuests { return "全部锁定" }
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
        if !probing, expected != nil {
            // Boot and restore with only the signed utility. A phone-approved
            // read-only folder is attached to the live device for one session.
            let helper = try WorkspaceAccess.guestHelper()
            let share = VZVirtioFileSystemDeviceConfiguration(tag: VZVirtioFileSystemDeviceConfiguration.macOSGuestAutomountTag)
            var utilities = [
                WorkspaceFolder.helper: VZSharedDirectory(url: helper, readOnly: true),
                WorkspaceFolder.monitorHelper: VZSharedDirectory(url: try WorkspaceAccess.guestHelper(kind: .monitor), readOnly: true)
            ]
            if expected?.settings.setup != nil {
                utilities[WorkspaceFolder.setupHelper] = VZSharedDirectory(
                    url: try WorkspaceAccess.guestHelper(kind: .setup), readOnly: true)
            }
            share.share = VZMultipleDirectoryShare(directories: utilities)
            config.directorySharingDevices = [share]
            config.socketDevices = [VZVirtioSocketDeviceConfiguration()]
            if #available(macOS 27.0, *) { config.usbControllers = [VZXHCIControllerConfiguration()] }
            try config.validate()
        }
        try active.timeMedia?.attach(to: config)
        if sessionSnapshot != nil {
            do { try config.validateSaveRestoreSupport() }
            catch { throw LabError("此配置不支持保存快照。请关闭附加设备或将冻结策略改为立即停机。") }
        }
        if let expected { try store.requireCurrent(expected, volume: volume) }
        let run = active
        if let platform = config.platform as? VZMacPlatformConfiguration {
            let hardware = GuestHardware(identifier: platform.machineIdentifier.dataRepresentation,
                                         address: config.networkDevices.first?.macAddress.string)
            if let other = slots.other {
                guard let current = other.hardware, !hardware.conflicts(with: current) else {
                    throw LabError("两台虚拟机的硬件标识或网络地址相同，无法同时启动。")
                }
            }
            run.hardware = hardware
        } else if !probing { throw PhoneError.order }
        let session = UUID()
        run.id = session
        let authority: RuntimeAuthorization = probing ? MockAuthorization() : phone
        return Workspace(configuration: config, phone: authority, disk: disk, snapshot: sessionSnapshot,
                         screenDetached: { [weak self, weak run] in
            guard let self, let run, run.id == session else { return false }
            return run.display.isHidden && run.display.virtualMachine == nil && window.firstResponder !== run.display
        }, networkChanged: { [weak self, weak run] error in
            guard let self, let run, run.id == session, case .running = run.state else { return }
            run.networkError = error
            self.objectWillChange.send()
        }) { [weak self, weak run] next in
            guard let self, let run, run.id == session, runs.contains(where: { $0 === run }) else { return }
            show(next, record: expected, run: run)
        }
    }

    static func main() {
        RuntimeGuard.handleCommand()
        let bundled = Bundle.main.bundleURL.pathExtension == "app" &&
            Bundle.main.object(forInfoDictionaryKey: "GrapheneAnchorLabCLI") as? Bool != true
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
        window.title = "GrapheneAnchor"
        window.tabbingMode = .disallowed
        window.sharingType = .none
        window.isRestorable = false
        window.contentMinSize = NSSize(width: 820, height: 540)
        window.collectionBehavior = .fullScreenPrimary
        window.delegate = self
        window.contentView = NSHostingView(rootView: Panel(desktop: self))
        window.center()
        for name in [NSWorkspace.willSleepNotification, NSWorkspace.didWakeNotification,
                     NSWorkspace.screensDidSleepNotification, NSWorkspace.sessionDidResignActiveNotification] {
            NSWorkspace.shared.notificationCenter.addObserver(self, selector: #selector(hostChanged(_:)), name: name, object: nil)
        }
        if probeArguments == nil {
            window.toolbarStyle = .unified
            responderObservation = window.observe(\.firstResponder) { [weak self] _, _ in
                MainActor.assumeIsolated { self?.updateGuestCapture() }
            }
            installMenu()
            updateWindow()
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
        active.workspace = machine
        window.orderFront(nil)
        copy.start(machine)
    }

    @objc private func hostChanged(_ notification: Notification) {
        let sleep = notification.name == NSWorkspace.willSleepNotification || notification.name == NSWorkspace.didWakeNotification
        hostInactive(sleep: sleep)
    }

    private func hostInactive(sleep: Bool = true) {
        let targets = runs.map { ($0, $0.id) }
        PhonePower.shared.revoke()
        clearBinding("主机状态已改变，请重新验证安全机。")
        // Use the same loss path for a locked screen and impending sleep.
        // Reserve cleanup time within PhonePower's existing eight-second limit.
        if sleep, !probing {
            for (run, id) in targets where run.workspace != nil {
                DispatchQueue.main.asyncAfter(deadline: .now() + 5) { [weak self, weak run] in
                    guard let self, let run, run.id == id else { return }
                    self.discardWorkspace(run)
                }
            }
        }
    }

    private func lockTools() {
        NotificationCenter.default.post(name: Notification.Name("GrapheneAnchor.lock"), object: nil)
        tool = nil
    }

    private func reloadLibrary(selecting preferred: URL? = nil) throws {
        guard inLibrary, runtime == nil, !backupInProgress, let matched else { throw PhoneError.pairing }
        if preferred == nil { try requireNewWork() }
        let snapshot = try store.machines()
        let updated = snapshot.filter { $0.problem == nil && (!$0.isPhoneDisk || $0.settings.phoneFingerprint == matched.fingerprint) }
        let identity = try MacIdentity.load(pin: matched)
        // Cache for rendering only. Preparation and final publication each
        // independently revalidate the record and signed disk identity.
        coldVolumes = Set(updated.compactMap { record in
            guard record.settings.phoneFormat == .ga05, !record.hasSavedSnapshot,
                  ColdVolume.isEligible(record, identity: identity) else { return nil }
            return record.id
        })
        guard hasBinding else { throw PhoneError.pairing }
        if preferred == nil { try requireNewWork() }
        hasUnidentifiedWorkspaces = snapshot.contains { $0.problem != nil }
        let id = preferred ?? selection
        if updated != records {
            storage = nil
            records = updated
            inputID = UUID()
        }
        navigation.select(updated.first { $0.id == id }?.id ?? updated.first { $0.isPhoneDisk && $0.problem == nil }?.id ?? updated.first?.id)
    }

    func applicationWillResignActive(_ notification: Notification) {
        gesturePrompt.cancel()
        pauseGuestCapture()
    }

    func applicationDidBecomeActive(_ notification: Notification) {
        if matched != nil && !hasBinding { clearBinding("安全机身份或连接已更改。") }
        if guestFocusEnabled { focusDesktop() }
        guard canManage else { return }
        do { try reloadLibrary() }
        catch { NSAlert(error: error).beginSheetModal(for: window) }
    }

    // A timed proof temporarily disallows a new storage scan. The list can
    // stay visible across both transitions without changing its records.
    func observeLibrary() async {
        let login = bindingID
        var last: Bool?
        while !Task.isCancelled, login == bindingID, inLibrary {
            let ready = (try? requireNewWork()) != nil
            if let last, last != ready {
                objectWillChange.send()
                window.toolbar?.validateVisibleItems()
            }
            last = ready
            if ready, storage == nil, runtime == nil, !backupInProgress { await measureStorage() }
            do { try await Task.sleep(for: .seconds(1)) } catch { return }
        }
    }

    private func measureStorage() async {
        guard storage == nil, inLibrary, runtime == nil, !backupInProgress,
              let epoch = PhonePower.shared.currentEpoch, let fingerprint = matched?.fingerprint,
              (try? requireNewWork()) != nil else { return }
        let measurement = StorageMeasurement(records: records, binding: bindingID)
        let (sizes, checked) = await Task.detached(priority: .utility) { [store] in
            var result: [URL: MachineStorage] = [:]
            var checked = 0
            for record in measurement.records {
                guard (try? PhoneContinuationGroup.shared.requireNewWork(in: epoch, phone: fingerprint)) != nil else { break }
                if record.problem == nil { result[record.id] = try? store.storage(for: record) }
                checked += 1
            }
            return (result, checked)
        }.value
        guard !Task.isCancelled, inLibrary, runtime == nil, PhonePower.shared.accepts(epoch),
              measurement.accepts(records: records, binding: bindingID,
                                  authorized: (try? requireNewWork()) != nil, checked: checked)
        else { return }
        storage = sizes
    }

    func select(_ id: URL?) {
        guard let id, id != selection, canSelect, let record = records.first(where: { $0.id == id }) else { return }
        // Returning to an already running guest needs no new authorization, even
        // during timed verification. Editing and starting still require the phone.
        if let existing = run(for: record) {
            guard isRunning(record), existing.workspace?.canDisplay == true else { return }
        } else if !requestNewWork() { return }
        navigation.select(id)
        inputID = UUID()
    }

    func supportsSetup(_ record: MachineRecord) -> Bool {
        !multipleGuests && !backupInProgress && MachineStore.supportsQuickSetup && (try? requireNewWork()) != nil && store.hasPendingFirstBoot(at: record.folder)
    }

    @objc func createMachine() {
        guard idleLibrary, requestNewWork() else { return }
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
        guard idleLibrary, requestNewWork(), let selected, selected.problem == nil, selected.isPhoneDisk else { return }
        inputID = UUID()
        editor = MachineEditorTarget(record: selected)
    }

    @objc private func revealSelectedDisk() {
        if let selected { reveal(selected, disk: true) }
    }

    func reveal(_ record: MachineRecord, disk: Bool) {
        guard idleLibrary, requestNewWork(), record.problem == nil, records.contains(record) else { return }
        do {
            try store.requireCurrent(record)
            guard idleLibrary, requestNewWork(), records.contains(record) else { return }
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
        guard idleLibrary, requestNewWork(), record.problem == nil, records.contains(record) else { return }
        inputID = UUID()
        removal = record
    }

    func deletePermanently(_ record: MachineRecord, password: String, confirmationID: UUID,
                           intent: PhoneContinuationGroup.PresenceIntent) async throws {
        func validateRemoval() throws {
            try Task.checkCancellation()
            guard inputID == confirmationID, removal == record, inLibrary, !backupInProgress, workspace == nil, disk == nil,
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
            if selected != previous { workspaceNotices[record.id] = nil }
            throw failure
        }
        records.remove(at: index)
        storage?[record.id] = nil
        if selection == record.id {
            navigation.select(records.first { $0.problem == nil }?.id ?? records.first?.id)
            workspaceNotices[record.id] = nil
        }
        removal = nil
    }

    func save(_ settings: MachineSettings, target: MachineEditorTarget, source: ImageChoice,
              intent: PhoneContinuationGroup.PresenceIntent?) async throws {
        try Task.checkCancellation()
        try requireNewWork()
        guard let epoch = PhonePower.shared.currentEpoch, inLibrary, !backupInProgress, let matched, workspace == nil, disk == nil,
              target.id == editor?.id, removal == nil, installation == nil else {
            throw LabError("工作区正在使用中。")
        }
        let record: MachineRecord
        if let original = target.record {
            if original.hasSavedSnapshot && (settings.sharedNetwork != original.settings.sharedNetwork ||
                settings.effectiveFreezePolicy != original.settings.effectiveFreezePolicy) {
                throw LabError("请先恢复或删除快照。")
            }
            guard let intent else { throw PhoneError.order }
            let group = PhoneContinuationGroup.shared
            try await group.waitForNormalPresence(intent)
            func validateEdit() throws {
                guard editor?.id == target.id, editor?.record == original, records.contains(original),
                      inLibrary, !backupInProgress, workspace == nil, disk == nil, unlocking == nil, requestID == nil,
                      removal == nil, tool == nil, installation == nil else { throw PhoneError.order }
                try requireNewWork()
                try group.requireFresh(intent)
            }
            try validateEdit()
            record = try store.save(settings, for: original, authorize: validateEdit)
        } else {
            try settings.validateResources()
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
                record = try await installer.install(store: store, source: local, settings: creation, epoch: epoch, connectedPin: matched, prompt: { [weak self] code in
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
        workspaceNotices[record.id] = nil
        inputID = UUID()
        editor = nil
    }

    func authorize(_ record: MachineRecord, guestPassword: String?, includeTimeTool: Bool) throws {
        try requireNewWork()
        guard let epoch = PhonePower.shared.currentEpoch, hasBinding, !probing, tool == nil, editor == nil, removal == nil, installation == nil, unlocking == nil, requestID == nil, selected == record,
              record.isPhoneDisk, record.problem == nil else { throw LabError("工作区已变更或不支持手机授权。") }
        guard canLaunch(record) else { throw LabError("工作区正在使用中，或当前无法再启动一台。") }
        try store.requireCurrent(record)
        if record.hasSavedSnapshot {
            guard guestPassword == nil, !includeTimeTool, record.settings.effectiveFreezePolicy == .snapshot else {
                throw LabError("快照与工作区设置不匹配。")
            }
        }
        if includeTimeTool && record.settings.effectiveFreezePolicy == .snapshot {
            throw LabError("保存快照时不能附带时间设置盘。")
        }
        guard let pin = matched, try store.phonePinData() == pin.stored else { throw PhoneError.pairing }
        try record.settings.requirePhone(pin)
        try checkResources(record, alongside: runtime)
        let scope = try record.authorizationScope()
        var options: VZMacOSVirtualMachineStartOptions?
        if let guestPassword {
            guard supportsSetup(record) else { throw LabError("无法确认首次开机，请重新打开应用。") }
            options = try MachineStore.quickStartOptions(password: guestPassword, settings: record.settings)
        }
        try requireNewWork()
        // Reserve both the volume and the guest slot before the asynchronous phone prompt.
        if runtime != nil {
            let next = GuestRun()
            next.navigation.unlock()
            next.navigation.select(record.id)
            guard next.navigation.begin(record), slots.add(next) else { throw PhoneError.order }
        } else {
            guard navigation.begin(record) else { throw PhoneError.order }
        }
        let operation: WorkspaceNotice.Phase = record.hasSavedSnapshot ? .restoring : .starting
        let request = UUID()
        requestID = request
        lastSaveTime = nil
        workspaceNotices[record.id] = nil
        approvalCode = ""
        state = .activating
        let permission = record.settings.phoneFormat.openPermission
        phone.connect(pin: pin, workspace: scope, permission: permission, requiring: epoch, prompt: { [weak self] code in
            guard self?.requestID == request else { return }
            self?.approvalCode = code
        }, approved: { [weak self] in
            guard let self, requestID == request else { return }
            approvalCode = nil
            do {
                try requireNewWork()
                try store.requireCurrent(record)
                let link = try phone.diskLink(for: scope)
                guard link.permission == permission, link.phoneFingerprint == record.settings.phoneFingerprint else {
                    throw LabError("安全机或打开授权与 \(record.settings.phoneFormat.rawValue) 系统盘不符。")
                }
                openAuthorized(record, link: link, options: options, includeTimeTool: includeTimeTool, request: request)
            } catch {
                phone.queue.sync { self.phone.reset() }
                requestID = nil
                report(error.localizedDescription, phase: operation, for: record)
                returnToLibrary(active)
            }
        }, rejected: { [weak self] reason in
            guard let self, requestID == request else { return }
            requestID = nil
            approvalCode = nil
            report(reason, phase: operation, for: record)
            if unlocking != nil {
                clearBinding("启动或恢复授权已失效，请重新验证。")
            } else {
                returnToLibrary(active)
            }
        })
    }

    private func openAuthorized(_ record: MachineRecord, link: PhoneBlockLink,
                                options: VZMacOSVirtualMachineStartOptions?, includeTimeTool: Bool, request: UUID) {
        state = .activating
        unlocking = Task { [self] in
            defer {
                unlocking = nil
                finishPendingQuit()
            }
            do {
                try Task.checkCancellation()
                try requireNewWork()
                guard let epoch = PhonePower.shared.currentEpoch, let activePin = matched else { throw PhoneError.order }
                let fingerprint = activePin.fingerprint
                try checkResources(record, alongside: companion)
                // Prepare snapshot storage before consuming a clean shutdown stamp.
                if record.settings.effectiveFreezePolicy == .snapshot {
                    active.snapshot = try await Task.detached {
                        try SessionSnapshot(memorySize: record.settings.memoryBytes)
                    }.value
                    try Task.checkCancellation()
                    try requireNewWork()
                    guard requestID == request else { throw PhoneError.order }
                }
                active.disk = try await Task.detached { [store] in
                    try store.requireCurrent(record)
                    try PhoneContinuationGroup.shared.requireNewWork(in: epoch, phone: fingerprint)
                    try link.check()
                    try ColdVolume.invalidate(record)
                    try store.requireCurrent(record)
                    try link.check()
                    return try PhoneDisk(in: record.folder, link: link) { stamp in
                        try link.check()
                        guard try store.phonePinData() == activePin.stored else { throw PhoneError.pairing }
                        let stopped = try store.stoppedRecord(after: record)
                        try ColdVolume.markPersisted(stopped, identity: MacIdentity.load(pin: activePin), expected: stamp)
                    }
                }.value
                try Task.checkCancellation()
                guard let disk, record.matches(disk) else { throw PhoneError.order }
                if record.settings.effectiveFreezePolicy == .snapshot {
                    try requireNewWork()
                    guard let pending = sessionSnapshot else { throw PhoneError.order }
                    try Task.checkCancellation()
                    try await Task.detached { [store] in
                        try store.requireCurrent(record)
                        let destination = record.hasSavedSnapshot ? try pending.destination() : nil
                        try disk.prepareSnapshot(for: record, restoringTo: destination) {
                            try link.check()
                            try PhoneContinuationGroup.shared.requireNewWork(in: epoch, phone: fingerprint)
                        }
                        if destination != nil {
                            try pending.seal(before: .now + .seconds(2))
                        }
                        try link.check()
                    }.value
                    try Task.checkCancellation()
                    guard requestID == request else { throw PhoneError.order }
                }
                try store.requireCurrent(record)
                if includeTimeTool {
                    active.timeMedia = try await Task.detached { try GuestTimeMedia(settings: record.settings) }.value
                    try Task.checkCancellation()
                    guard requestID == request else { throw PhoneError.order }
                }
                try start(record, options: options)
            } catch let failure as PlatformCleanupFailure {
                blockUntilCleanup(failure)
            } catch {
                finishSession(active, record: record, reason: Task.isCancelled ? "授权已撤销，未启动。" : error.localizedDescription)
            }
        }
    }

    private func start(_ record: MachineRecord, options: VZMacOSVirtualMachineStartOptions?) throws {
        try requireNewWork()
        guard runtime == record, phone.queue.sync(execute: { phone.isValid }) else { throw LabError("手机授权已失效。") }
        do {
            let prepared = try makeWorkspace(at: record.folder, sharedNetwork: record.settings.sharedNetwork, expected: record)
            try requireNewWork()
            active.workspace = prepared
        } catch {
            active.timeMedia = nil
            throw error
        }
        state = .activating
        requestID = nil
        active.networkError = nil
        workspaceNotices[record.id] = nil
        if !window.styleMask.contains(.fullScreen) { window.toggleFullScreen(nil) }
        workspace?.authorize(startOptions: options, restoring: record.hasSavedSnapshot) { [store] in store.finishFirstBoot(at: record.folder) }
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

    private func closeAccess(_ run: GuestRun) {
        run.metrics.reading = nil
        run.busyChanges = nil
        run.access?.shutdown()
        run.access = nil
    }

    private func startAccess(_ workspace: Workspace) throws {
        let run = active
        guard !probing, access == nil else { return }
        guard let epoch = PhonePower.shared.currentEpoch, let pin = matched, let disk else { throw PhoneError.order }
        let session = sessionID
        let setup = runtime?.settings.setup.map { SetupOffer(plan: $0, network: runtime?.settings.sharedNetwork == true) }
        run.access = try WorkspaceAccess(workspace: workspace, window: window, pin: pin, volume: disk.id,
                                     epoch: epoch, disk: phone, library: store.root, cleanup: run.folderCleanup,
                                     setup: setup, canAttachUSB: { [weak self, weak run] in
            guard let self, let run, self.active === run else { return false }
            return self.slots.other?.access?.attached == nil && self.slots.other?.access?.busy != true
        }) { [weak self, weak workspace] in
            guard let self, let workspace, sessionID == session, self.workspace === workspace,
                  case .running = state, tool == nil, hasBinding, navigation.page == .desktop else { return false }
            return true
        }
        run.busyChanges = run.access?.$busy.dropFirst().sink { [weak self] _ in
            self?.objectWillChange.send()
        }
        try phone.workspaceRunning(volume: disk.id, epoch: epoch)
        if let settings = runtime?.settings {
            metrics.reading = nil
            workspace.listenForMetrics(memory: settings.memoryBytes, epoch: epoch) { [weak self, weak workspace, weak run] reading in
                guard let self, let workspace, let run, run.workspace === workspace,
                      run.id == session, case .running = run.state, self.matched != nil,
                      PhonePower.shared.accepts(epoch), reading.isCurrent(at: .now) else { return }
                run.metrics.reading = reading
            }
        }
        if let setup {
            workspace.offerSetup(setup, epoch: epoch, fingerprint: pin.fingerprint)
        }
    }

    private func canRetainVault(on next: LabState) -> Bool {
        guard case .securing = next, let peer = slots.other, case .running = peer.state,
              peer.workspace?.canDisplay == true else { return false }
        return (try? requireNewWork()) != nil
    }

    private func show(_ next: LabState, record: MachineRecord?, run: GuestRun) {
        guard let workspace = run.workspace else { return }
        if case .securing = run.state {
            if case .stopped(let reason) = next { finishSession(run, record: record, reason: reason) }
            return
        }
        if case .running = next {
            guard active === run, hasBinding else { return clearBinding(nil) }
            state = next
            run.reachedRunning = true
            if probing {
                display.virtualMachine = workspace.machine
                display.isHidden = false
            } else {
                guard let record, runtime == record else { return clearBinding(nil) }
                do { try startAccess(workspace) }
                catch { return clearBinding("无法接通工作区，请重新验证。") }
                presentDesktop(record, workspace: workspace, entry: .started)
            }
        } else {
            closeAccess(run)
            if run === active {
                detachDisplay()
                // Independent vault transfers belong to the Mac login. The
                // survivor keeps that login when this guest shuts down cleanly.
                if !canRetainVault(on: next) { lockTools() }
            }
            setState(next, for: run)
            if !probing, matched != nil {
                switch next {
                case .freezing, .overdue, .failed, .stopping: clearBinding(nil)
                default: break
                }
            }
        }
        if case .paused(let report) = next, !probing, let elapsed = report.saveDuration {
            if lastSaveTime != "快照未保存" {
                lastSaveTime = String(format: "快照已保存 · %.2f 秒", elapsed / .seconds(1))
            }
            bindingIssue = nil
            finishSession(run, record: record, reason: nil)
            return
        }
        probe?.observe(next, workspace: workspace, display: display)
        if !probing {
            switch next {
            case .stopped(let reason): finishSession(run, record: record, reason: reason)
            case .locked: finishSession(run, record: record, reason: nil)
            default: break
            }
        }
    }

    private func finishSession(_ run: GuestRun, record: MachineRecord?, reason: String?) {
        closeAccess(run)
        if reason != nil, run.reachedRunning, run.snapshot != nil {
            lastSaveTime = "快照未保存"
            cancelPendingQuit()
        }
        run.phone.queue.sync { run.phone.reset() }
        run.phone = PhoneAuthorization()
        if run === active {
            requestID = nil
            approvalCode = nil
        }
        run.id = UUID()
        run.workspace = nil
        run.timeMedia = nil
        if let reason, let record {
            let phase: WorkspaceNotice.Phase = run.reachedRunning ? .stopped : (record.hasSavedSnapshot ? .restoring : .starting)
            report(reason, phase: phase, for: record)
        } else if run.reachedRunning, let record {
            workspaceNotices[record.id] = nil
        }
        run.reachedRunning = false
        if run.disk != nil || run.snapshot != nil || run.hasPendingCleanup {
            closeDisk(run)
        } else { returnToLibrary(run) }
    }

    private func returnToLibrary(_ run: GuestRun) {
        let visible = run === active
        let stopped = run.navigation.runtime
        run.navigation.finish()
        run.resumeFullScreen = nil
        run.hardware = nil
        run.state = .locked
        run.networkError = nil
        objectWillChange.send()
        if slots.finish(run) {
            // Never transfer input or a late callback to the surviving VM.
            if visible, let stopped { navigation.select(stopped.id) }
            if let stopped, hasBinding, let index = records.firstIndex(where: { $0.id == stopped.id }) {
                // A resumed guest may have consumed its saved snapshot.
                if let refreshed = try? store.stoppedRecord(after: stopped),
                   refreshed.settings.phoneVolumeID == stopped.settings.phoneVolumeID {
                    records[index] = refreshed
                }
            }
        }
        if visible {
            inputID = UUID()
            updateWindow()
        }
        if canManage {
            do { try reloadLibrary() }
            catch { clearBinding("无法刷新工作区，请重新验证。") }
        }
        if matched != nil && !hasBinding && !quitAfterClosing { clearBinding(nil) }
        if quitAfterClosing {
            finishPendingQuit()
        } else if visible, window.styleMask.contains(.fullScreen), !changingFullScreen {
            window.toggleFullScreen(nil)
        }
    }

    private func blockUntilCleanup(_ failure: PlatformCleanupFailure) {
        active.pendingCleanup = failure
        requestID = nil
        approvalCode = nil
        phone.queue.sync { phone.reset() }
        clearBinding(nil)
        closeDisk(active)
    }

    private func finishPendingQuit() {
        guard quitAfterClosing, installation == nil, !backupInProgress,
              slots.readyToQuit(startPending: unlocking != nil || requestID != nil, retired: {
                  $0.workspace == nil && $0.disk == nil && $0.snapshot == nil && !$0.hasPendingCleanup
              }) else { return }
        quitAfterClosing = false
        NSApp.reply(toApplicationShouldTerminate: true)
    }

    private func cancelPendingQuit() {
        if quitAfterClosing {
            quitAfterClosing = false
            NSApp.reply(toApplicationShouldTerminate: false)
        }
    }

    func closeDisk() {
        for run in runs {
            if case .detachFailed = run.state { closeDisk(run) }
        }
    }

    private func closeDisk(_ run: GuestRun) {
        guard run.workspace == nil, run.hasPendingCleanup || run.disk != nil || run.snapshot != nil else { return }
        let folders = run.folderCleanup
        let pending = run.pendingCleanup
        let image = run.snapshot
        let volume = run.disk
        setState(.securing, for: run)
        Task { [self] in
            let failures = await Task.detached {
                func attempt(_ close: () throws -> Void) -> String? {
                    do { try close(); return nil }
                    catch { return error.localizedDescription }
                }
                return (volume: attempt { try volume?.close() },
                        snapshot: attempt { try image?.close() },
                        folders: attempt { try folders.drain() },
                        earlier: attempt { try pending?.retryDetach() })
            }.value
            if failures.volume == nil { run.disk = nil }
            if failures.snapshot == nil { run.snapshot = nil }
            if failures.earlier == nil { run.pendingCleanup = nil }
            if let message = failures.volume ?? failures.snapshot ?? failures.folders ?? failures.earlier {
                setState(.detachFailed(message), for: run)
                cancelPendingQuit()
                if multipleGuests && matched != nil { clearBinding("未能清理临时内存卷，请重试。") }
            } else { returnToLibrary(run) }
        }
    }

    func confirmDiscardSnapshot(_ record: MachineRecord) {
        guard canManage, selected == record, record.hasSavedSnapshot else { return }
        let alert = NSAlert()
        alert.messageText = "永久删除快照？"
        alert.informativeText = "未保存的进度会丢失。系统盘保留。"
        alert.addButton(withTitle: "取消")
        alert.addButton(withTitle: "删除快照").hasDestructiveAction = true
        let original = bindingID
        alert.beginSheetModal(for: window) { [weak self] response in
            guard let self, response == .alertSecondButtonReturn, self.bindingID == original else { return }
            guard !self.backupInProgress, self.discardingSnapshot == nil else { return }
            self.discardingSnapshot = Task { @MainActor in
                defer {
                    if self.bindingID == original { self.discardingSnapshot = nil }
                }
                do {
                    try Task.checkCancellation()
                    let intent = try self.beginLocalChange()
                    let group = PhoneContinuationGroup.shared
                    try await group.waitForNormalPresence(intent)
                    try self.store.discardSnapshot(record) {
                        try Task.checkCancellation()
                        guard self.bindingID == original, self.inLibrary, self.runtime == nil, !self.backupInProgress,
                              self.selected == record else { throw PhoneError.order }
                        try self.requireNewWork()
                        try group.requireFresh(intent)
                    }
                    try self.reloadLibrary(selecting: record.id)
                    self.workspaceNotices[record.id] = nil
                } catch {
                    if self.bindingID == original, self.inLibrary, !Task.isCancelled {
                        await NSAlert(error: error).beginSheetModal(for: self.window)
                    }
                }
            }
        }
    }

    private func discardWorkspace(_ run: GuestRun) {
        guard let workspace = run.workspace, !probing else { return }
        closeAccess(run)
        if active === run {
            requestID = nil
            approvalCode = nil
            detachDisplay()
        }
        workspace.discardSession()
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        NSApp.terminate(nil)
        return false
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        cancelVolumeBackup()
        if backupInProgress {
            quitAfterBackup = true
            return .terminateCancel
        }
        return ManagerQuit.request(checkDelivery: confirmPendingReports, shutdown: requestShutdown, closeTools: lockTools)
    }

    private func confirmPendingReports() -> Bool {
        let warnings = VaultWarnings.shared
        if warnings.busy {
            // Do not cancel another authorization just because Quit was pressed.
            let alert = NSAlert()
            alert.messageText = "文件交付尚未结束"
            alert.informativeText = "请在「加密文件」中取消操作或等待交付结果，再退出应用。"
            alert.addButton(withTitle: "返回应用")
            alert.runModal()
            return false
        }
        let count = warnings.pending.count
        let backups = backupWarnings.count
        guard let warning = ManagerQuit.warning(vault: count, backups: backups) else { return true }
        // Never copy paths into an app-modal loop. Only the authenticated
        // vault can acknowledge a report. Cancelling quit leaves it intact.
        let login = bindingID
        let alert = NSAlert()
        alert.messageText = warning
        alert.informativeText = "请用原手机解锁后核对。退出将清除提示，已经导出的副本无法撤回。"
        alert.addButton(withTitle: "返回应用")
        alert.addButton(withTitle: "仍然退出").hasDestructiveAction = true
        return alert.runModal() == .alertSecondButtonReturn && bindingID == login &&
            !warnings.busy && warnings.pending.count == count && backupWarnings.count == backups
    }

    private func requestShutdown() -> NSApplication.TerminateReply {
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
        if multipleGuests {
            guard !quitAfterClosing else { return .terminateLater }
            if hasCleanupFailure {
                closeDisk()
                return .terminateCancel
            }
            let current = runs.map(\.id)
            let login = bindingID
            let warnings = VaultWarnings.shared
            let files = warnings.pending.count
            let backups = backupWarnings.count
            let alert = NSAlert()
            alert.messageText = "锁定所有工作区并退出？"
            alert.informativeText = "两台虚拟机将分别按各自的冻结设置处理。立即停机的工作区会丢失未保存的进度。"
            alert.addButton(withTitle: "取消")
            alert.addButton(withTitle: "全部锁定并退出").hasDestructiveAction = true
            guard alert.runModal() == .alertSecondButtonReturn else { return .terminateCancel }
            if warnings.busy || warnings.pending.count > files || backupWarnings.count > backups {
                guard confirmPendingReports() else { return .terminateCancel }
            }
            guard bindingID == login, current == runs.map(\.id), !hasCleanupFailure else { return .terminateCancel }
            quitAfterClosing = true
            clearBinding(nil)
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
        case .freezing, .saving, .archiving, .stopping, .overdue:
            quitAfterClosing = true
            return .terminateLater
        case .running where sessionSnapshot != nil:
            quitAfterClosing = true
            disconnect(silent: false)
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
        let warnings = VaultWarnings.shared
        let acknowledged = warnings.pending.count
        let acknowledgedBackups = backupWarnings.count
        let alert = NSAlert()
        alert.messageText = "结束本次工作区并退出？"
        alert.informativeText = "未保存的进度会丢失。"
        alert.addButton(withTitle: "取消")
        alert.addButton(withTitle: "结束并退出").hasDestructiveAction = true
        guard alert.runModal() == .alertSecondButtonReturn else { return .terminateCancel }
        // The modal loop can receive a late approval or a new delivery report.
        if warnings.busy || warnings.pending.count > acknowledged || backupWarnings.count > acknowledgedBackups {
            guard confirmPendingReports() else { return .terminateCancel }
        }
        guard sessionID == original, workspace != nil else {
            if case .locked = state { return .terminateNow }
            return .terminateCancel
        }
        quitAfterClosing = true
        discardWorkspace(active)
        return .terminateLater
    }

    private func updateWindow() {
        guard let window, !probing else { return }
        let visible: UUID?
        if case .running = state, navigation.page == .desktop, runtime != nil, matched != nil {
            visible = sessionID
        } else { visible = nil }
        // The system Window menu and Dock never receive the workspace name.
        window.title = "GrapheneAnchor"
        managerToolbar.show(on: window, desktop: self, session: visible)
    }

    func windowDidResize(_ notification: Notification) { managerToolbar.resize() }

    func window(_ window: NSWindow, willUseFullScreenPresentationOptions proposedOptions: NSApplication.PresentationOptions)
        -> NSApplication.PresentationOptions {
        proposedOptions.subtracting(.autoHideToolbar)
    }

    func windowDidResignKey(_ notification: Notification) { pauseGuestCapture() }
    func windowWillBeginSheet(_ notification: Notification) { pauseGuestCapture() }
    func windowDidBecomeKey(_ notification: Notification) {
        gesturePrompt.resumeIfReady(on: window)
        if guestFocusEnabled { focusDesktop() }
    }

    func windowDidEndSheet(_ notification: Notification) {
        gesturePrompt.resumeIfReady(on: window)
        updateWindow()
        objectWillChange.send()
        focusDesktop()
    }

    func windowWillEnterFullScreen(_ notification: Notification) { changingFullScreen = true }
    func windowWillExitFullScreen(_ notification: Notification) { changingFullScreen = true }
    func windowDidFailToEnterFullScreen(_ window: NSWindow) { finishScreenChange() }
    func windowDidFailToExitFullScreen(_ window: NSWindow) { finishScreenChange() }
    func windowDidEnterFullScreen(_ notification: Notification) { finishScreenChange() }
    func windowDidExitFullScreen(_ notification: Notification) { finishScreenChange() }

    private func finishScreenChange() {
        changingFullScreen = false
        updateWindow()
        objectWillChange.send()
        focusDesktop()
    }

    @objc func toggleSidebar() {
        guard canSelect else { return }
        sidebarVisible.toggle()
    }

    @objc private func about() {
        NSApp.orderFrontStandardAboutPanel(options: [.applicationIcon: NSApp.applicationIconImage as NSImage,
                                                     .applicationName: "GrapheneAnchor"])
    }

    var canEndSession: Bool { canDisconnect && runtime != nil && unobstructed && hasBinding }

    @objc func endSession() {
        guard canEndSession else { return }
        if multipleGuests {
            let alert = NSAlert()
            alert.messageText = "锁定两个工作区？"
            alert.informativeText = "两台虚拟机都会结束当前会话。只关闭一台时，请先让手机保持在线授权，再在那台虚拟机内正常关机。"
            alert.addButton(withTitle: "取消")
            alert.addButton(withTitle: "全部锁定").hasDestructiveAction = true
            let login = bindingID
            let current = runs.map(\.id)
            alert.beginSheetModal(for: window) { [weak self] result in
                guard let self, result == .alertSecondButtonReturn, self.bindingID == login,
                      self.runs.map(\.id) == current else { return }
                self.lockApplication()
            }
            return
        }
        guard case .running = state, sessionSnapshot == nil else {
            disconnect(silent: false)
            return
        }
        let session = sessionID
        let alert = NSAlert()
        alert.messageText = "立即停机并锁定应用？"
        alert.informativeText = "未保存的进度会丢失。如需保存，请先在虚拟机中正常关机。"
        alert.addButton(withTitle: "取消")
        alert.addButton(withTitle: "立即停机").hasDestructiveAction = true
        alert.beginSheetModal(for: window) { [weak self] result in
            guard let self, result == .alertSecondButtonReturn, sessionID == session,
                  case .running = state, runtime != nil, hasBinding else { return }
            lockApplication()
        }
    }

    private var guestOwnsInput: Bool {
        guard let window, window.isKeyWindow, display.window === window, !display.isHidden,
              let responder = window.firstResponder as? NSView else { return false }
        return responder === display || responder.isDescendant(of: display)
    }

    // The choice belongs to one verified VM. Inactive windows temporarily release
    // their input without turning off the user's choice or taking focus elsewhere.
    @objc func toggleGestureControls() {
        if guestFocusEnabled {
            endGuestFocus()
            focusDesktop()
            return
        }
        guard canControlDesktop, NSApp.isActive, window.isKeyWindow,
              let workspace, display.window === window, display.virtualMachine === workspace.machine,
              !display.isHiddenOrHasHiddenAncestor, workspace.canDisplay else { return }
        let session = sessionID
        let alert = NSAlert()
        alert.messageText = "显示手势控件？"
        alert.informativeText = """
        点左右箭头切换桌面，点中间打开调度中心。拖动圆点可移动，点减号可收起。

        开启后，双指横滑切换虚拟机桌面。键盘快捷键（包括 ⌘Q、⌘W）会交给虚拟机。再次点「手势控件」即可关闭。
        """
        alert.addButton(withTitle: "开启")
        alert.addButton(withTitle: "取消").keyEquivalent = "\u{1b}"
        gesturePrompt.begin(alert, on: window) { [weak self, weak workspace] in
            guard let self, sessionID == session, let workspace, self.workspace === workspace,
                  canControlDesktop, NSApp.isActive, window.isKeyWindow,
                  display.window === window, !display.isHiddenOrHasHiddenAncestor,
                  display.virtualMachine === workspace.machine, workspace.canDisplay else { return }
            defer { focusDesktop() }
            spaceGesture.reset()
            focusedSession = session
            viewport.showPad { [weak self] direction in
                guard let self, self.sessionID == session, self.guestFocusEnabled,
                      self.menuDepth == 0, self.canControlDesktop else { return }
                self.moveGuestSpace(direction)
            }
        }
    }

    private func endGuestFocus() {
        viewport.hidePad()
        pauseGuestCapture()
        if focusedSession != nil { focusedSession = nil }
    }

    private func pauseGuestCapture() {
        spaceGesture.reset()
        viewport.pad?.cancelTracking()
        // Menus and sheets may consume a release even before focus mode
        // starts. End keys already delivered on the normal path as well.
        guard display.capturesSystemKeys || focusKeys.hasPressedKeys else { return }
        if display.capturesSystemKeys { display.capturesSystemKeys = false }
        guard case .running = state, let workspace, display.virtualMachine === workspace.machine,
              !display.isHiddenOrHasHiddenAncestor else { return focusKeys.discard() }
        focusKeys.suspend(on: display, authorized: hasBinding && workspace.canDisplay)
    }

    private var guestCaptureReady: Bool {
        guard guestFocusEnabled, case .running = state, navigation.page == .desktop,
              !probing, menuDepth == 0, NSApp.isActive, guestOwnsInput, unobstructed,
              !display.isHiddenOrHasHiddenAncestor, let workspace,
              display.virtualMachine === workspace.machine else { return false }
        return true
    }

    private func updateGuestCapture() {
        guard guestCaptureReady else { return pauseGuestCapture() }
        guard !display.capturesSystemKeys else { return }
        guard hasBinding, workspace?.canDisplay == true else { return }
        display.capturesSystemKeys = true
        focusKeys.restoreModifiers(NSEvent.modifierFlags, on: display)
    }

    @objc func previousGuestSpace() { moveGuestSpace(.previous) }
    @objc func nextGuestSpace() { moveGuestSpace(.next) }
    @objc func guestOverview() { moveGuestSpace(.overview) }

    private func moveGuestSpace(_ direction: GuestSpaceDirection, controlHeld: Bool = false) {
        guard NSApp.isActive, let window, window.isKeyWindow, canControlDesktop,
              let workspace, display.window === window, !display.isHiddenOrHasHiddenAncestor,
              display.virtualMachine === workspace.machine else { return }
        if !guestOwnsInput {
            guard !controlHeld, window.makeFirstResponder(display) else { return }
            updateLockEquivalent()
        }
        // Changing responders can run application code. Validate again before delivery.
        if guestFocusEnabled {
            updateGuestCapture()
            guard guestCaptureReady, display.capturesSystemKeys else { return }
        }
        let modifiers = NSEvent.modifierFlags
        guard guestOwnsInput, modifiers.contains(.control) == controlHeld,
              self.workspace === workspace, display.virtualMachine === workspace.machine,
              canControlDesktop, workspace.canDisplay else { return }
        _ = GuestSpaceInput.send(direction, to: display, modifiers: modifiers) { key in
            focusKeys.canSendArrow(key, controlHeld: controlHeld)
        }
    }

    private func routeSpaceScroll(_ event: NSEvent) -> NSEvent? {
        guard case .running = state, navigation.page == .desktop, !probing, unobstructed,
              NSApp.isActive, let window, event.window === window, window.isKeyWindow,
              display.window === window, !display.isHiddenOrHasHiddenAncestor else {
            spaceGesture.reset()
            return event
        }
        func containsPointer(_ view: NSView) -> Bool {
            view.window === window && view.bounds.contains(view.convert(event.locationInWindow, from: nil))
        }
        let surface: GuestSpaceGesture.Surface?
        if viewport.overPad(event.locationInWindow) {
            spaceGesture.reset()
            return nil
        }
        if managerToolbar.contains(event.locationInWindow, in: window) { surface = .bar }
        else if guestOwnsInput && containsPointer(display) { surface = .desktop }
        else { surface = nil }
        let focused = display.capturesSystemKeys && guestCaptureReady
        switch spaceGesture.handle(event, over: surface, session: sessionID, focused: focused) {
        case .pass: return event
        case .consume: return nil
        case .move(let direction):
            moveGuestSpace(direction, controlHeld: event.modifierFlags.contains(.control))
            return nil
        }
    }

    // AppKit tries menu equivalents after a local monitor passes a key through.
    // Update both paths before dispatch, including focus moves within the window.
    @discardableResult private func updateLockEquivalent() -> ManagerShortcuts {
        let shortcuts = ManagerShortcuts(guestOwnsInput: guestOwnsInput)
        if let item = lockMenuItem, item.keyEquivalent != shortcuts.lockEquivalent {
            item.keyEquivalent = shortcuts.lockEquivalent
            item.keyEquivalentModifierMask = [.command, .shift]
        }
        return shortcuts
    }

    @objc private func menuBegan(_ notification: Notification) {
        menuDepth += 1
        pauseGuestCapture()
        trackingMenu = notification.object as? NSMenu
        updateLockEquivalent()
    }

    @objc private func menuEnded(_ notification: Notification) {
        menuDepth = max(0, menuDepth - 1)
        guard menuDepth == 0 else { return }
        trackingMenu = nil
        if guestFocusEnabled { focusDesktop() }
    }

    private func installMenu() {
        NotificationCenter.default.addObserver(self, selector: #selector(menuBegan(_:)),
                                               name: NSMenu.didBeginTrackingNotification, object: nil)
        NotificationCenter.default.addObserver(self, selector: #selector(menuEnded(_:)),
                                               name: NSMenu.didEndTrackingNotification, object: nil)
        shortcutMonitor = NSEvent.addLocalMonitorForEvents(matching: [.keyDown, .keyUp, .flagsChanged, .scrollWheel]) { [weak self] event in
            guard let self else { return event }
            if event.type == .scrollWheel { return self.routeSpaceScroll(event) }
            if self.guestFocusEnabled && event.window === self.window && self.guestOwnsInput {
                // Never fall through to a host menu equivalent while the guest owns the shortcut.
                guard self.guestCaptureReady, self.display.capturesSystemKeys else { return nil }
                // Presence revalidates the stored pin at each proof. Check both
                // live sessions here without doing filesystem I/O for each key.
                guard self.matched != nil, self.presence.queue.sync(execute: { self.presence.isValid }),
                      self.workspace?.canDisplay == true else {
                    self.clearBinding(nil)
                    return nil
                }
                _ = self.focusKeys.route(event, to: self.display)
                return nil
            }
            guard event.type == .keyDown else { return event }
            let shortcuts = self.updateLockEquivalent()
            switch shortcuts.command(event.charactersIgnoringModifiers, modifiers: event.modifierFlags) {
            case .lock:
                if !event.isARepeat { self.lockApplication() }
            case .browse where self.canBrowse: self.browseMachines()
            case .resume where self.canReturn: self.returnToDesktop()
            default: return event
            }
            return nil
        }
        let bar = NSMenu()
        func submenu(_ title: String) -> NSMenu {
            let menu = NSMenu(title: title)
            bar.addItem(withTitle: title, action: nil, keyEquivalent: "").submenu = menu
            return menu
        }
        let app = submenu("GrapheneAnchor Lab")
        app.addItem(withTitle: "关于 GrapheneAnchor Lab", action: #selector(about), keyEquivalent: "").target = self
        app.addItem(.separator())
        modalLock.desktop = self
        let lock = app.addItem(withTitle: "锁定应用", action: #selector(ModalLockTarget.lock(_:)), keyEquivalent: "l")
        lockMenuItem = lock
        lock.target = modalLock
        lock.keyEquivalentModifierMask = [.command, .shift]
        app.addItem(.separator())
        app.addItem(withTitle: "隐藏 GrapheneAnchor Lab", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        app.addItem(withTitle: "退出 GrapheneAnchor Lab", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        let machines = submenu("工作区")
        let back = machines.addItem(withTitle: "返回工作区列表", action: #selector(browseMachines), keyEquivalent: "[")
        let resume = machines.addItem(withTitle: "回到桌面", action: #selector(returnToDesktop), keyEquivalent: "]")
        for item in [back, resume] {
            item.target = self
            item.keyEquivalentModifierMask = [.command, .control]
        }
        machines.addItem(.separator())
        machines.addItem(withTitle: "新建工作区…", action: #selector(requestCreation), keyEquivalent: "n").target = self
        machines.addItem(withTitle: "重命名与设置…", action: #selector(editMachine), keyEquivalent: ",").target = self
        machines.addItem(withTitle: "在访达中显示系统盘", action: #selector(revealSelectedDisk), keyEquivalent: "r").target = self
        machines.addItem(withTitle: "加密文件…", action: #selector(openVault), keyEquivalent: "").target = self
        machines.addItem(.separator())
        machines.addItem(withTitle: "导出加密卷…", action: #selector(exportSelectedVolume), keyEquivalent: "").target = self
        machines.addItem(withTitle: "从加密备份恢复…", action: #selector(restoreBackup), keyEquivalent: "").target = self
        machines.addItem(.separator())
        machines.addItem(withTitle: "结束会话", action: #selector(endSession), keyEquivalent: "").target = self
        machines.addItem(withTitle: "永久删除工作区…", action: #selector(removeSelectedMachine), keyEquivalent: "\u{8}").target = self
        let edit = submenu("编辑")
        edit.addItem(withTitle: "剪切", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        edit.addItem(withTitle: "复制", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        edit.addItem(withTitle: "粘贴", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        edit.addItem(withTitle: "全选", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        let view = submenu("显示")
        let sidebar = view.addItem(withTitle: "显示或隐藏侧栏", action: #selector(toggleSidebar), keyEquivalent: "s")
        sidebar.keyEquivalentModifierMask = [.command, .control]
        sidebar.target = self
        view.addItem(.separator())
        view.addItem(withTitle: "切换到另一台虚拟机", action: #selector(switchGuest), keyEquivalent: "").target = self
        view.addItem(withTitle: "显示手势控件…", action: #selector(toggleGestureControls), keyEquivalent: "").target = self
        view.addItem(withTitle: "虚拟机上一个空间", action: #selector(previousGuestSpace), keyEquivalent: "").target = self
        view.addItem(withTitle: "虚拟机调度中心", action: #selector(guestOverview), keyEquivalent: "").target = self
        view.addItem(withTitle: "虚拟机下一个空间", action: #selector(nextGuestSpace), keyEquivalent: "").target = self
        view.addItem(.separator())
        let fullScreen = view.addItem(withTitle: "进入全屏幕", action: #selector(NSWindow.toggleFullScreen(_:)), keyEquivalent: "f")
        fullScreen.keyEquivalentModifierMask = [.command, .control]
        let windows = submenu("窗口")
        windows.addItem(withTitle: "最小化", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        windows.addItem(withTitle: "关闭窗口", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        NSApp.windowsMenu = windows
        NSApp.mainMenu = bar
    }

    func validateMenuItem(_ item: NSMenuItem) -> Bool {
        if item.action == #selector(toggleGestureControls) {
            item.title = guestFocusEnabled ? "隐藏手势控件" : "显示手势控件…"
        }
        if item.action == #selector(endSession) {
            item.title = canEndSession ? disconnectTitle : "结束会话"
        }
        return enabled(item.action)
    }

    func validateToolbarItem(_ item: NSToolbarItem) -> Bool { enabled(item.action) }

    private func enabled(_ action: Selector?) -> Bool {
        switch action {
        case #selector(lockApplication), #selector(about): return true
        case #selector(toggleSidebar): return canSelect
        case #selector(browseMachines): return canBrowse
        case #selector(switchGuest): return canSwitchGuest
        case #selector(toggleGestureControls): return guestFocusEnabled || canControlDesktop
        case #selector(previousGuestSpace), #selector(guestOverview), #selector(nextGuestSpace): return canControlDesktop
        case #selector(returnToDesktop): return canReturn
        case #selector(endSession): return canEndSession
        case #selector(openVault): return canPresentVault
        case #selector(exportSelectedVolume): return selected.map(canExportVolume) == true
        case #selector(restoreBackup): return canRestoreVolume
        case #selector(requestCreation): return canSelect
        case #selector(editMachine): return canManage && selected?.isPhoneDisk == true && selected?.problem == nil
        case #selector(revealSelectedDisk), #selector(removeSelectedMachine):
            return canManage && selected != nil && selected?.problem == nil
        default: return false
        }
    }
}

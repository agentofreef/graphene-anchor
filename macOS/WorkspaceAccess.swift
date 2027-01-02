import AppKit
import Foundation
import Security
import SwiftUI

// One operation, one TLS connection. It never obtains the disk link or any
// disk key. Only the approved manifest is submitted over Bluetooth.
private final class WorkspacePermit: @unchecked Sendable {
    let phone = PhoneAuthorization()
    let manifest: WorkspaceManifest
    let epoch: UUID
    private let fingerprint: Data
    private let lock = NSLock()
    private var cancelled = false

    init(manifest: WorkspaceManifest, epoch: UUID, pin: PhonePin) {
        self.manifest = manifest
        self.epoch = epoch
        fingerprint = pin.fingerprint
    }

    func check() throws {
        try Task.checkCancellation()
        try PhoneContinuationGroup.shared.requireNewWork(in: epoch, phone: fingerprint)
        guard phone.permitsOperation(manifest.permission, digest: manifest.digest, epoch: epoch),
              !lock.withLock({ cancelled }), PhonePower.shared.accepts(epoch) else { throw PhoneError.order }
    }

    func invalidateLocal() {
        lock.withLock { cancelled = true }
    }

    func close() {
        invalidateLocal()
        phone.queue.async { [phone] in phone.reset() }
    }

    func publish(_ commit: () throws -> Void) throws {
        try check()
        try phone.publishExport(manifest.digest, epoch: epoch) {
            guard !lock.withLock({ cancelled }) else { throw CancellationError() }
            try commit()
        }
    }
}

@MainActor
final class WorkspaceAccess: ObservableObject {
    enum Utility { case transfer, setup, monitor }

    nonisolated static func guestHelper(in bundle: Bundle = .main, kind: Utility = .transfer) throws -> URL {
        let (app, hashKey): (String, String) = switch kind {
        case .transfer: ("GuestTransfer", "GrapheneAnchorGuestHash")
        case .setup: ("WorkspaceSetup", "GrapheneAnchorSetupHash")
        case .monitor: ("WorkspaceMonitor", "GrapheneAnchorMonitorHash")
        }
        var code: SecStaticCode?
        var requirement: SecRequirement?
        let flags = SecCSFlags(rawValue: 0)
        guard let url = bundle.url(forResource: app, withExtension: "app"),
              let hash = bundle.object(forInfoDictionaryKey: hashKey) as? String,
              hash.utf8.count == 40, hash.allSatisfy({ $0.isASCII && $0.isHexDigit }),
              SecStaticCodeCreateWithPath(url as CFURL, flags, &code) == errSecSuccess, let code,
              SecRequirementCreateWithString(
                "identifier \"local.grapheneanchor.\(app)\" and cdhash H\"\(hash)\"" as CFString,
                flags, &requirement) == errSecSuccess, let requirement,
              SecStaticCodeCheckValidity(code, flags, requirement) == errSecSuccess
        else { throw LabError("工作区工具缺失或签名无效。") }
        return url
    }
    private weak var workspace: Workspace?
    private weak var window: NSWindow?
    private let pin: PhonePin
    private let volume: Data
    private let epoch: UUID
    private let disk: PhoneAuthorization
    private let diskHeader: Data
    private let library: URL
    private let cleanup: WorkspaceFolderCleanup
    private let available: () -> Bool
    private let canAttachUSB: () -> Bool
    private var closed = false
    private var channel: TransferWire?
    private var task: Task<Void, Never>?
    private var panel: NSOpenPanel?
    private var pendingSources: [URL]?
    @Published private(set) var awaitingDestination = false
    private var importChoice: NSAlert?
    private var shareApproval: WorkspacePermit?
    @Published private(set) var sharedFolder: WorkspaceFolder?
    @Published private(set) var stoppingShare = false
    private var approval: WorkspacePermit?
    private var usbApproval: WorkspacePermit?
    private var selectionDeadline: Task<Void, Never>?
    private var deviceDeadline: Task<Void, Never>?
    private var returningDevice = false
    let devices = WorkspaceUSB()
    let setup: SetupOffer?
    @Published var showingSetupHelp: Bool
    @Published private(set) var status: String?
    @Published private(set) var code: String?
    @Published private(set) var busy = false
    @Published private(set) var attached: UUID?

    init(workspace: Workspace, window: NSWindow, pin: PhonePin, volume: Data, epoch: UUID,
         disk: PhoneAuthorization, library: URL, cleanup: WorkspaceFolderCleanup,
         setup: SetupOffer?, canAttachUSB: @escaping () -> Bool, available: @escaping () -> Bool) throws {
        self.setup = setup
        showingSetupHelp = setup?.plan.tools.isEmpty == false
        self.workspace = workspace
        self.window = window
        self.pin = pin
        self.volume = volume
        self.epoch = epoch
        self.disk = disk
        self.library = library
        self.cleanup = cleanup
        self.available = available
        self.canAttachUSB = canAttachUSB
        diskHeader = try disk.runningHeaderHash(volume: volume, epoch: epoch)
        devices.disconnected = { [weak self] id in
            guard let self, attached == id else { return }
            detachDevice(unplugged: true)
        }
        workspace.listenForFiles { [weak self, weak workspace] wire in
            guard let self, !closed, (!busy || awaitingDestination), self.available() else {
                workspace?.endTransfer(wire)
                return
            }
            receive(wire)
        }
    }

    private func requireActive() throws {
        guard !closed, workspace != nil, available() else { throw PhoneError.order }
        try PhoneContinuationGroup.shared.requireNewWork(in: epoch, phone: pin.fingerprint)
        guard try disk.runningHeaderHash(volume: volume, epoch: epoch) == diskHeader else { throw PhoneError.order }
    }

    private func lockWorkspace() {
        guard !closed else { return }
        PhonePower.shared.revoke(ifCurrent: epoch)
        shutdown()
    }

    func shutdown() {
        guard !closed else { return }
        closed = true
        showingSetupHelp = false
        devices.disconnected = nil
        devices.stop()
        deviceDeadline?.cancel()
        usbApproval?.close()
        usbApproval = nil
        attached = nil
        if let grant = shareApproval ?? (approval?.manifest.permission == .shareFolder ? approval : nil) {
            if approval === grant { approval = nil }
            grant.invalidateLocal()
            // Prevent any pending attach immediately. Keep the phone control
            // stream alive until the VM queue has withdrawn the share.
            if let workspace {
                workspace.stopSharing { [epoch] removed in
                    if !removed { PhonePower.shared.revoke(ifCurrent: epoch) }
                    grant.close()
                }
            } else {
                PhonePower.shared.revoke(ifCurrent: epoch)
                grant.close()
            }
        }
        shareApproval = nil
        sharedFolder = nil
        stoppingShare = false
        finish(nil)
    }

    private func finish(_ message: String?) {
        selectionDeadline?.cancel()
        selectionDeadline = nil
        task?.cancel()
        task = nil
        let picker = panel
        panel = nil
        picker?.cancel(nil)
        if let choice = importChoice {
            importChoice = nil
            choice.window.sheetParent?.endSheet(choice.window, returnCode: .cancel)
        }
        pendingSources = nil
        awaitingDestination = false
        if let channel {
            channel.close()
            workspace?.endTransfer(channel)
        }
        channel = nil
        approval?.close()
        approval = nil
        busy = false
        code = nil
        status = message
    }

    func dismissStatus() { if !busy { status = nil } }

    func importFromMac() {
        guard !closed, !busy else { return }
        do {
            try requireActive()
            busy = true
            chooseOnMac()
        } catch { status = error.localizedDescription }
    }

    func cancelWaiting() {
        guard awaitingDestination, channel == nil else { return }
        finish("已取消导入")
    }

    // Only a single eligible local directory can grant access to future
    // changes. Selecting files, a batch or removable storage always copies.
    private func selectedOnMac(_ sources: [URL]) {
        guard sources.count == 1, let url = sources.first, sharedFolder == nil,
              let folder = try? WorkspaceFolder(url: url, excluding: library) else {
            return waitForDestination(sources)
        }
        guard let window else { return finish(nil) }
        let choice = NSAlert()
        choice.messageText = "如何导入「\(folder.name)」？"
        choice.informativeText = """
        仅导入一次会复制当前文件。只读共享会同步新增、修改和删除，包含隐藏文件。虚拟机保存的副本无法收回。

        共享仅限本次会话，需手机批准并保持前台验证。临时内存盘上限约为 \(ByteCountFormatter.string(fromByteCount: Int64(WorkspaceFolderMirror.capacity), countStyle: .memory))。
        """
        choice.addButton(withTitle: "仅导入一次")
        choice.addButton(withTitle: "只读共享…")
        choice.addButton(withTitle: "取消").keyEquivalent = "\u{1b}"
        importChoice = choice
        status = "选择文件夹导入方式"
        choice.beginSheetModal(for: window) { [weak self, weak choice] result in
            guard let self, let choice, self.importChoice === choice, !self.closed else { return }
            self.importChoice = nil
            switch result {
            case .alertFirstButtonReturn:
                do {
                    try self.requireActive()
                    guard folder.current else { throw TransferFailure.changed }
                    self.waitForDestination(sources)
                } catch { self.finish(error.localizedDescription) }
            case .alertSecondButtonReturn: self.requestShare(folder)
            default: self.finish(nil)
            }
        }
    }

    private func requestShare(_ folder: WorkspaceFolder) {
        do {
            guard sharedFolder == nil, folder.current else { throw TransferFailure.changed }
            let entry = WorkspaceManifest.Entry(size: 0, source: folder.url.path,
                                                destination: folder.destination, digest: folder.identity)
            try request(.shareFolder, entries: [entry]) { [weak self] permit in
                guard let self else { return }
                self.status = "正在准备只读共享…"
                let reservation = WorkspaceFolderCleanup.Reservation(self.cleanup) { [epoch = self.epoch] in
                    PhonePower.shared.revoke(ifCurrent: epoch)
                }
                self.task = Task { [weak self] in
                    let result = await Task.detached(priority: .userInitiated) {
                        Result { try WorkspaceFolderMirror(folder, reservation: reservation, check: permit.check) }
                    }.value
                    guard let self, self.approval === permit else { return }
                    guard let workspace = self.workspace, (try? permit.check()) != nil else { return self.lockWorkspace() }
                    switch result {
                    case .failure(let error): self.finish(error.localizedDescription)
                    case .success(let mirror):
                        workspace.share(mirror, allowed: { (try? permit.check()) != nil }) { [weak self] success in
                            guard let self, self.approval === permit else { return }
                            guard success, (try? permit.check()) != nil else { return self.lockWorkspace() }
                            self.shareApproval = permit
                            self.approval = nil
                            self.sharedFolder = folder
                            self.finish("已共享到虚拟机的「My Shared Files」。")
                        }
                    }
                }
            }
        } catch { finish(error.localizedDescription) }
    }

    // Keep the independent grant alive until the VM has removed the directory.
    // This also works while another transfer is waiting for approval.
    func stopSharing() {
        guard !closed, !stoppingShare, let workspace, let grant = shareApproval else { return }
        stoppingShare = true
        workspace.stopSharing { [weak self] removed in
            guard let self, self.shareApproval === grant else { return }
            guard removed else { return self.lockWorkspace() }
            self.sharedFolder = nil
            self.shareApproval = nil
            self.stoppingShare = false
            grant.close()
            if !self.busy { self.status = "已停止只读共享" }
        }
    }

    private func waitForDestination(_ sources: [URL]) {
        pendingSources = sources
        awaitingDestination = true
        status = "已在宿主 Mac 选择 \(sources.count) 项。在虚拟机打开「My Shared Files → 工作区文件传输」，点「选择接收位置」。"
        watchSelection()
    }

    private func watchSelection() {
        selectionDeadline?.cancel()
        selectionDeadline = Task { [weak self] in
            do { try await Task.sleep(for: .seconds(100)) } catch { return }
            guard let self, !Task.isCancelled, self.busy, self.approval == nil else { return }
            self.lockWorkspace()
        }
    }

    private func receive(_ wire: TransferWire) {
        do { try requireActive() }
        catch {
            workspace?.endTransfer(wire)
            if awaitingDestination { finish(error.localizedDescription) }
            else { status = error.localizedDescription }
            return
        }
        busy = true
        awaitingDestination = false
        channel = wire
        status = "正在接收文件清单…"
        if selectionDeadline == nil { watchSelection() }
        task = Task { [weak self] in
            do {
                let hello = try await Task.detached(priority: .userInitiated) { try wire.receiveHello(confirmPeer: true) }.value
                guard let self, !Task.isCancelled, self.channel === wire else { return }
                try self.requireActive()
                try wire.checkRequester()
                self.watchRequester(wire)
                if let sources = self.pendingSources {
                    guard hello.direction == .importToGuest else {
                        return self.finish("导入已取消。请在虚拟机点「选择接收位置」。")
                    }
                    self.pendingSources = nil
                    self.prepareImport(sources, into: hello.destination, wire: wire)
                } else {
                    self.chooseOnMac(hello)
                }
            } catch {
                guard let self, self.channel === wire else { return }
                if case TransferFailure.timeout = error { self.lockWorkspace() }
                else { self.finish("文件请求已结束") }
            }
        }
    }

    private func watchRequester(_ wire: TransferWire) {
        Task { [weak self, weak wire] in
            while true {
                do { try await Task.sleep(for: .milliseconds(250)) } catch { return }
                guard let self, let wire, self.channel === wire, self.approval == nil else { return }
                do { try wire.checkRequester() }
                catch { return self.finish("虚拟机已取消文件请求") }
            }
        }
    }

    private func chooseOnMac(_ hello: TransferHello? = nil) {
        guard let window, window.attachedSheet == nil else { return finish("请关闭其他面板后重试") }
        let exporting = hello?.direction == .exportFromGuest
        let picker = NSOpenPanel()
        picker.title = exporting ? "导出到宿主 Mac" : "从宿主 Mac 导入"
        picker.canChooseFiles = !exporting
        picker.canChooseDirectories = true
        picker.canCreateDirectories = false
        picker.canDownloadUbiquitousContents = false
        picker.canResolveUbiquitousConflicts = false
        picker.allowsMultipleSelection = !exporting
        picker.resolvesAliases = false
        picker.treatsFilePackagesAsDirectories = false
        picker.message = exporting ? "在宿主 Mac 选择保存位置。导出的明文副本无法撤回。" :
            "选择宿主 Mac 上的文件或文件夹，也可以从 U 盘选择。"
        picker.prompt = exporting ? "请求手机批准" : "继续"
        status = picker.message
        panel = picker
        picker.beginSheetModal(for: window) { [weak self, weak picker] result in
            guard let self, let picker, self.panel === picker, !self.closed else { return }
            self.panel = nil
            guard result == .OK, !picker.urls.isEmpty else { return self.finish(nil) }
            do {
                try self.requireActive()
                let root = self.library.standardizedFileURL.path.lowercased()
                for url in picker.urls {
                    let path = url.standardizedFileURL.path.lowercased()
                    guard path != root, !path.hasPrefix(root + "/"), !FileManager.default.isUbiquitousItem(at: url) else {
                        throw LabError("请选择工作区存储目录以外的位置。")
                    }
                }
                guard let hello, let wire = self.channel else {
                    guard hello == nil, self.channel == nil else { throw PhoneError.order }
                    return self.selectedOnMac(picker.urls)
                }
                if exporting {
                    guard picker.urls.count == 1, let url = picker.url else { throw PhoneError.order }
                    let output = try TransferOutput(directory: url)
                    let targets = try output.targets(for: hello.files)
                    try self.approveFiles(wire, files: hello.files, targets: targets, permission: .exportFromGuest) { permit in
                        _ = try wire.receive(output, expected: hello.files, publish: permit.publish, check: permit.check)
                    }
                } else {
                    self.prepareImport(picker.urls, into: hello.destination, wire: wire)
                }
            } catch { self.finish(error.localizedDescription) }
        }
    }

    private func prepareImport(_ urls: [URL], into destination: String, wire: TransferWire) {
        status = "正在核对文件…"
        let group = PhoneContinuationGroup.shared
        let library = self.library
        let fingerprint = pin.fingerprint
        let epoch = self.epoch
        task = Task { [weak self] in
            do {
                let intent = try group.beginIntent(in: epoch, phone: fingerprint)
                try await group.waitForNormalPresence(intent)
                let work = Task.detached(priority: .userInitiated) {
                    try group.requireFresh(intent)
                    return try TransferInputs(importing: urls, excluding: library) {
                        try Task.checkCancellation()
                        try wire.checkRequester()
                        try group.requireNewWork(in: epoch, phone: fingerprint)
                    }
                }
                let inputs = try await withTaskCancellationHandler(operation: { try await work.value },
                                                                   onCancel: { work.cancel() })
                guard let self, self.channel === wire, !Task.isCancelled else { return }
                let targets = try inputs.targets(in: destination)
                try self.approveFiles(wire, files: inputs.files, targets: targets, permission: .importToGuest) { permit in
                    try wire.send(inputs, check: permit.check)
                }
            } catch {
                guard let self, self.channel === wire else { return }
                if case PhoneError.presenceTimeout = error { self.lockWorkspace() }
                else { self.finish(error.localizedDescription) }
            }
        }
    }

    private func approveFiles(_ wire: TransferWire, files: [TransferFile], targets: [String],
                              permission: PhonePermission,
                              run: @escaping (WorkspacePermit) throws -> Void) throws {
        guard files.count == targets.count else { throw PhoneError.binding }
        let entries = zip(files, targets).map {
            WorkspaceManifest.Entry(size: $0.size, source: $0.path, destination: $1, digest: $0.digest)
        }
        try wire.checkRequester()
        try request(permission, entries: entries) { [weak self] permit in
            guard let self, self.channel === wire else { return }
            guard (try? wire.checkRequester()) != nil else { return self.lockWorkspace() }
            self.status = "正在传输 \(files.count) 个文件…"
            self.task = Task { [weak self] in
                let result = await Task.detached(priority: .userInitiated) {
                    Result {
                        try permit.check()
                        try run(permit)
                        try permit.check()
                    }
                }.value
                guard let self, self.approval === permit else { return }
                switch result {
                case .success: self.finish("已传输 \(files.count) 个文件")
                case .failure(let error):
                    if case TransferFailure.timeout = error { self.lockWorkspace() }
                    else if (try? permit.check()) == nil { self.lockWorkspace() }
                    else if case TransferFailure.cleanup = error { self.finish(error.localizedDescription) }
                    else { self.finish("传输中断，请核对目标文件夹。") }
                }
            }
        }
    }

    private func request(_ permission: PhonePermission, entries: [WorkspaceManifest.Entry],
                         perform: @escaping @MainActor (WorkspacePermit) -> Void) throws {
        try requireActive()
        guard approval == nil else { throw PhoneError.order }
        let manifest = try WorkspaceManifest(permission, volume: volume, diskHeader: diskHeader, entries: entries)
        let permit = WorkspacePermit(manifest: manifest, epoch: epoch, pin: pin)
        selectionDeadline?.cancel()
        approval = permit
        busy = true
        status = permission == .shareFolder ? "等待手机批准本次只读共享" : "等待手机批准"
        let requester = channel.map { wire in
            PhoneAuthorization.FileRequester(connected: { (try? wire.checkRequester()) != nil }) { [weak self, weak permit] in
                guard let self, let permit, self.approval === permit else { return }
                self.finish("虚拟机已取消文件请求")
            }
        }
        permit.phone.connect(pin: pin, workspace: manifest.digest, permission: permission,
                             manifest: manifest.bytes, requiring: epoch, requester: requester, prompt: { [weak self, weak permit] value in
            guard let self, let permit, approval === permit else { return }
            code = value
        }, approved: { [weak self, weak permit] in
            guard let self, let permit, approval === permit else { return }
            do {
                try requireActive()
                try permit.check()
                code = nil
                perform(permit)
            } catch { lockWorkspace() }
        }, rejected: { [weak self, weak permit] _ in
            guard let self, let permit, approval === permit || usbApproval === permit || shareApproval === permit else { return }
            lockWorkspace()
        })
    }

    func attach(_ choice: WorkspaceUSBChoice) {
        guard canAttachUSB() else { status = "请先在另一台虚拟机中归还 USB 设备。"; return }
        guard !busy, attached == nil, choice.eligible, choice.connected,
              devices.choices.contains(where: { $0 === choice }) else { return }
        do {
            try request(.attachUSB, entries: [.init(size: 0, source: choice.approvalLabel, destination: "虚拟机", digest: Data())]) {
                [weak self] permit in
                guard let self else { return }
                guard let workspace = self.workspace, choice.connected else { return self.lockWorkspace() }
                self.status = "正在连接 USB 设备…"
                self.watchDeviceDeadline()
                workspace.attachUSB(choice, allowed: { (try? permit.check()) != nil }) { [weak self] success in
                    guard let self, self.approval === permit else { return }
                    self.deviceDeadline?.cancel()
                    guard success, choice.connected, (try? permit.check()) != nil else { return self.lockWorkspace() }
                    self.attached = choice.id
                    self.usbApproval = permit
                    self.approval = nil
                    self.finish("USB 已连接到虚拟机")
                }
            }
        } catch { status = error.localizedDescription }
    }

    private func watchDeviceDeadline() {
        deviceDeadline?.cancel()
        deviceDeadline = Task { [weak self] in
            do { try await Task.sleep(for: .seconds(5)) } catch { return }
            self?.lockWorkspace()
        }
    }

    func returnToMac() {
        guard !busy else { return }
        detachDevice(unplugged: false)
    }

    private func detachDevice(unplugged: Bool) {
        guard !closed, !returningDevice, let attached, let workspace else { return }
        returningDevice = true
        if unplugged {
            usbApproval?.close()
            usbApproval = nil
        } else {
            busy = true
            status = "正在断开 USB 设备…"
        }
        watchDeviceDeadline()
        workspace.detachUSB { [weak self] success in
            guard let self, self.attached == attached else { return }
            self.deviceDeadline?.cancel()
            guard success else { return self.lockWorkspace() }
            self.returningDevice = false
            self.attached = nil
            self.usbApproval?.close()
            self.usbApproval = nil
            // An unplug is independent of any file picker or copy in flight.
            if !unplugged || !self.busy { self.finish(unplugged ? "USB 已断开" : "USB 已归还本机") }
        }
    }
}

struct WorkspaceAccessButton: View {
    @ObservedObject var access: WorkspaceAccess
    @State private var showing = false

    var body: some View {
        Button {
            showing.toggle()
        } label: {
            Label(access.sharedFolder == nil ? "文件与 USB" : "文件与 USB · 共享中",
                  systemImage: access.sharedFolder == nil ? "cable.connector" : "folder.badge.person.crop")
                .labelStyle(.iconOnly)
                .frame(width: 26, height: 26)
                .foregroundStyle(access.sharedFolder != nil || access.attached != nil ? Color.accentColor : Color.primary)
        }
        .help(access.sharedFolder != nil ? "文件与 USB · 只读共享中" : access.attached != nil ? "文件与 USB · 已接入设备" : "文件与 USB")
        .popover(isPresented: $showing, arrowEdge: .bottom) {
            WorkspaceAccessPanel(access: access, devices: access.devices) {
                showing = false
                access.showingSetupHelp = true
            }
        }
        .onChange(of: access.busy) { if access.busy { showing = false } }
        .onDisappear { showing = false }
    }
}

private struct WorkspaceAccessPanel: View {
    @ObservedObject var access: WorkspaceAccess
    @ObservedObject var devices: WorkspaceUSB
    let showSetup: () -> Void
    @State private var browsing = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if access.setup != nil {
                Button("如何打开工作区设置？", systemImage: "gearshape", action: showSetup)
                    .buttonStyle(.borderless)
                Divider()
            }
            Text("文件传输").font(.headline)
            if let folder = access.sharedFolder {
                HStack {
                    Label("只读共享中", systemImage: "folder.badge.person.crop").fontWeight(.medium)
                    Spacer()
                    Button("停止共享", action: access.stopSharing).disabled(access.stoppingShare)
                }
                Text(verbatim: folder.url.path).font(.callout).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true).privacySensitive()
                Text(verbatim: "虚拟机 → My Shared Files → " + folder.name)
                    .fixedSize(horizontal: false, vertical: true).privacySensitive()
            }
            Button(action: access.importFromMac) {
                Label("从宿主 Mac 导入…", systemImage: "tray.and.arrow.down")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent).controlSize(.large).disabled(access.busy)
            Text(access.sharedFolder == nil ? "选择文件或文件夹。单选本机文件夹可开启只读共享。" : "本次导入将复制文件。")
                .foregroundStyle(.secondary)
            Divider()
            Label("导出到宿主 Mac", systemImage: "tray.and.arrow.up").font(.headline)
            Text("在虚拟机的访达中打开「My Shared Files → 工作区文件传输」，点「导出到宿主 Mac」。")
            Divider()
            HStack {
                Label("USB 外设", systemImage: "cable.connector").font(.headline)
                Spacer()
                if !browsing {
                    Button("选择设备") { browsing = true; devices.start() }
                }
            }
            Text("U 盘和移动硬盘保留在宿主 Mac，使用上方的文件导入。")
                .font(.callout).foregroundStyle(.secondary)
            if browsing {
                if let issue = devices.issue {
                    Text(issue).foregroundStyle(.secondary)
                } else if devices.choices.isEmpty {
                    Text("未发现可用的 USB 外设").foregroundStyle(.secondary)
                } else {
                    ScrollView {
                        VStack(alignment: .leading, spacing: 12) {
                            ForEach(devices.choices) { device in
                                VStack(alignment: .leading, spacing: 5) {
                                    Text(device.title).font(.callout).fixedSize(horizontal: false, vertical: true)
                                    if device.eligible {
                                        Picker("连接到", selection: Binding(
                                            get: { access.attached == device.id },
                                            set: { guest in
                                                if guest { access.attach(device) }
                                                else { access.returnToMac() }
                                            }
                                        )) {
                                            Text("本机").tag(false)
                                            Text("虚拟机").tag(true)
                                        }
                                        .pickerStyle(.segmented)
                                        .disabled(access.busy || (access.attached != nil && access.attached != device.id))
                                    }
                                }
                            }
                        }
                    }
                    .frame(maxHeight: 230)
                }
            }
            if access.attached != nil {
                Button("断开并归还本机", action: access.returnToMac).disabled(access.busy)
            }
        }
        .frame(width: 334, alignment: .leading)
        .padding(18)
        .onAppear { if access.attached != nil { browsing = true } }
    }
}

struct WorkspaceAccessStatus: View {
    @ObservedObject var access: WorkspaceAccess
    var body: some View {
        if access.showingSetupHelp, let setup = access.setup, access.status == nil {
            WorkspaceSetupHint(offer: setup) { access.showingSetupHelp = false }
        }
        if let message = access.status {
            HStack(spacing: 10) {
                if let code = access.code {
                    Image(systemName: "iphone")
                    Text(message)
                    Text(verbatim: code).font(.system(.headline, design: .monospaced)).privacySensitive()
                } else {
                    if access.awaitingDestination { Image(systemName: "folder") }
                    else if access.busy { ProgressView().controlSize(.small) }
                    Text(message)
                }
                if access.awaitingDestination {
                    Button("取消导入", action: access.cancelWaiting)
                } else if !access.busy {
                    Button(action: access.dismissStatus) {
                        Image(systemName: "xmark").accessibilityLabel("关闭提示")
                    }.buttonStyle(.borderless)
                }
            }
            .padding(.vertical, 8)
        }
    }
}

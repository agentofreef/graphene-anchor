import Accessibility
import SwiftUI

private extension MachineRecord {
    var diskTitle: String {
        if isPhoneDisk { return settings.phoneFormat.title }
        return isEncrypted ? "旧版 APFS 加密盘" : "旧版未加密盘"
    }
}

extension MachineStorage {
    var allocatedText: String { Self.format(allocatedBytes) }
    var capacityText: String { Self.format(capacityBytes) }

    static func format(_ bytes: Int64) -> String {
        let gibibytes = Double(bytes) / 1_073_741_824
        guard gibibytes >= 0.01 else { return ByteCountFormatter.string(fromByteCount: bytes, countStyle: .file) }
        return gibibytes.formatted(.number.precision(.fractionLength(0...2))) + " GiB"
    }
}

extension Desktop {
    @objc func requestCreation() {
        let creation = workspaceCreation
        guard creation == .create else {
            showCreationIssue = true
            if let message = creation.message { AccessibilityNotification.Announcement(message).post() }
            return
        }
        showCreationIssue = false
        createMachine()
    }

    var workspaceCreation: WorkspaceCreation {
        let verification: WorkspaceCreation.Verification
        do {
            try requireNewWork()
            verification = .normal
        } catch PhoneError.continuation {
            verification = .limited
        } catch {
            verification = .unavailable
        }
        return .resolve(hasBinding: hasBinding, running: runtime != nil, backupInProgress: backupInProgress,
                        canSelect: canSelect, canManage: canManage, verification: verification)
    }
}

struct Manager: View {
    @ObservedObject var desktop: Desktop

    @FocusState private var listFocused: Bool

    var body: some View {
        let creation = desktop.showCreationIssue ? desktop.workspaceCreation : nil
        VStack(spacing: 0) {
            if let warning = desktop.backupWarning {
                HStack(spacing: 12) {
                    Label(warning.message, systemImage: "exclamationmark.triangle")
                        .font(.callout).fixedSize(horizontal: false, vertical: true).privacySensitive()
                    Spacer(minLength: 0)
                    Button("已知晓") { desktop.acknowledgeBackupWarning(warning) }
                }
                .padding(.horizontal, 20).padding(.vertical, 12)
                Divider()
            }
            if let creation, let message = creation.message {
                HStack(spacing: 12) {
                    Label(message, systemImage: "info.circle")
                        .font(.callout).fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 0)
                    if case .running = creation {
                        Button("回到桌面", systemImage: "desktopcomputer", action: desktop.returnToDesktop)
                            .disabled(!desktop.canReturn)
                    }
                    Button("知道了") { desktop.showCreationIssue = false }
                }
                .padding(.horizontal, 20).padding(.vertical, 12)
                Divider()
            }
            split
        }
        .onChange(of: creation) {
            if creation == .create { desktop.showCreationIssue = false }
        }
        .task(id: desktop.records) { await desktop.observeLibrary() }
        .sheet(item: $desktop.editor, onDismiss: focusList) { target in
            MachineEditor(desktop: desktop, target: target)
                .interactiveDismissDisabled(desktop.installation != nil)
        }
        .sheet(item: $desktop.removal, onDismiss: focusList) { record in
            RemovalConfirmation(desktop: desktop, record: record)
        }
    }

    private func focusList() {
        if desktop.sidebarVisible { listFocused = true }
    }

    private var split: some View {
        HSplitView {
            if desktop.sidebarVisible {
                sidebar.frame(minWidth: 194, idealWidth: 232, maxWidth: 300)
            }
            VStack(spacing: 0) {
                if let name = desktop.interruptedInstallationName {
                    HStack(spacing: 12) {
                        VStack(alignment: .leading, spacing: 4) {
                            Label("创建已中断：\(name)", systemImage: "exclamationmark.triangle")
                                .font(.headline).lineLimit(1).help(name)
                                Text("重试需重新批准并从头安装。退出会丢弃草稿。")
                                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                        }
                        Spacer(minLength: 0)
                        Button("丢弃草稿", action: desktop.discardInstallationDraft)
                        Button("检查并重试…", action: desktop.reviewInstallationDraft)
                    }
                    .padding(.horizontal, 22).padding(.vertical, 14)
                    Divider()
                }
                if let record = desktop.selected {
                    detail(record)
                } else {
                    ContentUnavailableView {
                        AnchorIcon(size: 80)
                        Text("还没有工作区")
                    } description: {
                        Text("新建工作区，或用原手机在这台 Mac 上恢复 GA05 加密备份。")
                    } actions: {
                        Button("新建工作区…", action: desktop.requestCreation)
                            .buttonStyle(.borderedProminent).controlSize(.large)
                        Button("从加密备份恢复…", action: desktop.restoreBackup)
                            .disabled(!desktop.canRestoreVolume)
                        if let reason = restoreIssue { Text(reason).font(.callout).foregroundStyle(.secondary) }
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
                Divider()
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(desktop.occupiedRecords) { record in
                        if let access = desktop.access(for: record) {
                            ActiveDevices(access: access, name: desktop.multipleGuests ? record.settings.name : nil)
                            if record == desktop.runtime { WorkspaceAccessStatus(access: access) }
                        }
                    }
                    HStack {
                        if let verification = desktop.workspaceVerification {
                            VerificationStatus(read: verification, volumeActive: true, parallel: desktop.multipleGuests)
                                .id(desktop.runtime?.id)
                        } else { desktop.verificationStatus }
                        Spacer()
                        Button("加密文件…", systemImage: "lock.doc", action: desktop.openVault)
                            .disabled(!desktop.canPresentVault)
                    }
                }
                .padding(.horizontal, 20).padding(.vertical, 10)
            }
            .frame(minWidth: 516, maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private var restoreIssue: String? {
        if desktop.backupInProgress { return "请等当前备份操作结束。" }
        if desktop.runtime != nil { return "请先在虚拟机中正常关机。" }
        if desktop.hasUnidentifiedWorkspaces { return "无法排除重复卷，请先处理无法识别的工作区。" }
        if !desktop.canRestoreVolume { return "请确认原手机可在前台审批，并结束其他操作。" }
        return nil
    }

    private func exportIssue(_ record: MachineRecord) -> String? {
        if !record.isPhoneDisk || record.settings.phoneFormat != .ga05 { return "只支持原手机登记的 GA05 卷。" }
        if desktop.runtime != nil { return "请先在虚拟机中正常关机。" }
        if record.hasSavedSnapshot { return "请先恢复快照并正常关机。导出不会删除快照。" }
        if desktop.backupInProgress { return "请等当前备份操作结束。" }
        if !desktop.canManage { return "请确认原手机可在前台审批，并结束其他操作。" }
        if !desktop.canExportVolume(record) { return "请用原手机启动工作区，并在虚拟机内正常关机一次。" }
        return nil
    }

    private func usage(_ record: MachineRecord) -> String {
        guard let storage = desktop.storage else { return desktop.runtime == nil ? "正在统计…" : "暂未统计" }
        return storage[record.id]?.allocatedText ?? "无法统计"
    }

    private var sidebar: some View {
        VStack(spacing: 0) {
            List(selection: Binding(get: { desktop.selection }, set: desktop.select)) {
                if !desktop.occupiedRecords.isEmpty {
                    Section("运行中 · \(desktop.occupiedRecords.filter(desktop.isRunning).count)") {
                        ForEach(desktop.occupiedRecords) { record in
                            row(record, running: true)
                                .onTapGesture { desktop.returnToGuest(record) }
                                .accessibilityAddTraits(.isButton)
                                .accessibilityHint("回到正在运行的虚拟机桌面")
                                .accessibilityAction { desktop.returnToGuest(record) }
                        }
                    }
                }
                let remaining = desktop.records.filter { !desktop.occupiedRecords.contains($0) }
                if !remaining.isEmpty {
                    Section(desktop.runtime == nil ? "工作区" : "其他工作区") {
                        ForEach(remaining) { record in row(record, running: false) }
                    }
                }
            }
            .listStyle(.sidebar).scrollContentBackground(.hidden)
            .padding(.top, 6)
            .focused($listFocused).onAppear(perform: focusList)
            .accessibilityLabel("工作区列表")
            if desktop.hasUnidentifiedWorkspaces {
                Label("已隐藏无法确认归属的工作区。", systemImage: "exclamationmark.triangle")
                    .font(.callout).foregroundStyle(.secondary).padding(14)
            }
            Divider()
            VStack(alignment: .leading, spacing: 12) {
                Button("新建工作区…", systemImage: "plus", action: desktop.requestCreation)
                    .help(desktop.canManage ? "新建工作区 (⌘N)" : "查看暂时无法新建工作区的原因")
                Button("从加密备份恢复…", systemImage: "square.and.arrow.down", action: desktop.restoreBackup)
                    .disabled(!desktop.canRestoreVolume).help(restoreIssue ?? "需原手机单独批准")
                HStack {
                    Button("锁定应用", systemImage: "lock", action: desktop.lockApplication)
                        .help("锁定整个应用 (⇧⌘L)")
                    Spacer()
                    AppVersionLabel()
                }
            }
            .buttonStyle(.borderless).frame(maxWidth: .infinity, alignment: .leading).padding(16)
        }
        .background(.bar)
    }

    private func row(_ record: MachineRecord, running: Bool) -> some View {
        let status = running ? (desktop.isRunning(record) ? "运行中" : "正在关闭") : record.problem != nil ? "配置异常" :
            record.hasSavedSnapshot ? "已保存快照" : usage(record)
        return Label {
            VStack(alignment: .leading, spacing: 3) {
                Text(record.settings.name).lineLimit(1).truncationMode(.middle)
                Text(status).font(.caption).monospacedDigit().foregroundStyle(.secondary).lineLimit(1)
            }
        } icon: {
            Image(systemName: running ? "play.circle.fill" : "desktopcomputer").font(.title3)
        }
        .frame(maxWidth: .infinity, alignment: .leading).padding(.vertical, 5)
        .contentShape(Rectangle()).tag(record.id).help(record.settings.name)
        .contextMenu {
            if running {
                Button("回到桌面", systemImage: "desktopcomputer") { desktop.returnToGuest(record) }
                    .disabled(!desktop.canReturn(to: record))
                Button(desktop.disconnectTitle, action: desktop.endSession).disabled(!desktop.canEndSession)
                Divider()
            }
            if record.problem == nil {
                Group {
                    if record.isPhoneDisk {
                        Button("重命名与设置…", systemImage: "gearshape") {
                            desktop.select(record.id)
                            if desktop.selected == record { desktop.editMachine() }
                        }
                    }
                    Button("在访达中显示工作区", systemImage: "folder") { desktop.reveal(record, disk: false) }
                    Button("在访达中显示系统盘", systemImage: "internaldrive") { desktop.reveal(record, disk: true) }
                }
                .disabled(!desktop.canManage)
                Divider()
                Button("导出加密卷…", systemImage: "square.and.arrow.up") {
                    if desktop.canExportVolume(record) { desktop.exportVolume(record) }
                }.disabled(!desktop.canExportVolume(record))
                Button("从加密备份恢复…", systemImage: "square.and.arrow.down", action: desktop.restoreBackup)
                    .disabled(!desktop.canRestoreVolume)
                Divider()
                Button("永久删除工作区…", systemImage: "trash", role: .destructive) {
                    desktop.requestRemoval(of: record)
                }.disabled(!desktop.canManage)
            }
        }
    }

    @ViewBuilder private func detail(_ record: MachineRecord) -> some View {
        if let problem = record.problem {
            ContentUnavailableView("无法打开此工作区", systemImage: "exclamationmark.triangle",
                                   description: Text(problem))
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
            HStack(spacing: 12) {
                Image(systemName: "desktopcomputer")
                    .font(.system(size: 30, weight: .regular))
                    .foregroundStyle(Color.accentColor).accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 3) {
                    Text(record.settings.name).font(.title2.bold()).lineLimit(2)
                        .help(record.settings.name).textSelection(.enabled)
                    Text("macOS · \(record.settings.cores) 核 · \(record.settings.ramGiB) GiB 内存")
                        .font(.callout).foregroundStyle(.secondary)
                }
                Spacer()
                if record.isPhoneDisk {
                    Button(action: desktop.editMachine) {
                        Label("设置…", systemImage: "gearshape")
                    }
                    .disabled(!desktop.canManage).help("重命名与设置 (⌘,)")
                } else {
                    Text("旧版工作区无法启动").foregroundStyle(.secondary)
                }
            }
            .padding(.horizontal, 24).padding(.vertical, 16)
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    if record.isPhoneDisk, let message = desktop.libraryNotice(for: record) {
                        Label(message, systemImage: "exclamationmark.triangle")
                            .foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
                    }
                    if desktop.occupiedRecords.contains(record) {
                        VStack(alignment: .leading, spacing: 10) {
                            if desktop.isRunning(record) {
                                Label("运行中", systemImage: "play.circle.fill").font(.headline)
                                Button("回到桌面", systemImage: "arrow.right.circle") { desktop.returnToGuest(record) }
                                    .buttonStyle(.borderedProminent).controlSize(.large)
                                    .disabled(!desktop.canReturn(to: record))
                            } else { ProgressView("正在结束会话…") }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    } else if record.isPhoneDisk {
                        if desktop.multipleGuests {
                            Label("已有两台虚拟机运行，请先在其中一台内正常关机。", systemImage: "desktopcomputer")
                        } else if let running = desktop.runtime, record.sharesDisk(with: running) {
                            Label("该系统盘已在运行。", systemImage: "lock.fill")
                        } else {
                            if desktop.runtime != nil {
                                Text((try? desktop.requireNewWork()) == nil
                                     ? "请先在手机上切回在线授权。"
                                     : "启动第二台需要手机单独批准。断开验证将同时锁定两台。")
                                    .foregroundStyle(.secondary)
                            }
                            LaunchControls(desktop: desktop, record: record)
                                .id(desktop.inputID).disabled(!desktop.canLaunch(record))
                        }
                    } else {
                        HStack {
                            Button("在访达中显示工作区", systemImage: "folder") { desktop.reveal(record, disk: false) }
                            Button("永久删除工作区…", systemImage: "trash", role: .destructive) {
                                desktop.requestRemoval(of: record)
                            }
                        }.disabled(!desktop.canManage)
                    }
                    summary(record)
                    backup(record)
                }
                .frame(maxWidth: 640).padding(24).frame(maxWidth: .infinity)
            }
        }
    }

    private func backup(_ record: MachineRecord) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Label("加密备份", systemImage: "externaldrive.badge.checkmark").font(.headline)
            Text("仅限正常关机且无快照的 GA05 卷。导出和恢复分别需要原手机批准，备份只能在原 Mac 上恢复。")
                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            HStack {
                Button("导出加密卷…", systemImage: "square.and.arrow.up", action: desktop.exportSelectedVolume)
                    .disabled(!desktop.canExportVolume(record))
                Button("从加密备份恢复…", systemImage: "square.and.arrow.down", action: desktop.restoreBackup)
                    .disabled(!desktop.canRestoreVolume)
            }
            let issue = exportIssue(record)
            let restore = restoreIssue
            Group {
                if let issue, issue == restore {
                    Text("导出和恢复：\(issue)")
                } else {
                    if let issue { Text("导出：\(issue)") }
                    if let restore { Text("恢复：\(restore)") }
                }
            }
            .font(.callout).foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func summary(_ record: MachineRecord) -> some View {
        let settings = record.settings
        let running = desktop.isRunning(record)
        return VStack(alignment: .leading, spacing: 12) {
            summaryRow("系统盘", icon: record.isPhoneDisk ? "lock" : "internaldrive") {
                if record.isPhoneDisk {
                    Text(running ? "整卷已接通" : desktop.occupiedRecords.contains(record) ? "正在关闭" : "已锁定")
                }
                else { Text(record.diskTitle).foregroundStyle(.orange) }
                if let size = desktop.storage?[record.id] {
                    Text("· \(size.capacityText)").monospacedDigit().foregroundStyle(.secondary)
                }
            }
            Divider()
            summaryRow("工作区占用", icon: "internaldrive") {
                Text(usage(record)).monospacedDigit()
            }
            .help("按整个工作区已分配的磁盘块统计，不含共用安装镜像。APFS 共享块可能影响实际可释放空间。")
            Divider()
            summaryRow("网络", icon: settings.sharedNetwork ? "network" : "network.slash") {
                Text(settings.sharedNetwork ? "共享 Mac 网络" : "离线")
            }
            Divider()
            summaryRow("时钟", icon: "clock") {
                Text(settings.timeZoneID ?? "跟随本机").foregroundStyle(.secondary)
                WorkspaceClock(settings: settings)
            }
            if !running && record.hasSavedSnapshot {
                Divider()
                Label("已保存加密快照", systemImage: "lock.doc")
            } else if record.isPhoneDisk {
                Divider()
                summaryRow("验证中断时", icon: "lock.shield") {
                    Text(settings.effectiveFreezePolicy.title)
                }
            }
            Divider()
            DisclosureGroup("系统盘详情与存储位置") {
                if record.isPhoneDisk {
                    PhoneDiskInfo(format: settings.phoneFormat, volumeLabel: settings.volumeLabel)
                        .padding(.top, 8)
                    FreezePolicyNotice(policy: settings.effectiveFreezePolicy)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                location("工作区", record: record, disk: false)
                location(record.diskTitle, record: record, disk: true)
            }
        }
        .padding(16)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
        .id(record.id)
    }

    private func summaryRow(_ title: String, icon: String, @ViewBuilder value: () -> some View) -> some View {
        HStack(spacing: 8) {
            Image(systemName: icon).frame(width: 18).foregroundStyle(.secondary).accessibilityHidden(true)
            Text(title)
            Spacer(minLength: 8)
            value()
        }
        .accessibilityElement(children: .combine)
    }

    private func location(_ name: String, record: MachineRecord, disk: Bool) -> some View {
        let url = disk ? record.diskURL : record.folder
        return VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text(name).fontWeight(.medium)
                Spacer()
                Button("在访达中显示", systemImage: "folder") { desktop.reveal(record, disk: disk) }
                    .buttonStyle(.link).disabled(!desktop.canManage).accessibilityLabel("在访达中显示\(name)")
            }
            Text(url.path).font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary)
                .textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
        }
        .padding(.top, 8)
    }
}

private struct ActiveDevices: View {
    @ObservedObject var access: WorkspaceAccess
    let name: String?

    var body: some View {
        if access.sharedFolder != nil || access.attached != nil {
            HStack(spacing: 12) {
                if let name { Text(verbatim: name).lineLimit(1).privacySensitive() }
                if access.sharedFolder != nil {
                    Label("只读共享中", systemImage: "folder.badge.person.crop")
                    Button("停止共享", action: access.stopSharing).disabled(access.stoppingShare)
                }
                if access.attached != nil {
                    Label("USB 已接入虚拟机", systemImage: "cable.connector")
                    Button("断开并归还本机", action: access.returnToMac).disabled(access.busy)
                }
            }
            .padding(.vertical, 6)
        }
    }
}

private struct RemovalConfirmation: View {
    @ObservedObject var desktop: Desktop
    let record: MachineRecord
    @State private var password = ""
    @State private var issue: String?
    @State private var submission: Task<Void, Never>?

    private var requiresPassword: Bool { !record.isPhoneDisk && record.settings.passwordCheck != nil }

    private var removalNotice: String {
        switch record.settings.phoneFormat {
        case .ga02: return "删除本机文件无法收回已交付的明文。"
        case .ga04: return "删除本机文件无法收回已交付的页密钥和明文。"
        case .ga05: return "删除本机文件无法收回已交付的明文或工作密钥。密钥一旦泄露，仍可离线解密整卷的历史和后续版本。"
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Label("永久删除工作区“\(record.settings.name)”？", systemImage: "trash")
                .font(.title3.bold()).fixedSize(horizontal: false, vertical: true)
            Text("将永久删除整个工作区，包括系统盘、应用和设置。文件不会进入废纸篓，此操作无法撤销。安装镜像将保留。")
                .fixedSize(horizontal: false, vertical: true)
            if record.isPhoneDisk {
                Text("\(record.diskTitle) · \(record.diskURL.lastPathComponent)")
                Text(removalNotice)
                    .font(.callout).fixedSize(horizontal: false, vertical: true)
            }
            if let size = desktop.storage?[record.id] {
                Text("硬盘实际占用：\(size.allocatedText)").fontWeight(.medium)
            }
            Text(record.folder.path).textSelection(.enabled).font(.system(.caption, design: .monospaced))
                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if requiresPassword {
                SecureField("输入旧版工作区密码以确认永久删除", text: $password).textFieldStyle(.roundedBorder)
                    .disabled(submission != nil)
            }
            if let issue { Text(issue).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true) }
            HStack {
                if submission != nil { ProgressView("正在验证安全机…").controlSize(.small) }
                Spacer()
                Button("取消") {
                    submission?.cancel()
                    desktop.removal = nil
                }.keyboardShortcut(.cancelAction)
                Button("永久删除", role: .destructive, action: submit)
                    .disabled(submission != nil || (requiresPassword && password.isEmpty))
            }
        }
        .padding(24).frame(width: 440)
        .onDisappear { submission?.cancel() }
    }

    private func submit() {
        guard submission == nil, desktop.removal == record else { return }
        defer { password = "" }
        let confirmationID = desktop.inputID
        do {
            let intent = try desktop.beginLocalChange()
            issue = nil
            submission = Task { [password] in
                defer { submission = nil }
                do {
                    try await desktop.deletePermanently(record, password: password, confirmationID: confirmationID, intent: intent)
                } catch {
                    guard !Task.isCancelled, desktop.inputID == confirmationID, desktop.removal == record else { return }
                    issue = error.localizedDescription
                }
            }
        } catch { issue = error.localizedDescription }
    }
}

struct LaunchControls: View {
    @ObservedObject var desktop: Desktop
    let record: MachineRecord
    private var resuming: Bool { record.hasSavedSnapshot }
    @State private var guestPassword = ""
    @State private var confirmation = ""
    @State private var includeTimeTool = false
    @State private var quickChoice: Bool?
    @State private var issue: String?

    private var canProvision: Bool { !resuming && desktop.supportsSetup(record) }
    private var quick: Bool { canProvision && (quickChoice ?? desktop.preferQuickSetup) }
    var body: some View {
        if record.isPhoneDisk, record.problem == nil {
            controls
        }
    }

    private var controls: some View {
        VStack(spacing: 12) {
            if canProvision {
                Picker("首次开机", selection: Binding(get: { quick }, set: { quickChoice = $0 })) {
                    Text("快速设置").tag(true)
                    Text("手动设置").tag(false)
                }
                .pickerStyle(.segmented).frame(maxWidth: 320)
                .onChange(of: quickChoice) { clearInputs() }
                if quick {
                    Text("密码只用于客机账户 \(record.settings.loginName)，不能解锁系统盘。")
                        .foregroundStyle(.secondary).font(.callout).multilineTextAlignment(.center)
                    SecureField("客机登录密码", text: $guestPassword).frame(maxWidth: 300)
                    SecureField("再次输入客机登录密码", text: $confirmation).frame(maxWidth: 300)
                } else {
                    Text("首次开机后无法再使用快速设置。")
                        .font(.callout).foregroundStyle(.secondary)
                }
            }
            if !resuming, record.settings.setup != nil {
                Label("登录后，在客机访达的 My Shared Files 中打开「工作区设置」。", systemImage: "gearshape")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            if let issue { Text(issue).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true) }
            HStack(spacing: 12) {
                if resuming {
                    Button("删除快照…", role: .destructive) { desktop.confirmDiscardSnapshot(record) }
                    Spacer()
                } else if record.settings.effectiveFreezePolicy != .snapshot {
                    Menu {
                        Toggle("附带时间设置工具", isOn: $includeTimeTool)
                    } label: {
                        Label(includeTimeTool ? "已附带时间工具" : "启动选项", systemImage: "slider.horizontal.3")
                    }
                    .fixedSize().help("启动时可附带只读设置盘，用于调整虚拟机的时区和时钟。")
                    Spacer()
                }
                Button(action: submit) {
                    Label(launchTitle, systemImage: "play.fill").padding(.horizontal, 10)
                }
                .buttonStyle(.borderedProminent).controlSize(.large)
                .keyboardShortcut(.return, modifiers: .command)
                .disabled(quick && (guestPassword.isEmpty || confirmation.isEmpty))
                .help(resuming ? "请求原手机批准恢复" : "请求手机批准后全屏启动")
            }
        }
        .textFieldStyle(.roundedBorder)
    }

    private var launchTitle: String {
        if resuming { return "恢复快照" }
        return quick ? "启动并快速设置" : "启动工作区"
    }

    private func clearInputs() {
        guestPassword = ""
        confirmation = ""
        issue = nil
    }

    private func submit() {
        guard desktop.canLaunch(record) else { return }
        guard !quick || guestPassword == confirmation else {
            clearInputs()
            issue = "两次输入的客机登录密码不一致。"
            return
        }
        let account = quick ? guestPassword : nil
        clearInputs()
        do {
            try desktop.authorize(record, guestPassword: account, includeTimeTool: includeTimeTool)
        } catch {
            issue = error.localizedDescription
        }
    }
}

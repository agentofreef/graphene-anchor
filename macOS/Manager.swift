import SwiftUI

private extension MachineRecord {
    var diskTitle: String {
        if isPhoneDisk { return "手机加密盘" }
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

struct Manager: View {
    @ObservedObject var desktop: Desktop

    var body: some View {
        HSplitView {
            sidebar.frame(minWidth: 190, idealWidth: 228, maxWidth: 266)
            VStack(spacing: 0) {
                if let name = desktop.interruptedInstallationName {
                    HStack(spacing: 12) {
                        VStack(alignment: .leading, spacing: 4) {
                            Label("创建已中断：\(name)", systemImage: "exclamationmark.triangle")
                                .font(.headline).lineLimit(1).help(name)
                            Text("仅保留设置和本机镜像选择，退出应用即丢弃。重试需重新审批并从头安装。")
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
                        appIcon
                        Text("创建第一个工作区")
                    } description: {
                        Text("新工作区采用实验性系统盘，仅由 Android 手机按块解密。创建和运行均需手机批准，无法用密码恢复。")
                    } actions: {
                        Button("新建工作区…", action: desktop.createMachine)
                            .buttonStyle(.borderedProminent).controlSize(.large)
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
                Divider()
                Label("仅限测试数据 · 宿主机可能读取明文", systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange).font(.callout).padding(12)
            }
            .frame(minWidth: 570, maxWidth: .infinity, maxHeight: .infinity)
        }
        .task(id: desktop.records) { await desktop.measureStorage() }
        .sheet(item: $desktop.editor) { target in
            MachineEditor(desktop: desktop, target: target)
                .interactiveDismissDisabled(desktop.installation != nil)
        }
        .sheet(item: $desktop.removal) { record in
            RemovalConfirmation(desktop: desktop, record: record)
        }
    }

    @ViewBuilder private var appIcon: some View {
        if Bundle.main.bundleURL.pathExtension == "app" {
            Image(nsImage: NSApp.applicationIconImage).resizable().frame(width: 70, height: 70)
                .accessibilityHidden(true)
        } else {
            Image(systemName: "lock.desktopcomputer")
                .font(.system(size: 48, weight: .light)).foregroundStyle(Color.accentColor)
                .accessibilityHidden(true)
        }
    }

    private func usage(_ record: MachineRecord) -> String {
        guard let storage = desktop.storage else { return "正在统计…" }
        return storage[record.id]?.allocatedText ?? "无法统计"
    }

    private var sidebar: some View {
        VStack(spacing: 0) {
            HStack {
                Text("工作区").font(.headline)
                Spacer()
                Text("\(desktop.records.count)").foregroundStyle(.secondary).monospacedDigit()
            }
            .padding(.horizontal, 18).frame(height: 52)
            List(selection: Binding(get: { desktop.selection }, set: desktop.select)) {
                ForEach(desktop.records) { record in
                    Label {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(record.settings.name).lineLimit(1)
                            Text(record.problem == nil ? "\(record.diskTitle) · \(usage(record))" : "配置异常")
                                .font(.caption).monospacedDigit().foregroundStyle(.secondary).lineLimit(1)
                        }
                    } icon: {
                        Image(systemName: record.problem == nil ? "desktopcomputer" : "exclamationmark.triangle")
                            .font(.title3)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading).padding(.vertical, 6)
                    .contentShape(Rectangle()).tag(record.id).help(record.settings.name)
                    .contextMenu {
                        if record.problem == nil {
                            if record.isPhoneDisk {
                                Button("重命名与设置…", systemImage: "gearshape") {
                                    desktop.select(record.id)
                                    desktop.editMachine()
                                }
                            }
                            Button("在访达中显示工作区", systemImage: "folder") { desktop.reveal(record, disk: false) }
                            Button("在访达中显示\(record.diskTitle)", systemImage: "internaldrive") {
                                desktop.reveal(record, disk: true)
                            }
                            Divider()
                            Button("永久删除工作区…", systemImage: "trash", role: .destructive) {
                                desktop.requestRemoval(of: record)
                            }
                        }
                    }
                }
            }
            .listStyle(.sidebar).scrollContentBackground(.hidden)
            if desktop.hasUnidentifiedWorkspaces {
                Label("已隐藏无法确认归属的工作区。", systemImage: "exclamationmark.triangle")
                    .font(.callout).foregroundStyle(.secondary).padding(14)
            }
            Divider()
            VStack(alignment: .leading, spacing: 14) {
                Button(action: desktop.openPairing) { Label("锁定工作区列表", systemImage: "lock.iphone") }
                Button(action: desktop.openVault) { Label("文件保护库…", systemImage: "lock.doc") }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .buttonStyle(.borderless).padding(14)
            Divider()
            Button(action: desktop.createMachine) {
                Label("新建工作区…", systemImage: "plus.circle.fill").frame(maxWidth: .infinity, alignment: .leading)
            }
            .buttonStyle(.borderless).controlSize(.large).padding(14).help("新建工作区 (⌘N)")
        }
        .background(.bar)
    }

    @ViewBuilder private func detail(_ record: MachineRecord) -> some View {
        if let problem = record.problem {
            ContentUnavailableView("无法打开此工作区", systemImage: "exclamationmark.triangle",
                                   description: Text(problem))
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
            HStack {
                if record.isPhoneDisk {
                    Label("已锁定", systemImage: "lock.fill").foregroundStyle(.secondary)
                    Text(record.diskTitle).foregroundStyle(.secondary)
                    Spacer()
                    Button(action: desktop.editMachine) {
                        Label("重命名与设置…", systemImage: "gearshape")
                    }
                    .help("编辑工作区 (⌘,)")
                } else {
                    Label(record.diskTitle, systemImage: "internaldrive").foregroundStyle(.orange)
                    Spacer()
                    Text("旧版工作区不支持编辑或启动").foregroundStyle(.secondary)
                }
            }
            .padding(.horizontal, 22).frame(height: 52)
            Divider()
            GeometryReader { bounds in
                ScrollView {
                    VStack(spacing: bounds.size.height < 500 ? 12 : 20) {
                        VStack(spacing: 7) {
                            if bounds.size.height >= 500 { appIcon }
                            Text(record.settings.name).font(.title.bold()).lineLimit(2)
                                .multilineTextAlignment(.center).textSelection(.enabled)
                            Text("macOS   ·   4 核   ·   8 GiB 内存")
                                .foregroundStyle(.secondary).font(.callout)
                        }
                        summary(record)
                        if record.isPhoneDisk {
                            if let reason = desktop.stopReason {
                                Label("虚拟机已停止：\(reason)", systemImage: "exclamationmark.triangle")
                                    .foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
                            }
                            LaunchControls(desktop: desktop, record: record, resuming: false)
                                .id(desktop.inputID)
                        } else {
                            HStack {
                                Button("在访达中显示工作区", systemImage: "folder") { desktop.reveal(record, disk: false) }
                                Button("永久删除工作区…", systemImage: "trash", role: .destructive) {
                                    desktop.requestRemoval(of: record)
                                }
                            }
                        }
                    }
                    .frame(maxWidth: 474).padding(.horizontal, 26)
                    .padding(.vertical, bounds.size.height < 500 ? 12 : 26)
                    .frame(maxWidth: .infinity, minHeight: bounds.size.height)
                }
            }
        }
    }

    private func summary(_ record: MachineRecord) -> some View {
        let settings = record.settings
        return VStack(spacing: 10) {
            HStack {
                Label("硬盘实际占用", systemImage: "internaldrive")
                Spacer()
                Text(usage(record)).monospacedDigit().fontWeight(.medium)
                if let size = desktop.storage?[record.id] {
                    Text("· 系统盘容量 \(size.capacityText)").foregroundStyle(.secondary)
                }
            }
            .help("按整个工作区已分配的磁盘块统计，不含共用安装镜像。APFS 共享块可能影响实际可释放空间。")
            Divider()
            DisclosureGroup("存储位置") {
                location("工作区", record: record, disk: false)
                location(record.diskTitle, record: record, disk: true)
            }
            Divider()
            HStack {
                Label("网络", systemImage: settings.sharedNetwork ? "network" : "network.slash")
                Spacer()
                Text(settings.sharedNetwork ? "共享本机网络 (NAT)" : "离线 · 无网卡")
            }
            Divider()
            HStack {
                Label("控制端时钟", systemImage: "clock")
                Spacer()
                Text(settings.timeZoneID ?? "跟随本机 · \(settings.zone.identifier)").lineLimit(1)
                WorkspaceClock(settings: settings).fontWeight(.medium)
            }
            if record.isPhoneDisk {
                Divider()
                PhoneDiskInfo(volumeID: settings.phoneVolumeID)
                Divider()
                VStack(alignment: .leading, spacing: 6) {
                    Label("冻结时：\(settings.effectiveFreezePolicy.title)", systemImage: "exclamationmark.triangle")
                        .fontWeight(.medium)
                    FreezePolicyNotice(policy: settings.effectiveFreezePolicy)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .padding(16).background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 12))
    }

    private func location(_ name: String, record: MachineRecord, disk: Bool) -> some View {
        let url = disk ? record.diskURL : record.folder
        return VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text(name).fontWeight(.medium)
                Spacer()
                Button("在访达中显示", systemImage: "folder") { desktop.reveal(record, disk: disk) }
                    .buttonStyle(.link).accessibilityLabel("在访达中显示\(name)")
            }
            Text(url.path).font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary)
                .textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
        }
        .padding(.top, 8)
    }
}

private struct RemovalConfirmation: View {
    @ObservedObject var desktop: Desktop
    let record: MachineRecord
    @State private var password = ""
    @State private var issue: String?
    @State private var submission: Task<Void, Never>?

    private var requiresPassword: Bool { !record.isPhoneDisk && record.settings.passwordCheck != nil }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Label("永久删除工作区“\(record.settings.name)”？", systemImage: "trash")
                .font(.title3.bold()).fixedSize(horizontal: false, vertical: true)
            Text("将永久删除整个工作区，包括系统盘、应用和设置。文件不会进入废纸篓，此操作无法撤销。安装镜像将保留。")
                .fixedSize(horizontal: false, vertical: true)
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
    let resuming: Bool
    @State private var guestPassword = ""
    @State private var confirmation = ""
    @State private var includeTimeTool = false
    @State private var quickChoice: Bool?
    @State private var issue: String?

    private var canProvision: Bool { !resuming && desktop.supportsSetup(record) }
    private var quick: Bool { canProvision && (quickChoice ?? desktop.preferQuickSetup) }
    private var restoringSnapshot: Bool {
        guard resuming, case .paused(let report) = desktop.state else { return false }
        return report.saveDuration != nil
    }

    var body: some View {
        if record.isPhoneDisk, record.problem == nil {
            VStack(spacing: 12) {
                if resuming {
                    PhoneDiskInfo(volumeID: record.settings.phoneVolumeID, restoringSnapshot: restoringSnapshot)
                }
                if let code = desktop.approvalCode {
                    Text("请在 Android 上批准本次运行").font(.title2.bold())
                    PhoneDiskApproval(desktop: desktop, code: code)
                } else {
                    controls
                }
            }
        }
    }

    private var controls: some View {
        VStack(spacing: 12) {
            if !resuming {
                Toggle("本次启动附带客机时间设置工具", isOn: $includeTimeTool)
                    .help("只读设置盘，不共享宿主机目录。登录客机后可手动应用时区、时钟格式与自动校时选项。")
                if includeTimeTool {
                    Text("登录后，在访达中打开 AnchorTime 设置盘并确认更改。")
                        .font(.callout).foregroundStyle(.secondary)
                }
                if canProvision {
                    Picker("首次开机", selection: Binding(get: { quick }, set: { quickChoice = $0 })) {
                        Text("快速设置").tag(true)
                        Text("手动设置").tag(false)
                    }
                    .pickerStyle(.segmented).frame(maxWidth: 320)
                    .onChange(of: quickChoice) { clearInputs() }
                    if quick {
                        Text("密码仅用于登录客机账户 lab，不能解锁或恢复系统盘。不启用自动登录或 SSH。")
                            .foregroundStyle(.secondary).font(.callout).multilineTextAlignment(.center)
                        SecureField("客机登录密码", text: $guestPassword).frame(maxWidth: 300)
                        SecureField("再次输入客机登录密码", text: $confirmation).frame(maxWidth: 300)
                    } else {
                        Text("开机后在客机中完成设置。首次开机后不能再使用快速设置。")
                            .font(.callout).foregroundStyle(.secondary)
                    }
                }
            }
            if let issue { Text(issue).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true) }
            Button(action: submit) {
                Label(launchTitle,
                      systemImage: "play.fill")
                    .padding(.horizontal, 10)
            }
            .buttonStyle(.borderedProminent).controlSize(.large)
            .disabled(quick && (guestPassword.isEmpty || confirmation.isEmpty))
        }
        .textFieldStyle(.roundedBorder)
    }

    private var launchTitle: String {
        if restoringSnapshot { return "请求原安全机授权并恢复快照" }
        if resuming { return "请求手机授权并恢复" }
        return quick ? "请求手机授权并快速设置" : "请求手机授权并进入全屏"
    }

    private func clearInputs() {
        guestPassword = ""
        confirmation = ""
        issue = nil
    }

    private func submit() {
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

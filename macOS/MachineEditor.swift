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
                                        freezePolicy: settings.freezePolicy, setup: settings.setup,
                                        cpuCount: settings.cpuCount, memoryGiB: settings.memoryGiB)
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
            Text("请核对手机上的 8 位核对码")
                .font(.callout).multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true)
        }
    }
}

extension FreezePolicy {
    var title: String {
        switch self {
        case .stop: return "立即停机，丢弃未保存的进度"
        case .snapshot: return "保存加密快照"
        }
    }
}

struct FreezePolicyNotice: View {
    let policy: FreezePolicy

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            switch policy {
            case .stop:
                Text("强制停机会丢失未保存的进度，可能损坏正在写入的数据。系统盘保留。")
            case .snapshot:
                Text("快照加密保存在磁盘上，恢复需原手机批准。")
            }
        }
        .font(.callout)
        .fixedSize(horizontal: false, vertical: true)
    }
}

struct PhoneDiskInfo: View {
    let format: PhoneDiskFormat
    var volumeLabel: String?
    var restoringSnapshot = false

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Label("\(format.title) · 整盘读写", systemImage: "lock.fill")
                .help(format.notice)
            if let volumeLabel {
                Text("卷 ID  \(volumeLabel)")
                    .font(.system(.callout, design: .monospaced)).textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Group {
                switch format {
                case .ga02:
                    Text("密钥留在手机。Mac 能读取并保留明文。")
                case .ga04:
                    Text("手机按需发送页密钥。Mac 留存的密钥仍可解密对应版本。")
                case .ga05:
                    Text("每次批准都向 Mac 发送同一把整卷工作密钥。每 2 秒验证一次，密钥本身不过期。泄露会影响历史及后续版本。")
                }
                if restoringSnapshot { Text("恢复成功后自动删除快照。") }
            }
            .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

struct PhoneDiskApproval: View {
    @ObservedObject var desktop: Desktop
    let code: String

    var body: some View {
        if code.isEmpty {
            ProgressView("正在连接手机…")
        } else {
            VerificationCode(code: code)
        }
        Button("取消请求") { desktop.disconnect(silent: false) }.keyboardShortcut(.cancelAction)
    }
}

struct MachineEditor: View {
    @ObservedObject var desktop: Desktop
    let target: MachineEditorTarget
    @State private var draft: MachineSettings
    @State private var image = ImageChoice.automatic
    @State private var step = SetupStep.machine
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
            initial.setup = WorkspaceSetup()
            initial.cpuCount = MachineStore.coreOptions.last(where: { $0 <= MachineStore.guestCPUCount })
            initial.memoryGiB = MachineStore.memoryOptions.last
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
        (target.creating && image == .automatic) ||
        (target.record?.hasSavedSnapshot != true && draft.resourceIssue != nil)
    }

    private var submitTitle: String {
        guard target.creating else { return "保存" }
        return image == .download ? "下载并申请创建" : "申请创建"
    }

    private var installationNotice: some View {
        Text("安装时请保持手机在线。锁屏前先开启后台验证（最长 3 小时）。验证中断需重新安装。")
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
                    Text("等待手机批准创建工作区").font(.title2.bold())
                    Text(draft.name).lineLimit(1)
                    PhoneDiskInfo(format: .newVolumeDefault, volumeLabel: label)
                    installationNotice
                    PhoneDiskApproval(desktop: desktop, code: code)
                case .installing(let progress):
                    Text("正在安装 macOS").font(.title2.bold())
                    Text(draft.name).lineLimit(1)
                    desktop.verificationStatus
                    ProgressView(value: progress).accessibilityLabel("安装进度")
                    Text("\(Int(progress * 100))%").monospacedDigit().foregroundStyle(.secondary)
                    installationNotice
                }
            }
            .padding(36).frame(width: 460)
        } else if target.creating {
            SetupWizard(draft: $draft, step: $step, source: creationSource, options: systemOptions,
                        ready: !disabled, submitting: desktop.editorSubmission != nil, issue: issue,
                        submitTitle: submitTitle, cancel: { desktop.editor = nil }, submit: submit)
        } else {
            VStack(spacing: 0) {
                Text("重命名与设置")
                    .font(.title2.bold())
                    .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 22).padding(.vertical, 16)
                Divider()
                Form {
                    TextField("名称", text: $draft.name).focused($editingName)
                    systemOptions
                    Section {
                        Toggle("附带工作区设置工具", isOn: Binding(
                            get: { draft.setup != nil },
                            set: { draft.setup = $0 ? WorkspaceSetup() : nil }
                        ))
                        .disabled(target.record?.hasSavedSnapshot == true)
                    } footer: {
                        Text("下次冷启动后，在客机中打开「工作区设置」并确认。更改预设不会卸载软件或覆盖已应用的设置。")
                    }
                    if let setup = Binding($draft.setup) {
                        Group {
                            DevelopmentOptions(plan: setup, network: draft.sharedNetwork)
                            DesktopOptions(plan: setup)
                        }
                        .disabled(target.record?.hasSavedSnapshot == true)
                    }
                    Section {
                        PhoneDiskInfo(format: draft.phoneFormat, volumeLabel: draft.volumeLabel)
                    }
                }
                .formStyle(.grouped)
                .disabled(desktop.editorSubmission != nil)
                Divider()
                HStack {
                    if desktop.editorSubmission != nil {
                        ProgressView("正在验证安全机…").controlSize(.small)
                    } else if let issue = issue ?? draft.resourceIssue {
                        Text(issue).font(.callout).foregroundStyle(.red).lineLimit(3).help(issue)
                    }
                    Spacer()
                    Button("取消") {
                        desktop.editorSubmission?.cancel()
                        desktop.editor = nil
                    }.keyboardShortcut(.cancelAction)
                    Button(submitTitle, action: submit)
                        .keyboardShortcut(.defaultAction).disabled(disabled)
                }
                .padding(16)
            }
            .frame(width: 544, height: 580)
            .onAppear { editingName = true }
        }
    }

    @ViewBuilder private var creationSource: some View {
        imageChoice
        if target.retry != nil {
            Text("已沿用上次设置。新系统盘需重新批准并安装。").font(.callout)
        }
        if image == .download {
            Text("将下载并保留 macOS 镜像，约数十 GB。").font(.callout)
        }
        Text(step == .review ? "\(draft.cores) 核 · \(draft.ramGiB) GiB 内存 · 64 GiB 系统盘" :
             "64 GiB 加密系统盘 · 工作区设置工具需要 macOS 14 或以上")
            .foregroundStyle(.secondary).font(.callout)
    }

    @ViewBuilder private var systemOptions: some View {
        Section {
            Picker("处理器", selection: Binding(get: { draft.cores }, set: { draft.cpuCount = $0 })) {
                ForEach(MachineStore.coreOptions, id: \.self) { Text("\($0) 核").tag($0) }
            }
            Picker("内存", selection: Binding(get: { draft.ramGiB }, set: { draft.memoryGiB = $0 })) {
                ForEach(MachineStore.memoryOptions, id: \.self) { Text("\($0) GiB").tag($0) }
            }
            Picker("冻结时", selection: Binding(
                get: { draft.effectiveFreezePolicy },
                set: { draft.freezePolicy = $0 }
            )) {
                ForEach(FreezePolicy.allCases, id: \.self) { policy in
                    Text(policy.title)
                }
            }
            .pickerStyle(.radioGroup)
        } header: {
            Text("硬件与冻结策略")
        } footer: {
            FreezePolicyNotice(policy: draft.effectiveFreezePolicy)
        }
        .disabled(target.record?.hasSavedSnapshot == true)
        Section {
            Picker("网络", selection: $draft.sharedNetwork) {
                Text("共享 Mac 网络").tag(true)
                Text("离线").tag(false)
            }
            .disabled(target.record?.hasSavedSnapshot == true)
            DisclosureGroup("时区与时钟") {
                ZonePicker(selection: $draft.timeZoneID)
                Picker("时钟格式", selection: $draft.clock) {
                    Text("跟随本机").tag(ClockStyle.system)
                    Text("12 小时制").tag(ClockStyle.twelve)
                    Text("24 小时制").tag(ClockStyle.twentyFour)
                }
                LabeledContent("时钟预览") {
                    Text(draft.zone.identifier).foregroundStyle(.secondary)
                    WorkspaceClock(settings: draft)
                }
                Picker("虚拟机自动校时", selection: $draft.networkTime) {
                    Text("保留原设置").tag(nil as Bool?)
                    Text("开启（需要网络）").tag(true as Bool?)
                    Text("关闭").tag(false as Bool?)
                }
                Text("要同步到虚拟机，请在「启动选项」里附带时间设置工具。").font(.callout)
                    .foregroundStyle(.secondary)
            }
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
        guard !disabled, !target.creating || step == .review else { return }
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

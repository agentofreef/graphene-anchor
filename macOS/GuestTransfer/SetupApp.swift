import AppKit
import SwiftUI

// The installation belongs to this app instance, not a transient SwiftUI
// window. Reopening the window observes the same job and cannot start another.
@MainActor final class GuestInstallation: NSObject, NSApplicationDelegate, ObservableObject {
    @Published private(set) var stage: GuestDeveloperTools.Stage?
    @Published private(set) var outcome: GuestDeveloperTools.Outcome?
    @Published private(set) var failure: String?
    private(set) var selection: SetupOffer?
    private var token: UUID?
    private var quitting = false

    func clear() {
        guard token == nil else { return }
        outcome = nil
        failure = nil
        selection = nil
    }

    func start(_ offer: SetupOffer) {
        guard token == nil, offer.network, !offer.plan.tools.isEmpty else { return }
        clear()
        let id = UUID()
        token = id
        selection = offer
        stage = .environment
        Task { @MainActor [self] in
            defer {
                token = nil
                stage = nil
                if quitting { NSApp.reply(toApplicationShouldTerminate: true) }
            }
            do {
                guard try await SetupClient.load() == offer else { throw SetupClient.Failure.changed }
                outcome = try await GuestDeveloperTools.install(offer.plan.orderedTools.map(\.id)) { [weak self] step in
                    DispatchQueue.main.async { [weak self] in
                        guard self?.token == id else { return }
                        self?.stage = step
                    }
                }
            } catch { failure = error.localizedDescription }
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { token == nil }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard token != nil else { return .terminateNow }
        quitting = true
        return .terminateLater
    }
}

@main
struct SetupApp: App {
    @NSApplicationDelegateAdaptor(GuestInstallation.self) private var job

    var body: some Scene {
        Window("工作区设置", id: "workspace-setup") {
            SetupReview(job: job)
        }
        .windowResizability(.contentSize)
        .commands { CommandGroup(replacing: .newItem) {} }
    }
}

struct SetupReview: View {
    @State private var offer: SetupOffer?
    @State private var issue: String?
    @State private var busy = false
    @State private var results: [String] = []
    @ObservedObject var job: GuestInstallation
    private var installation: GuestDeveloperTools.Stage? { job.stage }
    private var outcome: GuestDeveloperTools.Outcome? { job.outcome }
    private var installIssue: String? { job.failure }
    private var blocked: Bool { busy || installation != nil }
    private var reviewing: Bool { installation == nil && outcome == nil && installIssue == nil && results.isEmpty }
    @State private var privacyStatus: String?
    @State private var privacy = false
    @State private var simplifyDock = false
    @State private var rename = true
    @State private var name = "Mac"
    @State private var applyTools = true
    @State private var personalize = true
    @State private var generation = 0

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 14) {
                Image(systemName: "slider.horizontal.3").font(.title).foregroundStyle(.tint)
                VStack(alignment: .leading, spacing: 3) {
                    HStack(alignment: .firstTextBaseline, spacing: 8) {
                        Text(installation != nil ? "安装开发工具" : (reviewing ? "设置这台 Mac" : "设置结果")).font(.title2.bold())
                        AppVersionLabel()
                    }
                    Text("仅在当前工作区生效").foregroundStyle(.secondary)
                }
                Spacer()
                if offer != nil {
                    Picker("设置页面", selection: $privacy) {
                        Text("初始化").tag(false)
                        Text("隐私检查").tag(true)
                    }
                    .pickerStyle(.segmented).labelsHidden().frame(width: 164).disabled(blocked)
                }
            }.padding(20)
            Divider()
            Form {
                if privacy, offer != nil {
                    Section("可选隐私配置") {
                        Text("限制 Apple 个性化广告，关闭自动诊断报告和隔空投送。可随时移除，不接入设备管理服务。")
                            .fixedSize(horizontal: false, vertical: true)
                        Button("查看本地描述文件…", action: reviewPrivacy)
                        if let privacyStatus {
                            Text(privacyStatus).font(.callout).textSelection(.enabled)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    Section("手动检查") {
                        Text("在「隐私与安全性 → 定位服务」关闭定位。请同时检查 Siri、iCloud 同步和应用权限。")
                            .fixedSize(horizontal: false, vertical: true)
                        Button("打开系统设置…") {
                            guard SetupClient.isGuest else { return }
                            NSWorkspace.shared.open(URL(filePath: "/System/Applications/System Settings.app"))
                        }
                    }
                } else if !reviewing {
                    if let offer, installation != nil || outcome != nil || installIssue != nil {
                        Section("开发环境") {
                            if let installation {
                                HStack(spacing: 10) {
                                    ProgressView().controlSize(.small)
                                    Text(installation.title).fontWeight(.medium)
                                }
                                Text("可最小化窗口。关闭窗口不会取消安装，退出应用会等当前任务结束。")
                                    .foregroundStyle(.secondary)
                            } else if let installIssue {
                                Label(installIssue, systemImage: "exclamationmark.triangle")
                                    .fixedSize(horizontal: false, vertical: true)
                            } else if let outcome {
                                switch outcome {
                                case .requiresTools:
                                    Label("等待 Apple 命令行工具", systemImage: "wrench.and.screwdriver")
                                        .font(.headline)
                                    Text("请在系统弹窗中点「安装」。如果没有弹窗，请在客机终端运行 xcode-select --install。完成后点下方「继续安装」。")
                                        .fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
                                case .failed(let step, let status):
                                    Label("安装未完成", systemImage: "exclamationmark.triangle.fill")
                                        .foregroundStyle(.orange).font(.headline)
                                    Text("停止步骤：\(step.title)（退出码 \(status)）").textSelection(.enabled)
                                    Text(step.recovery).fixedSize(horizontal: false, vertical: true)
                                case .finished:
                                    Label("Homebrew 和所选工具已通过检查", systemImage: "checkmark.circle.fill")
                                        .foregroundStyle(.green).font(.headline)
                                    Text("打开新的终端窗口，输入 brew --version 查看版本。")
                                        .textSelection(.enabled)
                                }
                            }
                            Text(offer.plan.orderedTools.map(\.name).joined(separator: "、"))
                                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    if !results.isEmpty {
                        Section("其他设置") {
                            ForEach(results.indices, id: \.self) { index in
                                Text(results[index]).fixedSize(horizontal: false, vertical: true)
                            }
                        }
                    }
                } else if let offer {
                    Section {
                        Toggle("精简程序坞", isOn: $simplifyDock)
                    } footer: {
                        Text("清除固定项目，隐藏最近使用的应用。保留访达、废纸篓和正在运行的应用。")
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Section {
                        Toggle("设置电脑名称", isOn: $rename)
                        if rename {
                            TextField("名称", text: $name).textFieldStyle(.roundedBorder)
                            if !SetupClient.validName(name) {
                                Text("使用 2–31 位英文字母、数字和连字符，字母开头，不能以连字符结尾。")
                                    .foregroundStyle(.red).font(.callout)
                            }
                        }
                    } footer: {
                        Text("同时设置本地主机名，需由系统确认管理员权限。")
                    }
                    if offer.plan.wallpaper || !offer.plan.inputs.isEmpty {
                        Section {
                            Toggle("应用桌面与输入设置", isOn: $personalize)
                            if offer.plan.wallpaper { LabeledContent("壁纸", value: "GrapheneAnchor · 纯黑") }
                            if !offer.plan.inputs.isEmpty {
                                LabeledContent("添加输入法", value: offer.plan.orderedInputs.map(\.name).joined(separator: "、"))
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                    }
                    if !offer.plan.tools.isEmpty {
                        Section {
                            Toggle("安装 Homebrew 和开发工具", isOn: $applyTools).disabled(!offer.network)
                            Text(offer.plan.orderedTools.map(\.name).joined(separator: "、"))
                                .fixedSize(horizontal: false, vertical: true)
                        } footer: {
                            Text(offer.network
                                ? "会联网下载并验证安装包，按需更新 ~/.zprofile。系统可能要求先安装 Apple 命令行工具。"
                                : "当前工作区离线。可以先应用其他设置，联网后再打开本工具。")
                            if offer.network && offer.plan.tools.contains(.zed) {
                                Text("Zed 用作默认终端编辑器。新建配置时关闭诊断和使用统计，保留已有设置。")
                            }
                        }
                    }
                } else if busy {
                    ProgressView("正在读取预设…")
                }
                if let issue { Text(issue).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true) }
            }
            .id(privacy ? "privacy" : reviewing ? "review" : "results")
            .formStyle(.grouped)
            .disabled(blocked)
            Divider()
            HStack {
                if busy && installation == nil { ProgressView().controlSize(.small) }
                Spacer()
                Button(reviewing ? "取消" : "关闭") { NSApp.keyWindow?.close() }
                    .keyboardShortcut(.cancelAction)
                if privacy {
                    Button("返回初始化") { privacy = false }
                } else if offer == nil || !reviewing {
                    Button(offer == nil ? "重试" : "重新设置") {
                        job.clear()
                        generation += 1
                    }
                    if let offer, installation == nil, outcome != .finished, outcome != nil || installIssue != nil {
                        Button(outcome == .requiresTools ? "继续安装" : "重试安装") {
                            job.start(offer)
                        }
                        .keyboardShortcut(.defaultAction)
                    }
                } else if let offer {
                    Button("确认并应用") { apply(offer) }
                        .disabled((rename && !SetupClient.validName(name)) || !(simplifyDock || rename ||
                            (personalize && (offer.plan.wallpaper || !offer.plan.inputs.isEmpty)) ||
                            (applyTools && offer.network && !offer.plan.tools.isEmpty)))
                        .keyboardShortcut(.defaultAction)
                }
            }
            .padding(16).disabled(blocked)
        }
        .frame(width: 568, height: 586)
        .background(Color(nsColor: .windowBackgroundColor))
        .task(id: generation) { await refresh() }
        .onDisappear { generation += 1 }
    }

    private func refresh() async {
        if let selection = job.selection {
            offer = selection
            return
        }
        busy = true
        results = []
        privacy = false
        issue = nil
        offer = nil
        defer { busy = false }
        do {
            let loaded = try await SetupClient.load()
            guard !Task.isCancelled else { return }
            simplifyDock = GuestDock.shouldOfferByDefault
            offer = loaded
            applyTools = loaded.network
        } catch { issue = error.localizedDescription }
    }

    private func reviewPrivacy() {
        guard let expected = offer, !busy else { return }
        busy = true
        privacyStatus = nil
        let request = generation
        Task { @MainActor in
            defer { busy = false }
            do {
                guard try await SetupClient.load() == expected else { throw SetupClient.Failure.changed }
                guard generation == request, privacy else { return }
                privacyStatus = SetupClient.openPrivacyProfile()
            } catch { privacyStatus = error.localizedDescription }
        }
    }

    // Retrying a tool install never replays the guest's personal settings.
    private func apply(_ selection: SetupOffer) {
        guard !busy else { return }
        busy = true
        issue = nil
        let request = generation
        Task { @MainActor in
            defer { busy = false }
            do {
                guard try await SetupClient.load() == selection else { throw SetupClient.Failure.changed }
                guard generation == request else { return }
                var messages = [String]()
                if let dock = GuestDock.apply(enabled: simplifyDock) { messages.append(dock) }
                if rename { messages.append(SetupClient.rename(name)) }
                guard generation == request else { return }
                if personalize {
                    messages += GuestPersonalization.apply(inputs: selection.plan.orderedInputs.map(\.id),
                                                           wallpaper: selection.plan.wallpaper)
                }
                results = messages
                if applyTools, selection.network, !selection.plan.tools.isEmpty {
                    job.start(selection)
                }
            } catch {
                offer = nil
                issue = error.localizedDescription
            }
        }
    }
}

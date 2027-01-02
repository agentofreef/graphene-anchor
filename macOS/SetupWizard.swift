import AppKit
import SwiftUI

enum SetupStep: Int, CaseIterable {
    case machine, development, desktop, review

    var title: String {
        switch self {
        case .machine: "工作区"
        case .development: "开发工具"
        case .desktop: "桌面与输入"
        case .review: "确认创建"
        }
    }

    var symbol: String {
        switch self {
        case .machine: "macwindow"
        case .development: "chevron.left.forwardslash.chevron.right"
        case .desktop: "keyboard"
        case .review: "checkmark.circle"
        }
    }
}

// The assistant is only a draft. The last action enters the existing phone approval flow.
struct SetupWizard<Source: View, SystemOptions: View>: View {
    @Binding var draft: MachineSettings
    @Binding var step: SetupStep
    let source: Source
    let options: SystemOptions
    let ready: Bool
    let submitting: Bool
    let issue: String?
    let submitTitle: String
    let cancel: () -> Void
    let submit: () -> Void
    @FocusState private var nameFocused: Bool

    private var plan: Binding<WorkspaceSetup> {
        Binding(get: { draft.setup ?? WorkspaceSetup() }, set: { draft.setup = $0 })
    }

    private var nameError: String? {
        let trimmed = draft.name.trimmingCharacters(in: .whitespaces)
        if trimmed.isEmpty { return "请输入工作区名称。" }
        if trimmed.count > 64 || trimmed.utf8.count > 1024 ||
            draft.name.rangeOfCharacter(from: CharacterSet.controlCharacters.union(.newlines)) != nil {
            return "名称限 64 个字符，不能含换行或控制字符。"
        }
        return nil
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                AnchorIcon(size: 34)
                VStack(alignment: .leading, spacing: 2) {
                    HStack(alignment: .firstTextBaseline, spacing: 8) {
                        Text("新建工作区").font(.title3.bold()).accessibilityAddTraits(.isHeader)
                        AppVersionLabel()
                    }
                    Text("第 \(step.rawValue + 1) 步，共 \(SetupStep.allCases.count) 步")
                        .font(.caption).foregroundStyle(.secondary).monospacedDigit()
                }
                Spacer()
                HStack(spacing: 10) {
                    ForEach(SetupStep.allCases, id: \.self) { item in
                        if item != .machine {
                            Image(systemName: "chevron.right").font(.caption2).foregroundStyle(.tertiary)
                        }
                        Label(item.title, systemImage: item.rawValue < step.rawValue ? "checkmark.circle.fill" : item.symbol)
                            .labelStyle(.titleAndIcon)
                            .foregroundStyle(item == step ? Color.accentColor : Color.secondary)
                            .font(.callout.weight(item == step ? .semibold : .regular))
                            .accessibilityAddTraits(item == step ? .isSelected : [])
                    }
                }
            }
            .padding(.horizontal, 22).padding(.vertical, 17)
            Divider()
            Form {
                switch step {
                case .machine:
                    Section("macOS") {
                        TextField("工作区名称", text: $draft.name).focused($nameFocused)
                            .accessibilityIdentifier("workspace-name")
                        source
                    }
                    options
                case .development:
                    DevelopmentOptions(plan: plan, network: draft.sharedNetwork)
                case .desktop:
                    DesktopOptions(plan: plan)
                case .review:
                    summary
                }
            }
            .id(step)
            .formStyle(.grouped)
            .disabled(submitting)
            Divider()
            HStack(spacing: 10) {
                Button("取消", action: cancel).keyboardShortcut(.cancelAction).disabled(submitting)
                if let message = (step == .machine ? nameError ?? draft.resourceIssue : nil) ?? issue {
                    Text(message).font(.callout).foregroundStyle(.red).lineLimit(3).help(message)
                }
                Spacer(minLength: 4)
                if step != .machine {
                    Button("上一步") {
                        if let previous = SetupStep(rawValue: step.rawValue - 1) { step = previous }
                    }
                    .keyboardShortcut("[", modifiers: .command)
                    .disabled(submitting)
                }
                Button(step == .review ? submitTitle : "继续") {
                    if let next = SetupStep(rawValue: step.rawValue + 1) { step = next }
                    else if ready { submit() }
                }
                .keyboardShortcut(.defaultAction)
                .disabled(submitting || nameError != nil || draft.resourceIssue != nil || (step == .review && !ready))
            }
            .padding(.horizontal, 20).padding(.vertical, 15)
        }
        .frame(width: 664, height: 602)
        .background(Color(nsColor: .windowBackgroundColor))
        .onAppear { nameFocused = step == .machine }
    }

    private var summary: some View {
        let choices = plan.wrappedValue
        return Group {
            Section {
                PhoneDiskInfo(format: .newVolumeDefault)
            } header: {
                Text("手机授权范围 · 整个系统盘")
            } footer: {
                Text("安装时请保持手机在线。锁屏前先开启限时后台验证，授权中断需重新安装。")
            }
            Section("配置概览") {
                LabeledContent("名称", value: draft.name).fixedSize(horizontal: false, vertical: true)
                source
                LabeledContent("网络", value: draft.sharedNetwork ? "共享 Mac 网络" : "离线")
                LabeledContent("冻结时", value: draft.effectiveFreezePolicy.title)
                LabeledContent("开发工具", value: choices.tools.isEmpty ? "不安装" :
                    choices.orderedTools.map(\.name).joined(separator: "、")).fixedSize(horizontal: false, vertical: true)
                LabeledContent("添加输入法", value: choices.inputs.isEmpty ? "保留原设置" :
                    choices.orderedInputs.map(\.name).joined(separator: "、")).fixedSize(horizontal: false, vertical: true)
                LabeledContent("壁纸", value: choices.wallpaper ? "GrapheneAnchor · 纯黑" : "保留原设置")
            }
            Section("首次登录后") {
                Label("虚拟机访达 → My Shared Files → 工作区设置", systemImage: "gearshape")
                Text("在客机中确认名称、壁纸、键盘与软件，并按需查看隐私配置。管理员认证仅在客机进行。")
                    .font(.callout).foregroundStyle(.secondary)
            }
        }
    }
}

private func membership<Value: Hashable>(_ selection: Binding<Set<Value>>, _ item: Value) -> Binding<Bool> {
    Binding(get: { selection.wrappedValue.contains(item) }, set: { enabled in
        if enabled { selection.wrappedValue.insert(item) } else { selection.wrappedValue.remove(item) }
    })
}

struct DevelopmentOptions: View {
    @Binding var plan: WorkspaceSetup
    let network: Bool
    private enum Profile: String { case developer = "开发者", minimal = "纯净", custom = "自定义" }
    @State private var customizing = false

    private var profile: Binding<Profile> {
        Binding(get: {
            if customizing { return .custom }
            if plan.tools == WorkspaceSetup.developer { return .developer }
            return plan.tools.isEmpty ? .minimal : .custom
        }, set: { selected in
            customizing = selected == .custom
            if selected == .developer { plan.tools = WorkspaceSetup.developer }
            if selected == .minimal { plan.tools = [] }
        })
    }

    var body: some View {
        Section {
            Picker("预设", selection: profile) {
                Text(Profile.developer.rawValue).tag(Profile.developer)
                Text(Profile.minimal.rawValue).tag(Profile.minimal)
                Text(Profile.custom.rawValue).tag(Profile.custom)
            }
            .pickerStyle(.segmented)
        } footer: {
            Text("开发者预设使用 Zed。纯净预设不安装软件。选择任一项即可自定义。")
        }
        Section {
            LazyVGrid(columns: Array(repeating: GridItem(.flexible(), alignment: .leading), count: 3), spacing: 14) {
                ForEach(WorkspaceSetup.Tool.allCases, id: \.self) { tool in
                    Toggle(tool.name, isOn: membership($plan.tools, tool))
                        .toggleStyle(.checkbox)
                        .accessibilityIdentifier("setup-tool-\(tool.id)")
                }
            }
            .padding(.vertical, 5)
        } header: {
            Text("已选择 \(plan.tools.count) 项")
        } footer: {
            if !plan.tools.isEmpty {
                Text("这里仅保存选择。首次登录后，请在客机访达打开「My Shared Files → 工作区设置」并确认安装 Homebrew 和所选工具（需 macOS 15 或以上）。")
                if !network {
                    Label("已选离线，可在工作区联网后再安装。", systemImage: "network.slash")
                        .foregroundStyle(.orange)
                }
            }
        }
    }
}

struct DesktopOptions: View {
    @Binding var plan: WorkspaceSetup
    var body: some View {
        Section("桌面") {
            HStack(spacing: 18) {
                ZStack {
                    Color.black
                    VStack(spacing: 5) {
                        if let mark = Self.mark {
                            Image(nsImage: mark).resizable().scaledToFit().frame(width: 36, height: 36)
                        }
                        Text(verbatim: "GrapheneAnchor").font(.system(size: 10, weight: .semibold)).foregroundStyle(.white)
                    }
                }
                .frame(width: 184, height: 108).clipShape(RoundedRectangle(cornerRadius: 7))
                .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 6) {
                    Toggle("使用 GrapheneAnchor 壁纸", isOn: $plan.wallpaper).toggleStyle(.checkbox)
                    Text("纯黑底、白色标志和应用名称。只更改虚拟机桌面。")
                        .font(.callout).foregroundStyle(.secondary)
                }
            }
        }
        Section {
            LazyVGrid(columns: Array(repeating: GridItem(.flexible(), alignment: .leading), count: 3), spacing: 14) {
                ForEach(WorkspaceSetup.Input.allCases, id: \.self) { input in
                    Toggle(input.name, isOn: membership($plan.inputs, input))
                        .toggleStyle(.checkbox).accessibilityIdentifier("setup-input-\(input.id)")
                }
            }
            .padding(.vertical, 5)
        } header: {
            Text("键盘与输入法 · 可多选")
        } footer: {
            Text("只添加勾选的输入法，保留已有键盘。取消全部勾选可跳过设置。")
        }
    }

    private static let mark: NSImage? = {
        guard let url = Bundle.main.url(forResource: "WorkspaceSetup", withExtension: "app"),
              let resource = Bundle(url: url)?.url(forResource: "AnchorMark", withExtension: "svg") else { return nil }
        return NSImage(contentsOf: resource)
    }()
}

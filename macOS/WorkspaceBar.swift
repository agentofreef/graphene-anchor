import SwiftUI

enum AppVersion {
    static let label: String = {
        let bundle = Bundle.main
        guard let version = bundle.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String, !version.isEmpty,
              let build = bundle.object(forInfoDictionaryKey: "CFBundleVersion") as? String, !build.isEmpty else {
            return "版本未知"
        }
        return "v\(version) (\(build))"
    }()
}

struct AnchorIcon: View {
    let size: CGFloat

    var body: some View {
        Image(nsImage: NSApp.applicationIconImage)
            .resizable().interpolation(.high).scaledToFit()
            .frame(width: size, height: size).accessibilityHidden(true)
    }
}

// Keep the session controls in the content area. They remain reachable when
// macOS hides the native title bar in full screen.
struct WorkspaceBar: View {
    @ObservedObject var desktop: Desktop

    var body: some View {
        ViewThatFits(in: .horizontal) {
            controls(compact: false)
            controls(compact: true)
        }
        .padding(.horizontal, 14).frame(minHeight: 48).background(.bar)
    }

    private func controls(compact: Bool) -> some View {
        HStack(spacing: compact ? 7 : 12) {
            if desktop.inLibrary {
                Button("回到桌面", systemImage: "desktopcomputer", action: desktop.returnToDesktop)
                    .disabled(!desktop.canReturn).help("回到正在运行的桌面 (⌃⌘])")
            } else if !desktop.probing {
                Button("返回工作区列表", systemImage: "chevron.left", action: desktop.browseMachines)
                    .disabled(!desktop.canBrowse).help("返回工作区列表，虚拟机继续运行 (⌃⌘[)")
            }
            Spacer(minLength: 0)
            let title = desktop.probing ? "模拟测量" : desktop.runtime?.settings.name ?? "工作区"
            VStack(alignment: .leading, spacing: 1) {
                Text(title).font(.headline).lineLimit(1).truncationMode(.middle).help(title)
                Text(desktop.inLibrary ? "正在运行 · 整卷已接通" : "仅用可丢弃的测试数据")
                    .font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
            .accessibilityElement(children: .combine)
            if !compact, let settings = desktop.runtime?.settings { WorkspaceClock(settings: settings).fixedSize() }
            Spacer(minLength: 0)
            if let verification = desktop.workspaceVerification {
                VerificationStatus(read: verification).fixedSize()
            }
            if let access = desktop.access { WorkspaceAccessButton(access: access) }
            if !desktop.probing {
                Button(desktop.disconnectTitle, action: desktop.endSession)
                    .disabled(!desktop.canEndSession)
                Divider().frame(height: 18)
                Button("锁定应用", systemImage: "lock.fill", action: desktop.lockApplication)
                    .help("锁定应用，按工作区策略结束会话").fixedSize()
            }
        }
    }
}

struct VerificationStatus: View {
    let read: () async -> PhoneVerificationStatus?
    @State private var status: PhoneVerificationStatus?
    @State private var start = Date.now

    var body: some View {
        TimelineView(.periodic(from: start, by: 1)) { tick in
            HStack(spacing: 5) {
                if let status, let presentation = status.presentation(at: .now) {
                    switch presentation {
                    case .online:
                        Image(systemName: "checkmark.shield.fill").foregroundStyle(.green).accessibilityHidden(true)
                        let elapsed = max(0, (ContinuousClock.now - status.verifiedSince).components.seconds)
                        Text("安全机在线").help("已持续验证 \(elapsed) 秒")
                    case .countdown(let seconds, let warn):
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 5) {
                                Image(systemName: warn ? "exclamationmark.triangle.fill" : "timer")
                                    .foregroundStyle(warn ? Color.orange : .secondary).accessibilityHidden(true)
                                Text("后台验证剩余 \(Self.time(seconds))").monospacedDigit().fontWeight(warn ? .semibold : .regular)
                            }
                            if warn {
                                Text("请在手机上点「重新计时」").font(.caption.weight(.medium))
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                    }
                }
            }
            .accessibilityElement(children: .combine)
            .task(id: tick.date) {
                let next = await read()
                guard !Task.isCancelled else { return }
                status = next
            }
        }
    }

    private static func time(_ seconds: Int64) -> String {
        let minutes = String(format: "%02lld:%02lld", seconds / 60 % 60, seconds % 60)
        return seconds >= 3600 ? "\(seconds / 3600):\(minutes)" : minutes
    }
}

import SwiftUI

struct AnchorIcon: View {
    let size: CGFloat

    var body: some View {
        Image(nsImage: NSApp.applicationIconImage)
            .resizable().interpolation(.high).scaledToFit()
            .frame(width: size, height: size).accessibilityHidden(true)
    }
}

// One toolbar item sits beside the native window controls. Reading updates
// are confined to the metrics view, never the guest input / verification path.
struct WorkspaceBar: View {
    @ObservedObject var desktop: Desktop

    var body: some View {
        GeometryReader { bounds in
            let width = bounds.size.width
            let compact = width < 900
            HStack(spacing: compact ? 7 : 12) {
                Button(action: desktop.browseMachines) {
                    Image(systemName: "chevron.backward").frame(width: 24, height: 26)
                }
                .accessibilityLabel("返回工作区列表")
                .help("返回工作区列表，虚拟机继续运行")
                .disabled(!desktop.canBrowse)

                Button(action: desktop.toggleGestureControls) {
                    Label("手势控件", systemImage: desktop.guestFocusEnabled ? "hand.draw.fill" : "hand.draw")
                        .labelStyle(.titleAndIcon)
                        .foregroundStyle(desktop.guestFocusEnabled ? Color.accentColor : Color.primary)
                        .padding(.horizontal, 7).frame(height: 28)
                        .background(desktop.guestFocusEnabled ? Color.accentColor.opacity(0.13) : Color.clear,
                                    in: RoundedRectangle(cornerRadius: 7))
                }
                .fixedSize()
                .disabled(!desktop.canControlDesktop)
                .accessibilityValue(desktop.guestFocusEnabled ? "已开启" : "已关闭")
                .help(desktop.guestFocusEnabled ? "隐藏悬浮按键并恢复 Mac 快捷键" : "显示悬浮按键，切换桌面或打开调度中心")

                if let other = desktop.companion {
                    Button(action: desktop.switchGuest) {
                        Image(systemName: "arrow.left.arrow.right").frame(width: 24, height: 26)
                    }
                    .disabled(!desktop.canSwitchGuest)
                    .help("切换到「\(other.settings.name)」")
                    .accessibilityLabel("切换到\(other.settings.name)")
                }
                if !compact, let title = desktop.runtime?.settings.name {
                    Divider().frame(height: 22)
                    Text(verbatim: title).font(.headline).lineLimit(1).truncationMode(.middle)
                        .frame(maxWidth: 150, alignment: .leading).help(title).privacySensitive()
                }
                Spacer(minLength: 0)
                HostClock()
                Divider().frame(height: 24)
                GuestMetricsButton(metrics: desktop.metrics, shared: desktop.runtime?.settings.sharedNetwork == true,
                                   disconnected: desktop.networkError != nil, compact: compact, wide: width >= 1090)
                Spacer(minLength: 0)
                if let verification = desktop.workspaceVerification {
                    VerificationStatus(read: verification, compact: compact, volumeActive: true, parallel: desktop.multipleGuests).fixedSize()
                }
                if let access = desktop.access {
                    WorkspaceAccessButton(access: access).fixedSize()
                }
                if !desktop.multipleGuests {
                    Button(action: desktop.endSession) {
                        Label(compact ? (desktop.disconnectTitle == "冻结并保存" ? "冻结" : "停机") : desktop.disconnectTitle,
                              systemImage: desktop.disconnectTitle == "冻结并保存" ? "pause.circle" : "power")
                            .labelStyle(.titleAndIcon)
                    }
                    .help(desktop.disconnectTitle)
                    .disabled(!desktop.canEndSession).fixedSize()
                }
                Divider().frame(height: 22)
                Button(action: desktop.lockApplication) {
                    Image(systemName: "lock.fill").frame(width: 24, height: 26)
                }
                .accessibilityLabel("锁定应用").help("锁定整个应用，按当前冻结策略结束会话")
            }
            .buttonStyle(.borderless)
            .frame(width: width, height: bounds.size.height)
        }
    }
}

private struct HostClock: View {
    var body: some View {
        TimelineView(.everyMinute) { tick in
            VStack(spacing: 1) {
                Text("本机时间").font(.caption).foregroundStyle(.secondary)
                Text(tick.date, style: .time)
                    .environment(\.timeZone, TimeZone.autoupdatingCurrent)
                    .font(.callout.weight(.medium)).monospacedDigit()
            }.fixedSize()
        }
        .help("宿主 Mac 的当前时间 · \(TimeZone.autoupdatingCurrent.identifier)")
        .accessibilityElement(children: .combine)
    }
}

@MainActor final class GuestMetrics: ObservableObject {
    @Published var reading: GuestReading?
}

private struct GuestMetricsButton: View {
    @ObservedObject var metrics: GuestMetrics
    let shared: Bool
    let disconnected: Bool
    let compact: Bool
    let wide: Bool
    @State private var expanded = false

    private var current: GuestReading? {
        guard let value = metrics.reading, value.isCurrent(at: .now) else { return nil }
        return value
    }

    private var network: String {
        if !shared { return "离线" }
        if disconnected { return "网卡断开" }
        return compact ? "NAT" : "共享网络"
    }

    private func total(_ bytes: UInt64?) -> String {
        shared && !disconnected ? MonitorFormat.total(bytes) : "—"
    }

    private func speed(_ value: Double?) -> String {
        guard let value, shared, !disconnected else { return "—" }
        return MonitorFormat.bytes(value) + "/s"
    }

    var body: some View {
        TimelineView(.periodic(from: .now, by: 0.5)) { _ in
            let sample = current?.sample
            let online = shared && !disconnected
            Button { expanded.toggle() } label: {
                HStack(spacing: compact ? 9 : 14) {
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 5) {
                            Image(systemName: online ? "network" : "network.slash")
                            Text(network)
                        }.foregroundStyle(.secondary)
                        Text(sample == nil ? "监测未连接" : "工作区监测").fontWeight(.medium)
                    }
                    VStack(alignment: .leading, spacing: 2) {
                        flow(true, reading: current, wide: wide)
                        flow(false, reading: current, wide: wide)
                    }
                    VStack(alignment: .leading, spacing: 2) {
                        Text(verbatim: "CPU  " + MonitorFormat.cpu(sample))
                        Text(verbatim: "内存  " + MonitorFormat.memory(sample))
                    }
                }
                .fixedSize()
                .font(.system(size: compact ? 11 : 12)).monospacedDigit()
                .foregroundStyle(.primary)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help("查看客机的实时网速、累计流量、CPU 和内存")
        }
        .fixedSize()
        .onDisappear { expanded = false }
        .popover(isPresented: $expanded, arrowEdge: .bottom) {
            TimelineView(.periodic(from: .now, by: 1)) { _ in
                let reading = current
                VStack(alignment: .leading, spacing: 12) {
                    Label("工作区监测", systemImage: "chart.xyaxis.line").font(.headline)
                    if let reading {
                        LabeledContent("网络", value: network)
                        if shared && !disconnected {
                            if reading.sample.receivedBytes == nil {
                                Text("暂时无法读取流量计数。请检查客机网络，监测会自动重试。")
                                    .foregroundStyle(.secondary).font(.callout)
                            } else if reading.down == nil {
                                Text("正在计算网速…").foregroundStyle(.secondary).font(.callout)
                            }
                        }
                        LabeledContent("下载", value: speed(reading.down))
                        LabeledContent("上传", value: speed(reading.up))
                        LabeledContent("累计接收", value: total(reading.sample.receivedBytes))
                        LabeledContent("累计发送", value: total(reading.sample.sentBytes))
                        Divider()
                        LabeledContent("CPU", value: MonitorFormat.cpu(reading.sample))
                        LabeledContent("已用内存", value: MonitorFormat.memory(reading.sample) + " / " +
                                       MonitorFormat.gib(reading.sample.totalBytes))
                        Text("数据由客机报告。流量为当前网卡计数，CPU 按全部核心折算，内存为估计值。")
                            .foregroundStyle(.secondary).font(.callout)
                    } else {
                        Text("尚未连接").fontWeight(.medium)
                        Text("在虚拟机中打开「访达 → My Shared Files → 工作区监测」。可以最小化，关闭窗口即停止。")
                        Text("只回传 CPU、内存与网卡计数，每秒更新。").foregroundStyle(.secondary)
                    }
                }
                .monospacedDigit().lineLimit(nil).fixedSize(horizontal: false, vertical: true)
                .padding(18).frame(width: 322)
            }
        }
    }

    private func flow(_ receiving: Bool, reading: GuestReading?, wide: Bool) -> some View {
        let counter = receiving ? reading?.sample.receivedBytes : reading?.sample.sentBytes
        return HStack(spacing: 4) {
            Image(systemName: receiving ? "arrow.down" : "arrow.up")
                .foregroundStyle(receiving ? Color.blue : Color.green)
                .accessibilityLabel(receiving ? "下载" : "上传")
            Text(verbatim: speed(receiving ? reading?.down : reading?.up))
                .frame(minWidth: compact ? 66 : 74, alignment: .leading)
            if wide {
                Text(verbatim: "累计 " + total(counter)).foregroundStyle(.secondary)
            }
        }
    }
}

struct VerificationStatus: View {
    let read: () async -> PhoneVerificationStatus?
    var compact = false
    var volumeActive = false
    var parallel = false
    @State private var status: PhoneVerificationStatus?
    @State private var start = Date.now

    var body: some View {
        TimelineView(.periodic(from: start, by: 1)) { tick in
            HStack(spacing: 5) {
                if let status, let presentation = status.presentation(at: .now) {
                    switch presentation {
                    case .online:
                        let elapsed = max(0, (ContinuousClock.now - status.verifiedSince).components.seconds)
                        Image(systemName: "checkmark.shield.fill").foregroundStyle(.green).accessibilityHidden(!compact)
                            .accessibilityLabel("安全机在线")
                            .help("已持续验证 \(elapsed) 秒")
                        if !compact { Text("安全机在线").help("已持续验证 \(elapsed) 秒") }

                    case .countdown(let seconds, let warn):
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 5) {
                                Image(systemName: warn ? "exclamationmark.triangle.fill" : "timer")
                                    .foregroundStyle(warn ? Color.orange : .secondary).accessibilityHidden(true)
                                Text(compact ? "后台 \(Self.time(seconds))" : "后台验证剩余 \(Self.time(seconds))")
                                    .monospacedDigit().fontWeight(warn ? .semibold : .regular)
                            }
                            if warn || volumeActive {
                                Text(warn ? (compact ? "请在手机续时" : "请在手机上点「重新计时」") :
                                         parallel ? "单机关机前请切回在线授权" : "整卷仍可读写")
                                    .font(.caption.weight(.medium))
                                    .foregroundStyle(warn ? Color.orange : Color.secondary)
                                    .fixedSize(horizontal: true, vertical: true)
                            }
                        }
                        .help(volumeActive ? "限时后台验证允许已批准的系统盘在手机锁屏后继续读写，到期立即停止。" : "到期请在手机上重新验证。")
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

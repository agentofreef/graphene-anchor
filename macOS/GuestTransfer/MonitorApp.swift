import AppKit
import Darwin
import SwiftUI

enum MonitorClient {
    private enum Failure: Error { case timeout, connection, invalidReply }

    static func update(using sampler: inout GuestSampler) -> MonitorStatus {
        let sample: GuestSample?
        do { sample = try sampler.sample() }
        catch { return .unavailable }
        guard let sample else { return .waiting }
        do {
            try send(sample)
            return .connected
        } catch {
            return .disconnected
        }
    }

    static func send(_ sample: GuestSample) throws {
        let deadline = ContinuousClock.now + .milliseconds(800)
        func check() throws {
            try Task.checkCancellation()
            guard ContinuousClock.now < deadline else { throw Failure.timeout }
        }

        try check()
        try GuestSocket.withHost(port: GuestSample.port, check: check) { fd in
            // withHost restores blocking mode and closes fd after this call.
            // MSG_DONTWAIT alone can still stall a Darwin stream write.
            let flags = fcntl(fd, F_GETFL)
            guard flags >= 0, fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 else {
                throw Failure.connection
            }

            func transfer(_ events: Int16, _ operation: () -> Int) throws -> Int {
                var waiter = pollfd(fd: fd, events: events, revents: 0)
                while true {
                    try check()
                    let n = operation()
                    if n >= 0 { return n }
                    if errno == EINTR { continue }
                    guard errno == EAGAIN || errno == EWOULDBLOCK else { throw Failure.connection }
                    // A hangup may still have a queued byte. Let recv drain it.
                    if poll(&waiter, 1, 50) < 0 && errno != EINTR { throw Failure.connection }
                }
            }

            try sample.packet.withUnsafeBytes { bytes in
                guard bytes.count == 40, let base = bytes.baseAddress else { throw Failure.connection }
                var offset = 0
                while offset < bytes.count {
                    let n = try transfer(Int16(POLLOUT)) {
                        Darwin.send(fd, base.advanced(by: offset), bytes.count - offset, MSG_DONTWAIT)
                    }
                    guard n > 0 else { throw Failure.connection }
                    offset += n
                }
            }
            try check()
            guard shutdown(fd, SHUT_WR) == 0 else { throw Failure.connection }

            // The host closes after its one-byte acknowledgement.
            var byte: UInt8 = 0
            func readByte() throws -> Int {
                try transfer(Int16(POLLIN)) { recv(fd, &byte, 1, MSG_DONTWAIT) }
            }
            guard try readByte() == 1, byte == GuestSample.ack, try readByte() == 0 else {
                throw Failure.invalidReply
            }
            try check()
        }
    }
}

enum MonitorStatus: String {
    case unsupported = "仅限工作区内使用"
    case waiting = "正在采样"
    case connected = "已连接"
    case disconnected = "未连接，正在重试"
    case unavailable = "采样失败，正在重试"
    case stopped = "已停止"
}

@MainActor
final class MonitorController: NSObject, NSApplicationDelegate, ObservableObject {
    @Published private(set) var status = MonitorStatus.stopped
    private var worker: Task<Void, Never>?
    private var activity: NSObjectProtocol?

    private static var isGuest: Bool {
        var model = [CChar](repeating: 0, count: 128)
        var size = model.count
        return sysctlbyname("hw.model", &model, &size, nil, 0) == 0 &&
            size > 1 && size <= model.count && model[size - 1] == 0 &&
            String(cString: model).hasPrefix("VirtualMac")
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        start()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    func applicationWillTerminate(_ notification: Notification) {
        stop()
    }

    func start() {
        guard worker == nil else { return }
        guard Self.isGuest else {
            status = .unsupported
            return
        }
        status = .waiting
        activity = ProcessInfo.processInfo.beginActivity(
            options: .userInitiatedAllowingIdleSystemSleep, reason: "每秒向宿主 Mac 发送工作区用量"
        )
        worker = Task.detached(priority: .userInitiated) { [weak self] in
            var sampler = GuestSampler()
            var next = ContinuousClock.now
            while !Task.isCancelled {
                let result = MonitorClient.update(using: &sampler)
                await self?.report(result)
                next += .seconds(1)
                // Skip missed ticks after sleep instead of sending a burst.
                if next <= .now { next = .now + .seconds(1) }
                do { try await Task.sleep(until: next, clock: .continuous) }
                catch { return }
            }
        }
    }

    private func report(_ result: MonitorStatus) {
        // Check on the main actor so a stopped worker cannot update a new run.
        guard !Task.isCancelled, status != result else { return }
        status = result
    }

    func stop() {
        worker?.cancel()
        worker = nil
        if let activity { ProcessInfo.processInfo.endActivity(activity) }
        activity = nil
        status = .stopped
    }
}

#if !GUEST_MONITOR_TESTS
@main
#endif
struct MonitorApp: App {
    @NSApplicationDelegateAdaptor(MonitorController.self) private var monitor

    var body: some Scene {
        Window("工作区监测", id: "workspace-monitor") {
            MonitorView(monitor: monitor)
        }
        .windowResizability(.contentSize)
        .commands { CommandGroup(replacing: .newItem) {} }
    }
}

struct MonitorView: View {
    @ObservedObject var monitor: MonitorController

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 12) {
                Image(systemName: "waveform.path.ecg.rectangle")
                    .font(.largeTitle).foregroundStyle(.tint).accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 3) {
                    Text(monitor.status.rawValue).font(.title2.bold())
                    Text(detail).foregroundStyle(.secondary)
                }
                .accessibilityElement(children: .combine)
            }
            if monitor.status != .unsupported {
                Text("监测时，每秒仅向宿主 Mac 发送 CPU 使用率、内存用量和网络收发字节数（如可用）。本工具不保存数据，也不上传云端。")
                    .fixedSize(horizontal: false, vertical: true)
            }
            Divider()
            HStack {
                if monitor.status != .unsupported {
                    Text("最小化不影响监测。关窗退出即停止。")
                        .font(.callout).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer()
                if monitor.status == .unsupported {
                    Button("退出") { NSApp.terminate(nil) }
                } else if monitor.status == .stopped {
                    Button("继续监测", action: monitor.start)
                } else {
                    Button("停止监测", action: monitor.stop)
                }
            }
        }
        .padding(20)
        .frame(width: 410, alignment: .leading)
    }

    private var detail: String {
        switch monitor.status {
        case .unsupported: return "请在虚拟 Mac 中打开「工作区监测」。"
        case .waiting: return "正在准备工作区用量数据。"
        case .connected: return "宿主 Mac 已确认收到最近一次采样。"
        case .disconnected: return "未收到宿主 Mac 的有效回执。"
        case .unavailable: return "暂时无法读取工作区用量。"
        case .stopped: return "已停止采样和发送。"
        }
    }
}

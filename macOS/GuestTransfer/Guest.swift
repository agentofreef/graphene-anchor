import AppKit
import Darwin
import SwiftUI

private enum GuestError: String, LocalizedError {
    case selection = "请选择一个本地文件夹，或选择 1 至 64 个本地文件。"
    case cloud = "请选择 iCloud 云盘以外的本地文件或文件夹。"
    case connection = "无法连接 Mac。请确认 Mac 端的工作区支持文件传输。"
    case timeout = "连接 Mac 超时。请检查工作区后重试。"

    var errorDescription: String? { rawValue }
}

// One worker owns the selection and descriptor. Only cancellation and the
// interruptible wire are shared with the main thread.
private final class GuestRequest: @unchecked Sendable {
    let direction: TransferDirection
    private let lock = NSLock()
    private var cancelled = false
    private var wire: TransferWire?

    init(direction: TransferDirection) {
        self.direction = direction
    }

    var isCancelled: Bool { lock.withLock { cancelled } }

    func cancel() {
        disconnect(cancelling: true)
    }

    private func disconnect(cancelling: Bool = false) {
        let active = lock.withLock {
            if cancelling { cancelled = true }
            defer { wire = nil }
            return wire
        }
        active?.close()
    }

    private func check() throws {
        if isCancelled { throw CancellationError() }
    }

    func run(urls: [URL], didRequest: () -> Void) throws -> Int {
        try check()
        for url in urls {
            try check()
            if FileManager.default.isUbiquitousItem(at: url) { throw GuestError.cloud }
        }
        let hello: TransferHello
        let transfer: (TransferWire) throws -> Int
        switch direction {
        case .importToGuest:
            guard urls.count == 1, let directory = urls.first else { throw GuestError.selection }
            let output = try TransferOutput(directory: directory)
            hello = try TransferHello(direction: direction, files: [], destination: output.path)
            transfer = { [self] channel in
                // Only this locally selected directory can receive new files.
                try channel.receive(output, expected: nil, check: check).count
            }
        case .exportFromGuest:
            guard (1...64).contains(urls.count) else { throw GuestError.selection }
            let inputs = try TransferInputs(urls: urls, check: check)
            hello = try TransferHello(direction: direction, files: inputs.files, destination: "")
            transfer = { [self] channel in
                // Only a manifest has crossed the boundary before READY.
                try channel.send(inputs, check: check)
                return inputs.files.count
            }
        }

        try check()
        let channel = try connect()
        lock.withLock { wire = channel }
        defer { disconnect() }
        try check()
        try channel.sendHello(hello)
        try check()
        didRequest()
        return try transfer(channel)
    }

    private func connect() throws -> TransferWire {
        let fd = Darwin.socket(AF_VSOCK, SOCK_STREAM, 0)
        guard fd >= 0 else { throw GuestError.connection }
        defer { Darwin.close(fd) }

        let flags = fcntl(fd, F_GETFL)
        var enabled: Int32 = 1
        guard flags >= 0,
              fcntl(fd, F_SETFD, FD_CLOEXEC) == 0,
              fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0,
              setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size)) == 0
        else { throw GuestError.connection }

        // sys/vsock.h specifies host byte order for both fields. The packed
        // sockaddr_vm is shorter than sockaddr, so provide aligned storage.
        var address = sockaddr_vm()
        address.svm_len = UInt8(MemoryLayout<sockaddr_vm>.size)
        address.svm_family = sa_family_t(AF_VSOCK)
        address.svm_port = TransferWire.port
        address.svm_cid = UInt32(VMADDR_CID_HOST)
        var storage = sockaddr_storage()
        withUnsafeMutableBytes(of: &storage) { $0.storeBytes(of: address, as: sockaddr_vm.self) }
        let result = withUnsafePointer(to: &storage) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(address.svm_len))
            }
        }
        if result != 0 {
            guard errno == EINPROGRESS else { throw GuestError.connection }
            try waitForConnection(fd)
        }
        try check()
        guard fcntl(fd, F_SETFL, flags) == 0 else { throw GuestError.connection }
        return try TransferWire(duplicating: fd)
    }

    private func waitForConnection(_ fd: Int32) throws {
        let deadline = ContinuousClock.now + .seconds(15)
        var event = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        while ContinuousClock.now < deadline {
            try check()
            let result = poll(&event, 1, 100)
            if result == 0 || (result < 0 && errno == EINTR) { continue }
            var error: Int32 = 0
            var length = socklen_t(MemoryLayout<Int32>.size)
            guard result == 1, event.revents & Int16(POLLOUT) != 0,
                  event.revents & Int16(POLLERR | POLLHUP | POLLNVAL) == 0,
                  getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length) == 0, error == 0
            else { throw GuestError.connection }
            return
        }
        throw GuestError.timeout
    }
}

@MainActor @Observable
private final class GuestController: NSObject, NSApplicationDelegate {
    private var panel: NSOpenPanel?
    private var request: GuestRequest?
    private var quitting = false
    private(set) var stopping = false
    private(set) var title = "虚拟机文件传输"
    private(set) var detail = "从宿主 Mac 导入时，在顶部「文件与 USB」选择源文件，再在这里选择接收位置。每批文件需手机批准。"

    var running: Bool { request != nil }
    var busy: Bool { running || panel != nil || quitting }

    func choose(_ direction: TransferDirection) {
        guard !busy, let window = NSApp.mainWindow ?? NSApp.keyWindow else { return }
        let importing = direction == .importToGuest
        let picker = NSOpenPanel()
        picker.canChooseDirectories = importing
        picker.canCreateDirectories = importing
        picker.canChooseFiles = !importing
        picker.allowsMultipleSelection = !importing
        picker.resolvesAliases = false
        picker.canDownloadUbiquitousContents = false
        picker.canResolveUbiquitousConflicts = false
        picker.title = importing ? "在虚拟机中接收" : "从虚拟机导出"
        picker.message = importing
            ? "只需选择虚拟机中的保存位置。源文件在宿主 Mac 上选择。"
            : "选择工作区内的 1 至 64 个文件。导出的明文副本无法撤回。"
        picker.prompt = importing ? "接收到这里" : "申请导出"
        panel = picker
        picker.beginSheetModal(for: window) { [weak self, weak picker] response in
            guard let self, let picker, self.panel === picker else { return }
            self.panel = nil
            guard response == .OK else {
                self.title = "已取消"
                self.detail = "未向 Mac 发起传输请求。"
                return
            }
            self.start(direction, urls: picker.urls)
        }
    }

    private func start(_ direction: TransferDirection, urls: [URL]) {
        let job = GuestRequest(direction: direction)
        request = job
        title = direction == .importToGuest ? "从宿主 Mac 接收" : "导出到宿主 Mac"
        detail = "正在检查所选项目并连接 Mac…"
        DispatchQueue.global(qos: .userInitiated).async {
            let result = Result {
                try job.run(urls: urls) {
                    DispatchQueue.main.async {
                        guard self.request === job, !job.isCancelled else { return }
                        self.detail = direction == .importToGuest
                            ? "请在宿主 Mac 核对导入进度，并在手机上确认。"
                            : "请在 Mac 选择接收文件夹，然后在手机确认。"
                    }
                }
            }
            DispatchQueue.main.async { self.finish(job, result: result) }
        }
    }

    func cancel() {
        // Invalidate the completion before dismissing a sheet on window close.
        if let picker = panel {
            panel = nil
            picker.cancel(nil)
        }
        guard let request, !stopping else { return }
        stopping = true
        detail = "正在停止传输并核对结果…"
        request.cancel()
    }

    private func finish(_ job: GuestRequest, result: Result<Int, Error>) {
        guard request === job else { return }
        request = nil
        stopping = false
        switch result {
        case .success(let count):
            // A completed exchange can race with a late click on Cancel.
            let importing = job.direction == .importToGuest
            title = importing ? "导入完成" : "导出完成"
            detail = importing ? "已将 \(count) 个文件保存到所选文件夹。" : "Mac 已确认收到 \(count) 个文件。"
        case .failure(let error):
            let cancelled = job.isCancelled || error is CancellationError
            title = cancelled ? "已取消" : "传输失败"
            let check = "如已开始传输，请核对目标文件夹。已保存的文件会保留。"
            // A cancellation can also surface a staging-file cleanup failure.
            detail = error is CancellationError ? check : "\(error.localizedDescription)\n\(check)"
        }
        if quitting { NSApp.reply(toApplicationShouldTerminate: true) }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        quitting = true
        cancel()
        return running ? .terminateLater : .terminateNow
    }
}

private struct TransferActions: View {
    let controller: GuestController

    var body: some View {
        Group {
            Button("选择接收位置", systemImage: "tray.and.arrow.down") { controller.choose(.importToGuest) }
                .keyboardShortcut("i", modifiers: [.command, .shift])
            Button("导出到宿主 Mac", systemImage: "tray.and.arrow.up") { controller.choose(.exportFromGuest) }
                .keyboardShortcut("e", modifiers: [.command, .shift])
        }
        .disabled(controller.busy)
    }
}

private struct TransferView: View {
    let controller: GuestController

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                if controller.running { ProgressView().controlSize(.small).accessibilityHidden(true) }
                Text(verbatim: controller.title).font(.title3.weight(.semibold)).accessibilityAddTraits(.isHeader)
            }
            ScrollView {
                Text(verbatim: controller.detail)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .privacySensitive()
            }
            HStack {
                Spacer()
                if controller.running {
                    Button("取消", role: .cancel) { controller.cancel() }
                        .keyboardShortcut(.cancelAction)
                        .disabled(controller.stopping)
                } else {
                    TransferActions(controller: controller)
                }
            }
            .controlSize(.large)
            Divider()
            Label("仅用可丢弃的测试数据。已交付的明文副本无法撤回。", systemImage: "exclamationmark.triangle")
                .font(.callout).foregroundStyle(.secondary)
        }
        .padding(20)
        .frame(minWidth: 410, minHeight: 218)
        .onDisappear { controller.cancel() }
    }
}

@main
private struct GuestTransferApp: App {
    @NSApplicationDelegateAdaptor(GuestController.self) private var controller

    var body: some Scene {
        Window("工作区文件传输", id: "transfer") {
            TransferView(controller: controller)
        }
        .defaultSize(width: 450, height: 226)
        .windowResizability(.contentMinSize)
        .commands {
            CommandGroup(replacing: .newItem) {
                TransferActions(controller: controller)
            }
        }
    }
}

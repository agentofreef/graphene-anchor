import AppKit
import Darwin
import Foundation
import Virtualization

// Minimal dependencies for the existing RAM volume. No app entry point,
// phone, workspace, keys or user-supplied paths are used by this probe.
struct LabError: Error, CustomStringConvertible {
    let description: String
    init(_ message: String) { description = message }
}

enum MachineStore {
    static let guestMemorySize: UInt64 = 512 << 20
    static let guestSnapshotCapacity: UInt64 = 640 << 20
}

enum PhoneSnapshotKey { static let pageSize = 16 * 1024 }

private let port: UInt32 = 53931
private let tag = "VMExchange"
private typealias Instant = ContinuousClock.Instant

// All delegate callbacks and VM operations run on the default main queue.
private final class Receiver: NSObject, VZVirtioSocketListenerDelegate {
    var accepted: VZVirtioSocketConnection?

    func listener(_ listener: VZVirtioSocketListener, shouldAcceptNewConnection connection: VZVirtioSocketConnection,
                  from socketDevice: VZVirtioSocketDevice) -> Bool {
        guard accepted == nil, connection.destinationPort == port, connection.fileDescriptor >= 0 else { return false }
        accepted = connection
        return true
    }
}

@MainActor
private final class Guest {
    let vm: VZVirtualMachine
    private let input = Pipe()
    private let output = Pipe()

    init(stage: URL, share: URL, id: VZGenericMachineIdentifier, withMonitor: Bool) throws {
        let config = VZVirtualMachineConfiguration()
        config.cpuCount = 1
        config.memorySize = MachineStore.guestMemorySize
        let platform = VZGenericPlatformConfiguration()
        platform.machineIdentifier = id
        config.platform = platform
        let kernel = URL(fileURLWithPath: "/Applications/Docker.app/Contents/Resources/linuxkit/kernel")
        let loader = VZLinuxBootLoader(kernelURL: kernel)
        loader.commandLine = "console=hvc0 root=/dev/vda rootfstype=iso9660 ro init=/init panic=-1 loglevel=3"
        config.bootLoader = loader
        let iso = try VZDiskImageStorageDeviceAttachment(url: stage.appending(path: "guest.iso"), readOnly: true)
        config.storageDevices = [VZVirtioBlockDeviceConfiguration(attachment: iso)]
        let serial = VZVirtioConsoleDeviceSerialPortConfiguration()
        serial.attachment = VZFileHandleSerialPortAttachment(
            fileHandleForReading: input.fileHandleForReading, fileHandleForWriting: output.fileHandleForWriting)
        config.serialPorts = [serial]
        config.socketDevices = [VZVirtioSocketDeviceConfiguration()]
        let gpu = VZVirtioGraphicsDeviceConfiguration()
        gpu.scanouts = [VZVirtioGraphicsScanoutConfiguration(widthInPixels: 1024, heightInPixels: 768)]
        config.graphicsDevices = [gpu]
        let fs = VZVirtioFileSystemDeviceConfiguration(tag: tag)
        // Simulate a saved session created before the monitor was bundled.
        var utilities = [WorkspaceFolder.helper: VZSharedDirectory(url: share, readOnly: true),
                         WorkspaceFolder.setupHelper: VZSharedDirectory(url: share, readOnly: true)]
        if withMonitor { utilities[WorkspaceFolder.monitorHelper] = VZSharedDirectory(url: share, readOnly: true) }
        fs.share = VZMultipleDirectoryShare(directories: utilities)
        config.directorySharingDevices = [fs]
        config.usbControllers = [VZXHCIControllerConfiguration()]
        try config.validate()
        try config.validateSaveRestoreSupport()
        vm = VZVirtualMachine(configuration: config)
    }

    func command(_ value: String) throws {
        try input.fileHandleForWriting.write(contentsOf: Data(value.utf8))
    }

    // The guest waits for a host action between result lines. Ignore kernel
    // console messages, but fail on any unexpected test result or timeout.
    func expect(_ message: String) async throws {
        let deadline = Instant.now + .seconds(15)
        let reader = output.fileHandleForReading
        var event = pollfd(fd: reader.fileDescriptor, events: Int16(POLLIN), revents: 0)
        var line = [UInt8]()
        while Instant.now < deadline && vm.state == .running {
            try await Task.sleep(for: .milliseconds(5))
            let ready = poll(&event, 1, 0)
            if ready == 0 || (ready == -1 && errno == EINTR) { continue }
            guard ready > 0, event.revents & Int16(POLLIN) != 0 else { throw LabError("serial poll") }
            let bytes = reader.availableData
            guard !bytes.isEmpty else { throw LabError("serial EOF") }
            for byte in bytes {
                if byte == 10 {
                    if line.starts(with: "VMX ".utf8) {
                        let actual = String(decoding: line, as: UTF8.self)
                        guard actual == "VMX \(message)" else { throw LabError("expected \(message), got \(actual)") }
                        return
                    }
                    line.removeAll(keepingCapacity: true)
                } else if line.count < 256 {
                    line.append(byte)
                }
            }
        }
        throw LabError("no guest confirmation for \(message), state=\(vm.state.rawValue)")
    }

    // Respect short reads/writes and keep the VM queue free on backpressure.
    private func transfer(_ fd: Int32, _ data: inout Data, sending: Bool) async throws {
        let deadline = Instant.now + .seconds(15)
        var offset = 0
        while offset < data.count {
            guard Instant.now < deadline else { throw LabError("vsock timeout at byte \(offset)") }
            let n = data.withUnsafeMutableBytes { (bytes: UnsafeMutableRawBufferPointer) -> Int in
                let start = bytes.baseAddress!.advanced(by: offset)
                let length = bytes.count - offset
                return sending ? Darwin.write(fd, start, length) : Darwin.read(fd, start, length)
            }
            if n > 0 {
                offset += n
            } else if n == 0 {
                throw LabError("vsock ended at byte \(offset)")
            } else if errno == EAGAIN || errno == EINTR {
                try await Task.sleep(for: .milliseconds(1))
            } else {
                throw LabError("vsock \(sending ? "write" : "read") at \(offset) errno=\(errno)")
            }
        }
    }

    func exchange(_ original: Data, round: Int) async throws -> Data {
        guard vm.state == .running, vm.networkDevices.isEmpty, vm.usbControllers.count == 1,
              let xhci = vm.usbControllers.first as? VZXHCIController, xhci.usbDevices.isEmpty,
              let fs = vm.directorySharingDevices.first as? VZVirtioFileSystemDevice, fs.tag == tag,
              let share = fs.share as? VZMultipleDirectoryShare, share.directories.count == (round == 1 ? 2 : 3),
              round == 1 || share.directories[WorkspaceFolder.monitorHelper]?.isReadOnly == true,
              share.directories[WorkspaceFolder.setupHelper]?.isReadOnly == true,
              share.directories[WorkspaceFolder.helper]?.isReadOnly == true,
              let device = vm.socketDevices.first as? VZVirtioSocketDevice else { throw LabError("live devices") }
        let receiver = Receiver()
        let listener = VZVirtioSocketListener()
        listener.delegate = receiver
        device.setSocketListener(listener, forPort: port)
        defer {
            device.removeSocketListener(forPort: port)
            listener.delegate = nil
            receiver.accepted?.close()
        }
        let setup = SetupService(device: device, queue: .main,
                                 offer: SetupOffer(plan: WorkspaceSetup(tools: [.zed]), network: false),
                                 allowed: { true })
        var readings: [GuestReading] = []
        let monitor = GuestMonitorService(device: device, queue: .main, memory: MachineStore.guestMemorySize,
                                          allowed: { true }, receive: { readings.append($0) })
        try command("M")
        try await expect("METRICS")
        monitor.stop()
        guard readings.count == 2, readings[0].sample.cpuPermille == 500,
              readings[0].sample.usedBytes == 268435456, readings[0].up == nil,
              readings[1].sample.receivedBytes == 4096, readings[1].sample.sentBytes == 2048,
              readings[1].up != nil, readings[1].down == readings[1].up.map({ $0 * 2 }) else {
            throw LabError("unexpected guest metrics")
        }
        print("Metrics: two independent samples and ACKs, download/upload verified")
        try command("P")
        try await expect("SETUP")
        setup.stop()
        print("Setup choices delivered independently, closing setup listener")
        try command("T")
        try await expect("CONNECTED")
        guard let connection = receiver.accepted else { throw LabError("missing accepted connection") }
        let fd = connection.fileDescriptor
        let flags = fcntl(fd, F_GETFL)
        guard flags >= 0, fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 else { throw LabError("vsock flags") }
        var bytes = original
        try await transfer(fd, &bytes, sending: true)
        try await transfer(fd, &bytes, sending: false)
        try await expect("SENT \(round)")
        guard bytes.elementsEqual(original.lazy.map { ~$0 }) else { throw LabError("guest reply mismatch") }
        print("round=\(round) xhciDevices=0 vsock=\(port) hostToGuest=\(original.count) guestToHost=\(bytes.count)")
        return bytes
    }

    func checkNavigation(round: Int) async throws {
        struct Entry: Identifiable, Equatable { let id: Int }
        var navigation = ManagerNavigation<Entry>()
        let first = Entry(id: 1), second = Entry(id: 2)
        let display = VZVirtualMachineView(frame: .init(x: 0, y: 0, width: 640, height: 480))
        navigation.unlock()
        navigation.select(first.id)
        guard navigation.begin(first), navigation.showDesktop(for: first, live: vm.state == .running,
            entry: .started) else { throw LabError("start desktop") }
        display.virtualMachine = vm
        try await Task.sleep(for: .milliseconds(50))
        guard display.virtualMachine === vm else { throw LabError("no initial display attachment") }
        display.isHidden = true
        display.virtualMachine = nil
        guard navigation.browse() else { throw LabError("return to list") }
        navigation.select(second.id)
        guard !navigation.begin(second), navigation.runtime == first, display.virtualMachine == nil
        else { throw LabError("selection retargeted the running guest") }
        try command("N")
        try await expect("COUNT \(round * 8)")
        guard navigation.showDesktop(for: first, live: vm.state == .running, entry: .userReturn),
              navigation.selection == first.id else { throw LabError("return to guest") }
        display.virtualMachine = vm
        display.isHidden = false
        try await Task.sleep(for: .milliseconds(50))
        guard display.virtualMachine === vm && vm.state == .running else { throw LabError("VM detached") }
        display.virtualMachine = nil
        print("round=\(round) VZ view detached, guest count=\(round * 8), same machine reattached, second start refused")
    }

    func checkRuntimeShare(at folder: URL, protected: URL, cleanup: WorkspaceFolderCleanup) async throws {
        guard let fs = vm.directorySharingDevices.first as? VZVirtioFileSystemDevice,
              let original = fs.share as? VZMultipleDirectoryShare else { throw LabError("missing share") }
        guard mkdir(folder.path, 0o700) == 0 else { throw LabError("test directory") }
        let file = folder.appending(path: "value")
        try Data([65]).write(to: file, options: .withoutOverwriting)
        let deleted = folder.appending(path: "removed")
        try Data([69]).write(to: deleted, options: .withoutOverwriting)
        try Data([70]).write(to: folder.appending(path: "after-stop"), options: .withoutOverwriting)
        let link = folder.appending(path: "link")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: protected)
        let directory = try WorkspaceFolder(url: folder, excluding: protected)
        let reservation = WorkspaceFolderCleanup.Reservation(cleanup) { print("RAM cleanup retry required") }
        let mirror = try WorkspaceFolderMirror(directory, reservation: reservation, check: {})
        guard cleanup.pending else { throw LabError("missing cleanup reservation") }
        var origin = stat(), exposed = stat()
        guard stat(folder.path, &origin) == 0, stat(mirror.url.path, &exposed) == 0, origin.st_dev != exposed.st_dev,
              (try? WorkspaceFolder(url: mirror.url, excluding: protected)) == nil,
              !FileManager.default.fileExists(atPath: mirror.url.appending(path: "link").path),
              FileManager.default.fileExists(atPath: mirror.url.appending(path: "after-stop").path)
        else { throw LabError("RAM view confinement") }
        let port = WorkspaceFolderShare()
        guard !port.expose(mirror, on: fs, allowed: { false }), fs.share === original,
              port.expose(mirror, on: fs, allowed: { true }), port.exposes(directory),
              !port.expose(mirror, on: fs, allowed: { true }) else { throw LabError("directory approval") }
        mirror.monitor(allowed: { true }) { fatalError("mirror ended before revocation") }
        try command("A")
        try await expect("SHARED")
        try FileManager.default.removeItem(at: deleted)
        try Data([66]).write(to: file, options: .atomic)
        try Data([67]).write(to: folder.appending(path: "added"), options: .withoutOverwriting)
        try command("B")
        try await expect("UPDATED")
        guard port.remove(), !mirror.live, !port.exposes(directory), fs.share === original else { throw LabError("unshare") }
        try Data([68]).write(to: folder.appending(path: "later"), options: .withoutOverwriting)
        try command("D")
        try await expect("DETACHED")
        let renamed = folder.appendingPathExtension("moved")
        try FileManager.default.moveItem(at: folder, to: renamed)
        guard mkdir(folder.path, 0o700) == 0, !directory.current,
              !port.expose(mirror, on: fs, allowed: { true }),
              (try? WorkspaceFolder(url: protected, excluding: protected)) == nil,
              (try? WorkspaceFolder(url: protected.deletingLastPathComponent(), excluding: protected)) == nil
        else { throw LabError("directory identity changed") }
        print("Runtime directory: private RAM, links excluded, read-only, host changes visible, new reads after removal denied")
    }
}

@main @MainActor
private enum Bench {
    static var phase = "setup"

    static func main() async {
        do {
            try PhoneMemory.prepare()
            _ = NSApplication.shared
            NSApp.setActivationPolicy(.prohibited)
            signal(SIGPIPE, SIG_IGN)
            alarm(120)
            setbuf(stdout, nil)
            var dir = stat()
            var cwd = stat()
            guard CommandLine.arguments.count == 1, geteuid() != 0,
                  let path = ProcessInfo.processInfo.environment["HOME"],
                  path.hasPrefix("/private/tmp/AnchorExchange."), !path.dropFirst("/private/tmp/".count).contains("/"),
                  lstat(path, &dir) == 0, dir.st_uid == geteuid(), dir.st_mode & (S_IFMT | 0o7777) == S_IFDIR | 0o700,
                  stat(".", &cwd) == 0, cwd.st_dev == dir.st_dev, cwd.st_ino == dir.st_ino
            else { throw LabError("private stage") }
            let stage = URL(fileURLWithPath: path, isDirectory: true)
            let share = stage.appending(path: "share", directoryHint: .isDirectory)
            guard mkdir(share.path, 0o700) == 0 else { throw LabError("create share") }
            let id = VZGenericMachineIdentifier()
            print("LinuxKit vCPU=1 memoryMiB=512 iso=readOnly virtiofs=readOnly network=none")

            phase = "RAM volume"
            let ram = try SessionSnapshot(memorySize: MachineStore.guestMemorySize)
            var mount: URL?
            var failure: Error?
            do {
                let state = try ram.destination()
                mount = state.deletingLastPathComponent().deletingLastPathComponent()
                try await runVM(stage: stage, share: share, id: id, ram: ram, saveTo: state)
                try await runVM(stage: stage, share: share, id: id, ram: ram, saveTo: nil)
            } catch { failure = error }
            let originalPhase = phase
            phase = "RAM cleanup"
            try ram.close()
            if let mount {
                guard lstat(mount.path, &dir) == -1, errno == ENOENT else { throw LabError("RAM mount remains") }
            }
            print("RAM volume removed")
            phase = originalPhase
            if let failure { throw failure }
        } catch {
            print("VMExchange FAIL phase=\(phase) error=\(error)")
            exit(1)
        }
    }

    static func runVM(stage: URL, share: URL, id: VZGenericMachineIdentifier,
                      ram: SessionSnapshot, saveTo: URL?) async throws {
        let round = saveTo == nil ? 2 : 1
        phase = "round \(round) fixture"
        // two.bin does not exist until the original VM has stopped. Reading it
        // after restore requires a new lookup through the existing guest mount.
        let file = share.appending(path: round == 1 ? "one.bin" : "two.bin")
        let payload = Data((0..<(1024 * 1024 + 37)).map { offset -> UInt8 in
            let position = offset * 37 + (offset >> 8) + (offset >> 16)
            return UInt8(truncatingIfNeeded: round * 71 + position)
        })
        try payload.write(to: file, options: .withoutOverwriting)
        phase = "round \(round) configuration"
        let guest = try Guest(stage: stage, share: share, id: id, withMonitor: round == 2)
        let vm = guest.vm
        guard vm.state == .stopped else { throw LabError("new VM") }
        do {
            if round == 1 {
                phase = "boot"
                try await vm.start()
                try await guest.expect("READY")
            } else {
                phase = "restore"
                try await vm.restoreMachineStateFrom(url: ram.restoreSource())
                guard vm.state == .paused else { throw LabError("restored state") }
                try ram.discard()
                try await vm.resume()
                try guest.command("R")
                try await guest.expect("RESTORED CLOSED")
                print("restored newVM=yes memoryVerified=\(payload.count) beforeListen=refused")
            }
            phase = "round \(round) return to library"
            try await guest.checkNavigation(round: round)
            phase = "round \(round) vsock"
            let reply = try await guest.exchange(Data(contentsOf: file), round: round)
            try guest.command("X")
            try await guest.expect("CLOSED \(round)")
            print("round=\(round) oldConnection=closed send=denied reconnect=refused")
            let output = stage.appending(path: "reply-\(round).bin")
            try reply.write(to: output, options: .withoutOverwriting)
            guard try Data(contentsOf: output) == reply else { throw LabError("reply file mismatch") }

            phase = "round \(round) virtiofs"
            try guest.command("F")
            try await guest.expect("READONLY \(round)")
            let names = try FileManager.default.contentsOfDirectory(atPath: share.path).sorted()
            guard names == (round == 1 ? ["one.bin"] : ["one.bin", "two.bin"]),
                  try Data(contentsOf: file) == payload else { throw LabError("share changed") }
            print("round=\(round) virtiofs=\(file.lastPathComponent) read=\(payload.count) modify=denied create=denied")
            phase = "round \(round) dynamic share"
            let parent = stage.appending(path: "round-\(round)")
            guard mkdir(parent.path, 0o700) == 0 else { throw LabError("fixture root") }
            let cleanup = WorkspaceFolderCleanup()
            try await guest.checkRuntimeShare(at: parent.appending(path: "live"), protected: share, cleanup: cleanup)
            try await Task.detached { try cleanup.drain() }.value
            guard !cleanup.pending else { throw LabError("mirror cleanup") }
            var retry = false
            cleanup.record(PlatformCleanupFailure { if !retry { throw LabError("simulated busy volume") } })
            guard (try? cleanup.drain()) == nil, cleanup.pending else { throw LabError("cleanup failure lost") }
            retry = true
            try cleanup.drain()
            guard !cleanup.pending else { throw LabError("cleanup retry") }

            if let saveTo {
                phase = "pause and save"
                try await vm.pause()
                guard vm.state == .paused else { throw LabError("pause") }
                try await vm.saveMachineStateTo(url: saveTo)
                let bytes = try ram.seal(before: .now + .seconds(10))
                print("paused snapshotBytes=\(bytes) storage=RAM")
            }
            phase = "round \(round) stop"
            try await vm.stop()
            guard vm.state == .stopped else { throw LabError("stop") }
            print("round=\(round) stopped")
        } catch {
            if vm.canStop { try await vm.stop() }
            throw error
        }
    }
}

import CryptoKit
import Darwin
import Foundation
import Virtualization

// Link only the RAM, NBD and archive implementations. Keep the workspace
// store, real phone transport and on-volume key provisioning out of this VM.
struct LabError: Error {
    let message: String
    init(_ message: String) { self.message = message }
}

enum MachineStore {
    static let guestCPUCount = 8
    static let guestMemorySize: UInt64 = 16 << 30
    static let guestSnapshotCapacity = guestMemorySize + guestMemorySize / 4
}

enum PhoneSnapshotKey { static let pageSize = 16 * 1024 }

private typealias Archive = PhoneSnapshotArchive
private typealias Instant = ContinuousClock.Instant

private func ms(_ interval: Duration) -> Int { Int(interval / .milliseconds(1)) }

private func requireMissing(_ url: URL) throws {
    var info = stat()
    guard lstat(url.path, &info) == -1, errno == ENOENT else { throw LabError("expected absent") }
}

@MainActor
private struct Guest {
    let bridge: BlockBridge
    let storage: ProbeDisk
    let folder: URL
    let input = Pipe()
    let output = Pipe()

    func makeMachine(_ id: VZGenericMachineIdentifier) throws -> VZVirtualMachine {
        let config = VZVirtualMachineConfiguration()
        config.cpuCount = MachineStore.guestCPUCount
        config.memorySize = MachineStore.guestMemorySize
        let kernel = URL(fileURLWithPath: "/Applications/Docker.app/Contents/Resources/linuxkit/kernel")
        let loader = VZLinuxBootLoader(kernelURL: kernel)
        loader.commandLine = "console=hvc0 root=/dev/vda rootfstype=iso9660 ro init=/init panic=-1 loglevel=3"
        config.bootLoader = loader
        let image = folder.deletingLastPathComponent().appending(path: "workload.iso")
        let disk = try VZDiskImageStorageDeviceAttachment(url: image, readOnly: true)
        config.storageDevices = [VZVirtioBlockDeviceConfiguration(attachment: disk),
                                 VZVirtioBlockDeviceConfiguration(attachment: bridge.attachment)]
        let serial = VZVirtioConsoleDeviceSerialPortConfiguration()
        serial.attachment = VZFileHandleSerialPortAttachment(
            fileHandleForReading: input.fileHandleForReading, fileHandleForWriting: output.fileHandleForWriting)
        config.serialPorts = [serial]
        let platform = VZGenericPlatformConfiguration()
        platform.machineIdentifier = id
        config.platform = platform
        try config.validate()
        try config.validateSaveRestoreSupport()
        return VZVirtualMachine(configuration: config)
    }

    func waitForBridge(_ connection: BlockBridge.Connection) async throws {
        let deadline = Instant.now + .seconds(5)
        while try !bridge.whenIdle(requiring: connection, {}) {
            guard Instant.now < deadline else { throw LabError("NBD state") }
            try await Task.sleep(for: .milliseconds(10))
        }
    }

    func verify(round: Int) async throws {
        try input.fileHandleForWriting.write(contentsOf: Data("G".utf8))
        try await expect("GUEST VERIFIED \(round)")
        try await waitForBridge(.ready)
        try storage.verify(round: round)
        print("guest round=\(round) verifiedBytes=8053063680 nbdOffsetMiB=\(64 * round)")
        fflush(stdout)
    }

    func expect(_ message: String) async throws {
        let port = output.fileHandleForReading
        let deadline = Instant.now + .seconds(45)
        var descriptor = pollfd(fd: port.fileDescriptor, events: Int16(POLLIN), revents: 0)
        var line = [UInt8]()
        while Instant.now < deadline {
            try await Task.sleep(for: .milliseconds(10))
            let ready = poll(&descriptor, 1, 0)
            if ready == 0 { continue }
            guard ready > 0, descriptor.revents & Int16(POLLIN) != 0 else { throw LabError("serial") }
            let bytes = port.availableData
            guard !bytes.isEmpty else { throw LabError("EOF") }
            for byte in bytes {
                if byte == 10 {
                    if line.starts(with: "GUEST ".utf8) {
                        guard line.elementsEqual(message.utf8) else { throw LabError("guest") }
                        return
                    }
                    line.removeAll(keepingCapacity: true)
                } else if line.count < 128 {
                    line.append(byte)
                }
            }
        }
        throw LabError("timeout")
    }
}

@main @MainActor
private enum Bench {
    static var phase = "setup"
    static let context = Data("PersistentSnapshot LinuxKit synthetic v1".utf8)
    static let marker = Data(repeating: 0x5a, count: 4096)

    static func main() async {
        do {
            phase = "core limit"
            try PhoneMemory.prepare()
            signal(SIGPIPE, SIG_IGN)
            phase = "private stage"
            // Use the mktemp spelling for O_NOFOLLOW_ANY, even when
            // Foundation reports /tmp in one process and /private/tmp in another.
            var cwd = stat()
            var info = stat()
            guard let path = ProcessInfo.processInfo.environment["HOME"],
                  path.hasPrefix("/private/tmp/AnchorPersistent."),
                  !path.dropFirst("/private/tmp/".count).contains("/"),
                  lstat(path, &info) == 0, info.st_uid == geteuid(),
                  info.st_mode & (S_IFMT | 0o7777) == S_IFDIR | 0o700,
                  stat(".", &cwd) == 0, cwd.st_dev == info.st_dev, cwd.st_ino == info.st_ino
            else { throw LabError("stage") }
            let stage = URL(fileURLWithPath: path, isDirectory: true)
            let executable = stage.appending(path: "bench")
            let folder = stage.appending(path: "archive", directoryHint: .isDirectory)
            phase = "arguments"
            switch Array(CommandLine.arguments.dropFirst()) {
            case []:
                guard mkdir(folder.path, 0o700) == 0 else { throw LabError("archive directory") }
                print("LinuxKit vCPU=\(MachineStore.guestCPUCount) memoryGiB=\(MachineStore.guestMemorySize >> 30)")
                fflush(stdout)
                let key = Curve25519.KeyAgreement.PrivateKey()
                phase = "save child"
                let writer = try launch(executable, role: "save", key: key)
                guard try Archive.exists(in: folder),
                      try FileManager.default.contentsOfDirectory(atPath: folder.path) == [Archive.name]
                else { throw LabError("archive missing or extra files") }
                phase = "restore child"
                let reader = try launch(executable, role: "restore", key: key)
                guard reader != writer, try !Archive.exists(in: folder), rmdir(folder.path) == 0
                else { throw LabError("process or archive cleanup") }
            case ["save"], ["restore"]:
                alarm(180)
                try await worker(folder: folder, restoring: CommandLine.arguments[1] == "restore")
            default:
                throw LabError("arguments")
            }
        } catch {
            let ns = error as NSError
            let detail = (error as? LabError)?.message ?? "\(ns.domain) code=\(ns.code)"
            print("PersistentSnapshot FAIL phase=\(phase) \(detail)")
            exit(1)
        }
    }

    // The parent has no VM or RAM volume. Wait for one worker to exit
    // before starting the next. Only the restore worker gets the test secret.
    static func launch(_ executable: URL, role: String, key: Curve25519.KeyAgreement.PrivateKey) throws -> Int32 {
        let child = Process()
        let pipe = Pipe()
        child.executableURL = executable
        child.currentDirectoryURL = executable.deletingLastPathComponent()
        child.arguments = [role]
        child.standardInput = pipe
        let start = Instant.now
        try child.run()
        do {
            var raw = role == "save" ? key.publicKey.rawRepresentation : key.rawRepresentation
            defer { raw.wipeBlock() }
            try pipe.fileHandleForWriting.write(contentsOf: raw)
            try pipe.fileHandleForWriting.close()
        } catch {
            try? pipe.fileHandleForWriting.close()
            child.waitUntilExit()
            throw error
        }
        child.waitUntilExit()
        guard child.terminationReason == .exit, child.terminationStatus == 0 else { throw LabError(role) }
        print("\(role) pid=\(child.processIdentifier) processMs=\(ms(.now - start)) RAM=removed")
        fflush(stdout)
        return child.processIdentifier
    }

    static func readKey<T>(_ decode: (Data) throws -> T) throws -> T {
        var raw = try PhoneMemory.buffer(count: 32)
        defer { raw.wipeBlock() }
        var info = stat()
        guard fstat(STDIN_FILENO, &info) == 0, info.st_mode & S_IFMT == S_IFIFO,
              raw.withUnsafeMutableBytes({ read(STDIN_FILENO, $0.baseAddress, $0.count) }) == 32
        else { throw LabError("key pipe") }
        return try decode(raw)
    }

    static func worker(folder: URL, restoring: Bool) async throws {
        let start = Instant.now
        phase = "RAM setup"
        let platform = try VolatilePlatform()
        var snapshot: SessionSnapshot?
        var mount: URL?
        var failure: Error?
        do {
            let ram = try SessionSnapshot(memorySize: MachineStore.guestMemorySize)
            snapshot = ram
            let state = try ram.destination()
            mount = state.deletingLastPathComponent().deletingLastPathComponent()
            let auxiliary = platform.folder.appending(path: "AuxiliaryStorage")
            try requireMissing(state)
            try requireMissing(auxiliary)
            let socket = try platform.socketPath()
            let storage = ProbeDisk()
            let bridge = try BlockBridge(storage: storage, platform: platform, sessionRuntime: true) { _ in
                storage.fail()
            }
            defer { bridge.stop() }
            let guest = Guest(bridge: bridge, storage: storage, folder: folder)
            guard let url = URLComponents(url: bridge.attachment.url, resolvingAgainstBaseURL: false),
                  url.scheme == "nbd+unix", url.queryItems?.first(where: { $0.name == "socket" })?.value == socket
            else { throw LabError("unexpected NBD endpoint") }
            let socketHash = Data(SHA256.hash(data: Data(socket.utf8)))
            if restoring {
                try await restore(guest, ram, state, auxiliary, socketHash, start)
            } else {
                try await save(guest, ram, state, auxiliary, socketHash)
            }
        } catch { failure = error }

        let originalPhase = phase
        phase = "RAM cleanup"
        let closed = Result { try snapshot?.close() }
        try platform.close()
        try closed.get()
        try requireMissing(platform.folder.deletingLastPathComponent())
        if let mount { try requireMissing(mount) }
        phase = originalPhase
        if let failure { throw failure }
    }

    static func save(_ guest: Guest, _ ram: SessionSnapshot, _ state: URL,
                     _ auxiliary: URL, _ socketHash: Data) async throws {
        phase = "public key and auxiliary"
        let recipient = try readKey { try Curve25519.KeyAgreement.PublicKey(rawRepresentation: $0) }
        let id = VZGenericMachineIdentifier()
        try (marker + socketHash + id.dataRepresentation).write(to: auxiliary, options: .withoutOverwriting)
        phase = "configuration"
        let machine = try guest.makeMachine(id)
        do {
            phase = "boot"
            try await machine.start()
            try await guest.expect("GUEST READY 8053063680")
            phase = "first payload and NBD read"
            try await guest.verify(round: 1)
            phase = "pause"
            let start = Instant.now
            try await machine.pause()
            guard machine.state == .paused else { throw LabError("pause") }
            phase = "native save"
            let paused = Instant.now
            try await machine.saveMachineStateTo(url: state)
            let bytes = try ram.seal(before: paused + .seconds(10))
            phase = "stop"
            let saved = Instant.now
            try await machine.stop()
            guard machine.state == .stopped else { throw LabError("stop") }
            try await guest.waitForBridge(.disconnected)
            phase = "archive save"
            let stopped = Instant.now
            try Archive.save(in: guest.folder, state: ram.restoreSource(), auxiliary: auxiliary,
                             recipient: recipient, context: context, check: check)
            let persisted = Instant.now
            var info = stat()
            guard lstat(guest.folder.appending(path: Archive.name).path, &info) == 0,
                  info.st_mode & (S_IFMT | 0o7777) == S_IFREG | 0o600, info.st_size > bytes
            else { throw LabError("archive") }
            print("save stateBytes=\(bytes) archiveBytes=\(info.st_size) pauseMs=\(ms(paused - start))",
                  "nativeSaveSealMs=\(ms(saved - paused)) stopMs=\(ms(stopped - saved))",
                  "encryptPersistMs=\(ms(persisted - stopped)) saveTotalMs=\(ms(persisted - start))")
            try ram.discard()
        } catch {
            if machine.canStop { try? await machine.stop() }
            throw error
        }
    }

    static func restore(_ guest: Guest, _ ram: SessionSnapshot, _ state: URL,
                        _ auxiliary: URL, _ socketHash: Data, _ start: Instant) async throws {
        phase = "archive restore"
        let decrypt = Instant.now
        try readKey { raw in
            try Archive.restore(in: guest.folder, state: state, auxiliary: auxiliary,
                                recipient: Curve25519.KeyAgreement.PrivateKey(rawRepresentation: raw), context: context, check: check)
        }
        let decrypted = Instant.now
        phase = "auxiliary and new socket"
        let bytes = try ram.seal(before: decrypted + .seconds(10))
        let aux = try Data(contentsOf: auxiliary)
        let oldSocket = aux.dropFirst(marker.count).prefix(socketHash.count)
        guard aux.starts(with: marker), oldSocket.count == socketHash.count, oldSocket != socketHash,
              let id = VZGenericMachineIdentifier(dataRepresentation: Data(aux.dropFirst(marker.count + socketHash.count)))
        else { throw LabError("auxiliary or socket") }
        phase = "new VM"
        let machine = try guest.makeMachine(id)
        do {
            guard machine.state == .stopped else { throw LabError("new VM") }
            try await guest.waitForBridge(.disconnected)
            phase = "native restore"
            let load = Instant.now
            try await machine.restoreMachineStateFrom(url: ram.restoreSource())
            guard machine.state == .paused else { throw LabError("restore") }
            let loaded = Instant.now
            phase = "NBD reconnect and resume"
            try await guest.waitForBridge(.ready)
            try ram.discard()
            try await machine.resume()
            guard machine.state == .running else { throw LabError("resume") }
            let running = Instant.now
            phase = "restored payload and NBD read"
            try await guest.verify(round: 2)
            let verified = Instant.now
            print("restore stateBytes=\(bytes) socketChanged=yes setupMs=\(ms(decrypt - start))",
                  "decryptMs=\(ms(decrypted - decrypt)) archiveToRunningMs=\(ms(running - decrypt))",
                  "sealConfigMs=\(ms(load - decrypted)) nativeRestoreMs=\(ms(loaded - load))",
                  "reconnectDiscardResumeMs=\(ms(running - loaded)) restoreTotalMs=\(ms(running - start))",
                  "restoreOver10s=\(running - start > .seconds(10))",
                  "verifyMs=\(ms(verified - running)) restoreVerifiedMs=\(ms(verified - start))")
            phase = "shutdown"
            try await machine.stop()
            guard machine.state == .stopped else { throw LabError("shutdown") }
            try Archive.discard(in: guest.folder)
        } catch {
            if machine.canStop { try? await machine.stop() }
            throw error
        }
    }

    // Synthetic liveness only. No phone, real grant or workspace in this test.
    static func check() throws {
        guard getppid() > 1 else { throw LabError("parent exited") }
    }
}

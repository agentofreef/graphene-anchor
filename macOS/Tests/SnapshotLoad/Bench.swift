import Darwin
import Foundation
import Virtualization

@main @MainActor
enum Bench {
    private static var phase = "setup"

    static func main() async {
        do {
            try PhoneMemory.prepare()
            signal(SIGPIPE, SIG_IGN)
            try await run()
        } catch {
            print("Linux FAIL phase=\(phase)")
            exit(1)
        }
    }

    private static func expect(_ message: String, from port: FileHandle) async throws {
        let deadline = ContinuousClock.now + .seconds(30)
        var descriptor = pollfd(fd: port.fileDescriptor, events: Int16(POLLIN), revents: 0)
        var line = [UInt8]()
        while ContinuousClock.now < deadline {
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

    private static func run() async throws {
        guard CommandLine.arguments.count == 1, let executable = Bundle.main.executableURL else {
            throw LabError("input")
        }
        let config = VZVirtualMachineConfiguration()
        config.cpuCount = MachineStore.guestCPUCount
        config.memorySize = MachineStore.guestMemorySize
        let kernel = URL(fileURLWithPath: "/Applications/Docker.app/Contents/Resources/linuxkit/kernel")
        let loader = VZLinuxBootLoader(kernelURL: kernel)
        loader.commandLine = "console=hvc0 root=/dev/vda rootfstype=iso9660 ro init=/init panic=-1 loglevel=3"
        config.bootLoader = loader
        let image = executable.deletingLastPathComponent().appending(path: "workload.iso")
        let disk = try VZDiskImageStorageDeviceAttachment(url: image, readOnly: true)
        config.storageDevices = [VZVirtioBlockDeviceConfiguration(attachment: disk)]
        let input = Pipe()
        let output = Pipe()
        let serial = VZVirtioConsoleDeviceSerialPortConfiguration()
        serial.attachment = VZFileHandleSerialPortAttachment(
            fileHandleForReading: input.fileHandleForReading, fileHandleForWriting: output.fileHandleForWriting)
        config.serialPorts = [serial]
        let platform = VZGenericPlatformConfiguration()
        platform.machineIdentifier = VZGenericMachineIdentifier()
        config.platform = platform
        try config.validate()
        try config.validateSaveRestoreSupport()
        print("Linux VM \(config.cpuCount) vCPU, \(config.memorySize >> 30) GiB")

        let machine = VZVirtualMachine(configuration: config)
        phase = "snapshot"
        let snapshot = try SessionSnapshot(memorySize: config.memorySize)
        do {
            phase = "boot"
            try await machine.start()
            try await expect("GUEST READY 8053063680", from: output.fileHandleForReading)
            for round in 1...3 {
                phase = "pause"
                let start = ContinuousClock.now
                try await machine.pause()
                guard machine.state == .paused else { throw LabError("pause") }
                phase = "save"
                let saveStart = ContinuousClock.now
                let destination = try snapshot.destination()
                try await machine.saveMachineStateTo(url: destination)
                let bytes = try snapshot.seal(before: saveStart + .seconds(10))

                phase = "stop"
                let stopStart = ContinuousClock.now
                try await machine.stop()
                guard machine.state == .stopped else { throw LabError("stop") }
                phase = "restore"
                let restoreStart = ContinuousClock.now
                let source = try snapshot.restoreSource()
                try await machine.restoreMachineStateFrom(url: source)
                let deadline = restoreStart + .seconds(10)
                guard machine.state == .paused, ContinuousClock.now < deadline else { throw LabError("restore") }
                let resumeStart = ContinuousClock.now
                try snapshot.discard()
                guard ContinuousClock.now < deadline else { throw LabError("timeout") }
                try await machine.resume()
                guard machine.state == .running, ContinuousClock.now < deadline else { throw LabError("resume") }

                phase = "verify"
                let verifyStart = ContinuousClock.now
                try input.fileHandleForWriting.write(contentsOf: Data("G".utf8))
                try await expect("GUEST VERIFIED \(round)", from: output.fileHandleForReading)
                func ms(_ elapsed: Duration) -> Int { Int(elapsed / .milliseconds(1)) }
                print("Linux round=\(round) PASS bytes=\(bytes)",
                      "pauseMs=\(ms(saveStart - start)) saveAndSealMs=\(ms(stopStart - saveStart))",
                      "stopMs=\(ms(restoreStart - stopStart)) restoreMs=\(ms(resumeStart - restoreStart))",
                      "discardAndResumeMs=\(ms(verifyStart - resumeStart)) verifyMs=\(ms(.now - verifyStart))")
                fflush(stdout)
            }
            phase = "shutdown"
            try await machine.stop()
            guard machine.state == .stopped else { throw LabError("shutdown") }
        } catch {
            if machine.canStop { try? await machine.stop() }
            try snapshot.close()
            throw error
        }
        phase = "close"
        try snapshot.close()
    }
}

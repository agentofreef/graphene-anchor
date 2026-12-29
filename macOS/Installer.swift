import Foundation
import OSLog
import Virtualization

#if LAB_INSTALLER
@main
#endif
@MainActor
final class Installer {
    private static let log = Logger(subsystem: "local.grapheneanchor.GrapheneAnchorLab", category: "installation")
    private let phone: PhoneAuthorization
    private var active: VZMacOSInstaller?
    private var isolated = true
    private var loss: String?
    private(set) var authorizationLost = false

    init(phone: PhoneAuthorization) { self.phone = phone }

    #if LAB_INSTALLER
    static func main() async {
        RuntimeGuard.handleCommand()
        do {
            try PhoneMemory.prepare()
            let ifNeeded = CommandLine.arguments.count == 3 && CommandLine.arguments[1] == "--if-needed"
            guard CommandLine.arguments.count == 2 || ifNeeded else { throw LabError("用法：macOS/lab install <路径.ipsw>") }
            let store = try MachineStore()
            let pin = try store.phonePin()
            let source = URL(fileURLWithPath: CommandLine.arguments[ifNeeded ? 2 : 1])
            var lastPercent = -1
            let installer = Installer(phone: PhoneAuthorization())
            try PhonePower.shared.start(isolated: { [weak installer] in installer?.isolated ?? true })
            let presence = PhoneAuthorization()
            defer { presence.queue.sync { presence.reset() } }
            let scope = try PhoneProof.randomBytes()
            guard let epoch = PhonePower.shared.currentEpoch else { throw PhoneError.order }
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                var waiting = true
                presence.connect(pin: pin, workspace: scope, permission: .presence, requiring: epoch, prompt: { _ in }, approved: {
                    guard waiting else { return }
                    waiting = false
                    continuation.resume()
                }, rejected: { reason in
                    guard waiting else { return }
                    waiting = false
                    continuation.resume(throwing: LabError("请先绑定并连接安全机。\(reason)"))
                })
            }
            try presence.monitorBinding(store)
            guard try store.phonePinData() == pin.stored else { throw PhoneError.pairing }
            if ifNeeded, try !store.machines().isEmpty { return }
            let settings = try MachineSettings().newPhoneVolume(for: pin)
            let record = try await installer.install(store: store, source: source, settings: settings, epoch: epoch, defaultOnly: true,
                                                      prompt: { code in
                print("新建卷 ID \(settings.volumeLabel ?? "") · 请在 Android 核对 \(code)，确认创建手机加密系统盘。")
                fflush(stdout)
            }) { fraction in
                let percent = Int(fraction * 100)
                guard percent != lastPercent else { return }
                lastPercent = percent
                print("\(percent)%")
                fflush(stdout)
            }
            print("已安装手机加密工作区：\(record.folder.path)\n快速启动：macOS/lab quick；手动设置：macOS/lab。")
        } catch {
            fputs("安装失败：\(error.localizedDescription)\n", stderr)
            exit(1)
        }
    }
    #endif

    private func authorize(pin: PhonePin, volume: Data, epoch: UUID, prompt: @escaping @MainActor (String) -> Void) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            guard !Task.isCancelled else {
                continuation.resume(throwing: CancellationError())
                return
            }
            var waiting = true
            phone.connect(pin: pin, workspace: volume, permission: .createVolume, requiring: epoch, prompt: prompt, approved: {
                guard waiting else { return }
                waiting = false
                continuation.resume()
            }, rejected: { [weak self] reason in
                if waiting {
                    waiting = false
                    continuation.resume(throwing: LabError(reason))
                } else {
                    self?.loss = reason
                    self?.active?.progress.cancel()
                }
            })
        }
    }

    func install(store: MachineStore, source: URL, settings: MachineSettings, epoch: UUID, defaultOnly: Bool = false,
                 prompt: @escaping @MainActor (String) -> Void,
                 progress: @escaping @MainActor (Double) -> Void) async throws -> MachineRecord {
        guard PhonePower.shared.accepts(epoch) else { throw PhoneError.order }
        let record = try store.installationTarget(settings, defaultOnly: defaultOnly)
        guard let volume = record.settings.phoneVolumeID else { throw PhoneError.order }
        let pin = try store.phonePin()
        try record.settings.requirePhone(pin)
        try MachineStore.requireFile(source)
        let image = try await VZMacOSRestoreImage.image(from: source)
        try Task.checkCancellation()
        guard let requirements = image.mostFeaturefulSupportedConfiguration else {
            throw LabError("这份 macOS 恢复镜像与本机不兼容。")
        }
        defer { phone.queue.sync { phone.reset() } }
        try await authorize(pin: pin, volume: volume, epoch: epoch, prompt: prompt)
        defer { authorizationLost = !phone.queue.sync { phone.isValid } }
        try Task.checkCancellation()
        let link = try phone.diskLink(for: volume)
        let staging = try store.createStagingFolder()
        var published = false
        defer { if !published { store.discardStagingFolder(staging) } }
        progress(0)
        let disk = try await Task.detached {
            try PhoneDisk(in: staging.url, link: link, installing: requirements.hardwareModel)
        }.value
        do {
            let config = try store.configuration(at: staging.url, phoneDisk: disk)
            guard config.cpuCount >= requirements.minimumSupportedCPUCount,
                  config.memorySize >= requirements.minimumSupportedMemorySize else {
                throw LabError("镜像要求的 CPU 或内存超过测试机配置。")
            }
            try link.check()
            try await installSystem(config: config, source: source, progress: progress)
            try Task.checkCancellation()
            try link.check()
            try await Task.detached { try disk.persist(finalizeInstallation: true) }.value
        } catch {
            try await closeInstallationDisk(disk)
            if let loss { throw LabError("\(loss)，未发布工作区。") }
            throw error
        }
        try await closeInstallationDisk(disk)
        try Task.checkCancellation()
        try link.check()
        try store.publish(record, from: staging, pendingFirstBoot: image.operatingSystemVersion.majorVersion >= 27, link: link)
        published = true
        progress(1)
        return record
    }

    private func closeInstallationDisk(_ disk: PhoneDisk) async throws {
        try await Task.detached { try disk.close() }.value
    }

    private func installSystem(config: VZVirtualMachineConfiguration, source: URL,
                               progress: @escaping @MainActor (Double) -> Void) async throws {
        let watchdog = try phone.queue.sync { try RuntimeGuard(phone: phone) }
        let machine = VZVirtualMachine(configuration: config)
        isolated = false
        defer {
            guardStopped(machine)
            phone.queue.sync { watchdog.finish() }
            isolated = true
        }
        let installer = VZMacOSInstaller(virtualMachine: machine, restoringFromImageAt: source)
        var lastProgress = 0.0
        let observation = installer.progress.observe(\.fractionCompleted) { observed, _ in
            let fraction = observed.fractionCompleted
            Task { @MainActor in
                guard fraction.isFinite else { return }
                let next = min(fraction, 0.99)
                guard next > lastProgress else { return }
                lastProgress = next
                progress(next)
            }
        }
        defer {
            observation.invalidate()
            lastProgress = 1
        }
        let activationLimit = ContinuousClock.now + PhoneAuthorization.responseLimit
        while !phone.queue.sync(execute: { phone.canActivate }) {
            guard phone.queue.sync(execute: { phone.isValid }), ContinuousClock.now < activationLimit else { throw PhoneError.order }
            try await Task.sleep(for: .milliseconds(20))
        }
        try Task.checkCancellation()
        guard phone.queue.sync(execute: { watchdog.isActive && phone.canActivate }) else { throw PhoneError.order }
        let outcome = await withCheckedContinuation { continuation in
            installer.install { result in continuation.resume(returning: result) }
            active = installer
        }
        active = nil
        if case .failure = outcome { logState(machine) }
        let stopLimit = ContinuousClock.now + .milliseconds(500)
        while machine.state == .stopping, ContinuousClock.now < stopLimit {
            await withCheckedContinuation { continuation in
                DispatchQueue.main.asyncAfter(deadline: .now() + .milliseconds(20)) { continuation.resume() }
            }
        }
        if machine.state != .stopped {
            phone.queue.sync { watchdog.invalidate() }
            guard machine.canStop else { unconfirmedStop(machine) }
            try await machine.stop()
            guardStopped(machine)
            try outcome.get()
            throw LabError("安装器完成时虚拟机仍在运行，已强制停止，未发布工作区。")
        }
        try outcome.get()
    }

    private func logState(_ machine: VZVirtualMachine) {
        let state = machine.state.rawValue
        let canStop = machine.canStop
        Self.log.error("安装中断：state=\(state, privacy: .public) canStop=\(canStop, privacy: .public)")
    }

    private func unconfirmedStop(_ machine: VZVirtualMachine) -> Never {
        logState(machine)
        RuntimeGuard.unconfirmedStop()
    }

    private func guardStopped(_ machine: VZVirtualMachine) {
        guard machine.state == .stopped else { unconfirmedStop(machine) }
    }
}

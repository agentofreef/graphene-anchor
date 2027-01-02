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
            guard pin.isSimulator else { throw LabError("真机请在 Mac 应用中通过蓝牙创建工作区。") }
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
            try presence.libraryReady(epoch: epoch)
            print("新建系统盘要求手机支持 \(settings.phoneFormat.rawValue)，不支持时将停止创建，不会退回旧格式。")
            let record = try await installer.install(store: store, source: source, settings: settings, epoch: epoch, defaultOnly: true,
                                                      prompt: { code in
                print("仅限可丢弃的测试数据 · 创建 \(settings.phoneFormat.title) 系统盘")
                print(settings.phoneFormat.notice)
                print("请在手机核对新卷 ID 前 16 位 \(settings.volumeLabel ?? "") 和核对码 \(code)。")
                fflush(stdout)
            }) { fraction in
                let percent = Int(fraction * 100)
                guard percent != lastPercent else { return }
                lastPercent = percent
                print("\(percent)%")
                fflush(stdout)
            }
            print("已安装 \(record.settings.phoneFormat.title) 工作区：\(record.folder.path)\n快速启动：macOS/lab quick；手动设置：macOS/lab。")
        } catch {
            fputs("安装失败：\(error.localizedDescription)\n", stderr)
            exit(1)
        }
    }
    #endif

    private func authorize(pin: PhonePin, volume: Data, format: PhoneDiskFormat, epoch: UUID,
                           prompt: @escaping @MainActor (String) -> Void) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            guard !Task.isCancelled else {
                continuation.resume(throwing: CancellationError())
                return
            }
            var waiting = true
            phone.connect(pin: pin, workspace: volume, permission: format.createPermission, requiring: epoch, prompt: prompt, approved: {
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
                 connectedPin: PhonePin? = nil,
                 prompt: @escaping @MainActor (String) -> Void,
                 progress: @escaping @MainActor (Double) -> Void) async throws -> MachineRecord {
        guard PhonePower.shared.accepts(epoch) else { throw PhoneError.order }
        let record = try store.installationTarget(settings, defaultOnly: defaultOnly)
        let format = record.settings.phoneFormat
        guard let volume = record.settings.phoneVolumeID else { throw PhoneError.order }
        let pin = try connectedPin ?? store.phonePin()
        guard try store.phonePinData() == pin.stored else { throw PhoneError.pairing }
        try record.settings.requirePhone(pin)
        try MachineStore.requireFile(source)
        let image = try await VZMacOSRestoreImage.image(from: source)
        try Task.checkCancellation()
        guard let requirements = image.mostFeaturefulSupportedConfiguration else {
            throw LabError("这份 macOS 恢复镜像与本机不兼容。")
        }
        if let plan = record.settings.setup {
            guard image.operatingSystemVersion.majorVersion >= 14 else {
                throw LabError("工作区设置需要 macOS 14 或更高版本，请更换恢复镜像。")
            }
            guard plan.tools.isEmpty || image.operatingSystemVersion.majorVersion >= 15 else {
                throw LabError("开发工具需要 macOS 15 或更高版本，请更换镜像或选择纯净预设。")
            }
        }
        try record.settings.validateResources()
        guard record.settings.cores >= requirements.minimumSupportedCPUCount,
              record.settings.memoryBytes >= requirements.minimumSupportedMemorySize else {
            throw LabError("镜像至少需要 \(requirements.minimumSupportedCPUCount) 核和 \(requirements.minimumSupportedMemorySize >> 30) GiB 内存，请调整配置。")
        }
        defer { phone.queue.sync { phone.reset() } }
        try await authorize(pin: pin, volume: volume, format: format, epoch: epoch, prompt: prompt)
        defer { authorizationLost = !phone.queue.sync { phone.isValid } }
        try Task.checkCancellation()
        let link = try phone.diskLink(for: volume)
        guard link.permission == format.createPermission, link.phoneFingerprint == pin.fingerprint else {
            throw LabError("安全机或创建授权与 \(format.rawValue) 系统盘不符，已停止安装。")
        }
        var staging = try store.createStagingFolder(format: format)
        var published = false
        defer { if !published { store.discardStagingFolder(staging) } }
        progress(0)
        let disk = try await Task.detached { [folder = staging.url] in
            try PhoneDisk(in: folder, link: link, installing: requirements.hardwareModel)
        }.value
        do {
            guard disk.id == volume, disk.format == format else { throw PhoneError.order }
            try store.identifyInstallationDisk(in: &staging)
            let config = try store.configuration(at: staging.url, phoneDisk: disk, installing: record.settings)
            guard config.cpuCount >= requirements.minimumSupportedCPUCount,
                  config.memorySize >= requirements.minimumSupportedMemorySize else {
                throw LabError("镜像要求的 CPU 或内存超过测试机配置。")
            }
            try link.check()
            try await installSystem(config: config, source: source, link: link, progress: progress)
            try Task.checkCancellation()
            try link.check()
            try store.requireInstallationDisk(staging)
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

    private func installSystem(config: VZVirtualMachineConfiguration, source: URL, link: PhoneBlockLink,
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
            phone.installationStarted(on: link)
        }
        active = nil
        if case .failure = outcome { logState(machine) }
        if case .success = outcome {
            await awaitGuestShutdown(machine, watchdog: watchdog)
        }
        await settleStop(machine)
        if machine.state != .stopped {
            phone.queue.sync { watchdog.invalidate() }
            guard machine.canStop else { unconfirmedStop(machine) }
            let forced: Void? = try? await machine.stop()
            await settleStop(machine)
            guardStopped(machine)
            try outcome.get()
            if forced != nil { throw LabError("安装结束后未能正常关机，已强制停止，未发布工作区。") }
            throw LabError("无法确认安装正常结束，未发布工作区。")
        }
        try outcome.get()
        try Task.checkCancellation()
        guard loss == nil, phone.queue.sync(execute: { watchdog.isActive && phone.isValid }) else {
            throw PhoneError.order
        }
    }

    private func awaitGuestShutdown(_ machine: VZVirtualMachine, watchdog: RuntimeGuard) async {
        let start = ContinuousClock.now
        var requested = false
        while machine.state != .stopped, machine.state != .error,
              ContinuousClock.now < start + .seconds(10), !Task.isCancelled, loss == nil,
              phone.queue.sync(execute: { watchdog.isActive && phone.isValid }) {
            if !requested, ContinuousClock.now >= start + .seconds(1),
               machine.state == .running, machine.canRequestStop {
                requested = true
                try? machine.requestStop()
            }
            try? await Task.sleep(for: .milliseconds(20))
        }
    }

    private func settleStop(_ machine: VZVirtualMachine) async {
        let limit = ContinuousClock.now + .milliseconds(500)
        while machine.state == .stopping, ContinuousClock.now < limit {
            await withCheckedContinuation { continuation in
                DispatchQueue.main.asyncAfter(deadline: .now() + .milliseconds(20)) { continuation.resume() }
            }
        }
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

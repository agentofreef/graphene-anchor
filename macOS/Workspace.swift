import Foundation
import Virtualization

struct FreezeReport {
    let cause: String
    let detection: Duration
    let blocked: Duration
    let paused: Duration
    var total: Duration { max(blocked, paused) }
    static let limit = Duration.seconds(10)
    var withinBudget: Bool { total <= Self.limit }
    var needsOptimization: Bool { total > .milliseconds(500) && withinBudget }

    var summary: String {
        func milliseconds(_ value: Duration) -> String {
            String(format: "%.1f", value / .milliseconds(1))
        }
        return "\(cause) · 检测 \(milliseconds(detection)) · 视图解绑 \(milliseconds(blocked)) · 暂停确认 \(milliseconds(paused)) · 本机计时 \(milliseconds(total)) ms"
    }
}

enum LabState {
    case locked, activating, running, freezing, overdue, paused(FreezeReport), stopped(String?), failed(String)
    case securing, detachFailed(String)
}

final class Workspace: NSObject, VZVirtualMachineDelegate {
    private final class Incident {
        let cause: String
        let start: ContinuousClock.Instant
        let detection: Duration
        var blocked: Duration?
        var paused: Duration?
        var pausing = false

        init(cause: String, start: ContinuousClock.Instant, detected: ContinuousClock.Instant) {
            self.cause = cause
            self.start = start
            detection = detected - start
        }
    }

    private let gate: DispatchQueue
    let machine: VZVirtualMachine
    private let networkFailure: @MainActor (String) -> Void
    private let render: @MainActor (LabState) -> Void
    private var state = LabState.locked
    private var incident: Incident?
    private var injectedAt: ContinuousClock.Instant?
    private var watchdog: RuntimeGuard?
    private let phone: RuntimeAuthorization
    private let disk: PhoneDisk?

    var confirmedIsolated: Bool {
        gate.sync {
            guard watchdog == nil else { return false }
            return machine.state == .stopped || (machine.state == .paused &&
                machine.networkDevices.allSatisfy { $0.attachment == nil })
        }
    }

    init(configuration: VZVirtualMachineConfiguration, phone: RuntimeAuthorization, disk: PhoneDisk? = nil,
         networkFailure: @escaping @MainActor (String) -> Void,
         render: @escaping @MainActor (LabState) -> Void) {
        self.phone = phone
        self.disk = disk
        gate = phone.queue
        self.networkFailure = networkFailure
        self.render = render
        machine = VZVirtualMachine(configuration: configuration, queue: gate)
        super.init()
        gate.sync { machine.delegate = self }
    }

    func authorize(startOptions: VZMacOSVirtualMachineStartOptions? = nil,
                   onStarted: @escaping @MainActor () -> Void = {}) {
        gate.async { [self] in
            guard watchdog == nil else { return }
            let resume: Bool
            switch state {
            case .locked: resume = false
            case .paused: resume = true
            default: return
            }
            guard resume ? (machine.state == .paused && machine.canResume) : (machine.state == .stopped && machine.canStart) else {
                return fail("虚拟机状态不允许启动或恢复。")
            }
            injectedAt = nil
            guard phone.arm(onLoss: { [weak self] cause, occurred, detected in
                self?.freeze(cause, occurred, detected)
            }) else {
                phone.reset()
                publish(resume ? state : .stopped("手机授权已失效，未启动。"))
                return
            }
            let protection: RuntimeGuard
            do {
                protection = try RuntimeGuard(phone: phone)
            } catch {
                phone.reset()
                publish(resume ? .failed(error.localizedDescription) : .stopped(error.localizedDescription))
                return
            }
            watchdog = protection
            phone.whenVerified { [self] in
                guard watchdog === protection else { return }
                guard protection.isActive, phone.canActivate else { return phone.revoke() }
                if let network = machine.networkDevices.first, network.attachment == nil {
                    network.attachment = VZNATNetworkDeviceAttachment()
                }
                guard protection.isActive, phone.canActivate else { return phone.revoke() }
                publish(.activating)
                if resume {
                    machine.resume { [self] result in
                        guard watchdog === protection else { return }
                        didActivate(result)
                    }
                    return
                }
                machine.start(options: startOptions ?? VZMacOSVirtualMachineStartOptions()) { [self] error in
                    guard watchdog === protection else { return }
                    if let error { return didActivate(.failure(error)) }
                    didActivate(.success(()), onStarted: onStarted)
                }
            }
        }
    }

    func disconnect(silent: Bool) {
        let time = ContinuousClock.now
        gate.sync { [self] in
            if injectedAt == nil { injectedAt = time }
            if silent, let mock = phone as? MockAuthorization { mock.simulateSilence() }
            else { phone.revoke() }
        }
    }

    private func didActivate(_ result: Result<Void, Error>, onStarted: @escaping @MainActor () -> Void = {}) {
        if let incident, machine.state != .stopped {
            for network in machine.networkDevices { network.attachment = nil }
            return pause(incident)
        }
        if case .failure(let error) = result {
            if machine.state == .stopped {
                didStop(error)
            } else {
                fail(error.localizedDescription)
            }
            return
        }
        guard case .activating = state, let protection = watchdog else { return }
        guard machine.state == .running else {
            return fail("未能确认客机运行。")
        }
        guard protection.isActive else { return phone.revoke() }
        phone.whenVerified { [self] in
            guard case .activating = state, watchdog === protection else { return }
            guard protection.isActive, phone.canActivate else { return phone.revoke() }
            publish(.running, onStarted: onStarted)
        }
    }

    private func freeze(_ cause: String, _ occurred: ContinuousClock.Instant, _ detected: ContinuousClock.Instant) {
        guard let watchdog, incident == nil else { return }
        watchdog.invalidate()
        switch state {
        case .locked, .paused:
            for network in machine.networkDevices { network.attachment = nil }
            retireGuard()
            if case .locked = state { return publish(.stopped(cause)) }
            return publish(state)
        case .activating, .running: break
        default: return
        }
        let loss = Incident(cause: cause, start: min(injectedAt ?? occurred, occurred), detected: detected)
        incident = loss
        let wasRunning = if case .running = state { true } else { false }
        state = .freezing
        DispatchQueue.main.async { [self] in
            render(.freezing)
            let time = ContinuousClock.now
            gate.async { [self] in
                loss.blocked = time - loss.start
                finish(loss)
            }
        }
        for network in machine.networkDevices { network.attachment = nil }
        if wasRunning || machine.canPause { pause(loss) }
        let remaining = max(0, (loss.start + FreezeReport.limit - ContinuousClock.now) / .seconds(1))
        gate.asyncAfter(deadline: .now() + remaining) { [weak self] in
            if self?.incident === loss { self?.publish(.overdue) }
        }
    }

    private func pause(_ loss: Incident) {
        guard incident === loss, !loss.pausing, loss.paused == nil else { return }
        guard machine.canPause else { return fail("客机拒绝暂停，无法确认冻结。") }
        loss.pausing = true
        machine.pause { [self] result in
            guard incident === loss else { return }
            loss.pausing = false
            if case .failure(let error) = result {
                return fail("暂停失败：\(error.localizedDescription)")
            }
            guard machine.state == .paused else { return fail("暂停回执与客机状态不一致。") }
            loss.paused = ContinuousClock.now - loss.start
            finish(loss)
        }
    }

    private func finish(_ loss: Incident) {
        guard incident === loss, let blocked = loss.blocked, let paused = loss.paused else { return }
        guard machine.state == .paused, machine.networkDevices.allSatisfy({ $0.attachment == nil }) else {
            return fail("无法确认客机已暂停且网络已断开。")
        }
        retireGuard()
        incident = nil
        publish(.paused(FreezeReport(cause: loss.cause, detection: loss.detection, blocked: blocked, paused: paused)))
    }

    private func retireGuard() {
        watchdog?.finish()
        watchdog = nil
    }

    private func publish(_ next: LabState, onStarted: @escaping @MainActor () -> Void = {}) {
        state = next
        DispatchQueue.main.async { [self, protection = watchdog] in
            if case .running = next {
                let allowed = gate.sync {
                    guard case .running = state, let protection, watchdog === protection else { return false }
                    guard protection.isActive else {
                        phone.revoke()
                        return false
                    }
                    if phone.canActivate { return true }
                    phone.whenVerified { [self] in
                        if case .running = state, watchdog === protection { publish(.running, onStarted: onStarted) }
                    }
                    return false
                }
                guard allowed else { return }
            }
            render(next)
            if case .running = next { onStarted() }
        }
    }

    private func fail(_ reason: String) {
        watchdog?.invalidate()
        for network in machine.networkDevices { network.attachment = nil }
        phone.reset()
        incident = nil
        publish(.failed(watchdog == nil ? reason : "\(reason) 无法确认安全状态，守护将强制结束本次进程。"))
    }

    func requestProbeFrame(size: CGSize, observer: VZGraphicsDisplayObserver) {
        gate.async { [self] in
            guard machine.state == .running, let display = machine.graphicsDevices.first?.displays.first else {
                return fail("无法获取运行中的客机显示器。")
            }
            display.addObserver(observer)
            do { try display.reconfigure(sizeInPixels: size) }
            catch {
                display.removeObserver(observer)
                fail(error.localizedDescription)
            }
        }
    }

    func stop(completion: @escaping @MainActor (Error?) -> Void) {
        gate.async { [self] in
            watchdog?.invalidate()
            if machine.state == .stopped {
                retireGuard()
                DispatchQueue.main.async { completion(nil) }
                return
            }
            guard machine.canStop else {
                DispatchQueue.main.async { completion(LabError("无法停止虚拟机。")) }
                return
            }
            machine.stop { [self] error in
                let failure = error ?? (machine.state == .stopped ? nil : LabError("无法确认虚拟机已停止。"))
                if failure == nil { retireGuard() }
                DispatchQueue.main.async { completion(failure) }
            }
        }
    }

    private func didStop(_ error: Error?) {
        if case .securing = state { return }
        if case .stopped = state { return }
        retireGuard()
        if error == nil, let disk, case .running = state {
            publish(.securing)
            DispatchQueue.global(qos: .userInitiated).async { [self] in
                let result = Result { try disk.persist() }
                gate.async { [self] in
                    phone.reset()
                    switch result {
                    case .success: publish(.stopped(nil))
                    case .failure: publish(.stopped("未保存本次固件状态。请保持手机授权直至关机完成。"))
                    }
                }
            }
            return
        }
        phone.reset()
        incident = nil
        publish(.stopped(error?.localizedDescription))
    }

    func guestDidStop(_ virtualMachine: VZVirtualMachine) {
        didStop(nil)
    }

    func virtualMachine(_ virtualMachine: VZVirtualMachine, networkDevice: VZNetworkDevice,
                        attachmentWasDisconnectedWithError error: Error) {
        DispatchQueue.main.async { self.networkFailure(error.localizedDescription) }
    }

    func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: Error) {
        didStop(error)
    }
}

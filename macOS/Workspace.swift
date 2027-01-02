import Foundation
import Virtualization

struct FreezeReport {
    let cause: String
    let detection: Duration
    let blocked: Duration
    let paused: Duration
    var saveDuration: Duration?
    var total: Duration { max(blocked, paused) }
    static let limit = Duration.seconds(10)
    var withinBudget: Bool { total <= Self.limit }
    var needsOptimization: Bool { total > .milliseconds(500) && withinBudget }

    var summary: String {
        func milliseconds(_ value: Duration) -> String {
            String(format: "%.1f", value / .milliseconds(1))
        }
        return "\(cause) · 检测 \(milliseconds(detection)) · 视图解绑 \(milliseconds(blocked)) · 暂停确认 \(milliseconds(paused)) · 隔离计时 \(milliseconds(total)) ms"
    }
}

enum LabState {
    case locked, activating, running, freezing, overdue, paused(FreezeReport), stopped(String?), failed(String)
    case saving, archiving, stopping, securing, detachFailed(String)
}

final class Workspace: NSObject, VZVirtualMachineDelegate, VZVirtioSocketListenerDelegate {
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
    private let networkChanged: @MainActor (String?) -> Void
    private var networkStatus = WorkspaceNetworkStatus(restoring: false)
    private let render: @MainActor (LabState) -> Void
    private var state = LabState.locked
    private var incident: Incident?
    private var injectedAt: ContinuousClock.Instant?
    private var watchdog: RuntimeGuard?
    private let usb: WorkspaceUSBPort
    private let folderShare = WorkspaceFolderShare()
    private var setupService: SetupService?
    private var monitorService: GuestMonitorService?
    private var socketListener: VZVirtioSocketListener?
    private var guestConnection: VZVirtioSocketConnection?
    private var guestWire: TransferWire?
    private var incomingFile: (@MainActor (TransferWire) -> Void)?
    private let phone: RuntimeAuthorization
    private let disk: PhoneDisk?
    private let snapshot: SessionSnapshot?
    private let screenDetached: @MainActor () -> Bool
    private var discardRequired = false
    private var emergency: DispatchSourceTimer?
    private var nativeOperation: ContinuousClock.Instant?
    private var restoreDeadline: ContinuousClock.Instant?
    private var savingStarted: ContinuousClock.Instant?
    private static let operationLimit = Duration.seconds(10)
    private var probing: Bool { disk == nil && phone is MockAuthorization }

    // Reattaching a view is not a new activation. Check the same live VM and
    // its existing proof deadline on the queue that owns both.
    var canDisplay: Bool {
        gate.sync {
            guard case .running = state, machine.state == .running,
                  incident == nil, !discardRequired, phone.isValid else { return false }
            return watchdog?.isActive == true
        }
    }

    var confirmedIsolated: Bool {
        gate.sync {
            guard watchdog == nil else { return false }
            return machine.state == .stopped || (probing && machine.state == .paused &&
                machine.networkDevices.allSatisfy { $0.attachment == nil })
        }
    }

    init(configuration: VZVirtualMachineConfiguration, phone: RuntimeAuthorization, disk: PhoneDisk? = nil,
         snapshot: SessionSnapshot?, screenDetached: @escaping @MainActor () -> Bool,
         networkChanged: @escaping @MainActor (String?) -> Void,
         render: @escaping @MainActor (LabState) -> Void) {
        self.phone = phone
        self.disk = disk
        self.snapshot = snapshot
        self.screenDetached = screenDetached
        gate = phone.queue
        usb = WorkspaceUSBPort(queue: phone.queue)
        self.networkChanged = networkChanged
        self.render = render
        machine = VZVirtualMachine(configuration: configuration, queue: gate)
        super.init()
        gate.sync { machine.delegate = self }
    }

    func authorize(startOptions: VZMacOSVirtualMachineStartOptions? = nil, restoring: Bool = false,
                   onStarted: @escaping @MainActor () -> Void = {}) {
        gate.async { [self] in
            guard watchdog == nil, !discardRequired else { return }
            let resume: Bool
            switch state {
            case .locked: resume = restoring
            case .paused where probing: resume = true
            default: return
            }
            let restoringSavedState = resume && !probing
            let ready = restoringSavedState ? snapshot != nil && machine.state == .stopped :
                (resume ? machine.canResume : machine.state == .stopped && machine.canStart)
            guard ready else { return coldStop("虚拟机状态不允许启动或恢复。") }
            injectedAt = nil
            guard phone.arm(onLoss: { [weak self] cause, occurred, detected in
                self?.freeze(cause, occurred, detected)
            }) else {
                phone.reset()
                return publish(.stopped("手机授权已失效，未启动。"))
            }
            let protection: RuntimeGuard
            do {
                protection = try RuntimeGuard(phone: phone)
            } catch {
                phone.reset()
                publish(.stopped(error.localizedDescription))
                return
            }
            watchdog = protection
            networkStatus = WorkspaceNetworkStatus(restoring: restoringSavedState)
            publish(.activating)
            phone.whenVerified { [self] in
                guard watchdog === protection else { return }
                guard protection.isActive, phone.canActivate else { return phone.revoke() }
                if restoringSavedState { return restore(protection) }
                activate(protection, resume: resume, options: startOptions, onStarted: onStarted)
            }
        }
    }

    private func activate(_ protection: RuntimeGuard, resume: Bool,
                          options: VZMacOSVirtualMachineStartOptions? = nil,
                          onStarted: @escaping @MainActor () -> Void = {}) {
        guard watchdog === protection, case .activating = state else { return }
        guard !discardRequired, protection.isActive, phone.canActivate else { return phone.revoke() }
        if resume && !probing {
            guard let restoreDeadline, ContinuousClock.now < restoreDeadline,
                  let disk, (try? disk.verifyRestore(.resume(until: restoreDeadline))) == true else {
                return coldStop("恢复前无法再次确认系统盘连接。")
            }
        }
        if let network = machine.networkDevices.first, network.attachment == nil {
            network.attachment = VZNATNetworkDeviceAttachment()
        }
        guard protection.isActive, phone.canActivate else { return phone.revoke() }
        if resume {
            if !probing {
                guard let restoreDeadline, ContinuousClock.now < restoreDeadline else {
                    return coldStop("快照恢复超时。")
                }
            }
            machine.resume { [self] result in
                guard watchdog === protection else { return }
                didActivate(result)
            }
        } else {
            machine.start(options: options ?? VZMacOSVirtualMachineStartOptions()) { [self] error in
                guard watchdog === protection else { return }
                if let error { return didActivate(.failure(error)) }
                didActivate(.success(()), onStarted: onStarted)
            }
        }
    }

    private func beginOperation(timeout: String) -> ContinuousClock.Instant {
        let start = ContinuousClock.now
        nativeOperation = start
        armStopDeadline(seconds: 15)
        gate.asyncAfter(deadline: .now() + Self.operationLimit / .seconds(1)) { [weak self] in
            guard let self, self.nativeOperation == start || self.restoreDeadline == start + Self.operationLimit else { return }
            self.coldStop(timeout)
        }
        return start
    }

    private func restore(_ protection: RuntimeGuard) {
        do {
            guard let snapshot, let disk, !discardRequired, machine.state == .stopped,
                  machine.networkDevices.allSatisfy({ $0.attachment == nil }),
                  try disk.verifyRestore(.beforeLoad) else { throw PhoneError.order }
            let source = try snapshot.restoreSource()
            guard protection.isActive, phone.canActivate else { throw PhoneError.order }
            let start = beginOperation(timeout: "快照恢复超时。")
            restoreDeadline = start + Self.operationLimit
            machine.restoreMachineStateFrom(url: source) { [self] error in
                guard nativeOperation == start else { return }
                nativeOperation = nil
                guard watchdog === protection, case .activating = state else { return }
                guard error == nil else { return coldStop("快照恢复失败。") }
                finishRestore(protection, until: start + Self.operationLimit)
            }
        } catch { coldStop("无法验证本次快照或原系统盘。") }
    }

    private func finishRestore(_ protection: RuntimeGuard, until deadline: ContinuousClock.Instant) {
        guard watchdog === protection, case .activating = state else { return }
        do {
            guard let snapshot, let disk, !discardRequired, protection.isActive, phone.isValid,
                  ContinuousClock.now < deadline, machine.state == .paused, machine.canResume,
                  machine.networkDevices.allSatisfy({ $0.attachment == nil }) else { throw PhoneError.order }
            guard try disk.verifyRestore(.attached) else {
                gate.asyncAfter(deadline: .now() + .milliseconds(20)) { [weak self] in
                    self?.finishRestore(protection, until: deadline)
                }
                return
            }
            try snapshot.discard()
            phone.whenVerified { [self] in activate(protection, resume: true) }
        } catch { coldStop("无法重新接通原系统盘或恢复授权已失效。") }
    }

    func disconnect(silent: Bool) {
        let time = ContinuousClock.now
        gate.sync { [self] in
            if injectedAt == nil { injectedAt = time }
            if silent, let mock = phone as? MockAuthorization { mock.simulateSilence() }
            else { phone.revoke() }
        }
    }

    // All VZ device operations run on the VM queue. The connection never
    // listens on an IP interface, including when the VM has NAT enabled.
    func listenForMetrics(memory: UInt64, epoch: UUID, receive: @escaping @MainActor (GuestReading) -> Void) {
        gate.async { [self] in
            guard case .running = state, !probing, monitorService == nil, phone.isValid,
                  let device = machine.socketDevices.first as? VZVirtioSocketDevice else { return }
            monitorService = GuestMonitorService(device: device, queue: gate, memory: memory, allowed: { [weak self] in
                guard let self, case .running = state, !discardRequired, incident == nil,
                      machine.state == .running, watchdog?.isActive == true, phone.isValid,
                      PhonePower.shared.accepts(epoch) else { return false }
                return true
            }, receive: { reading in DispatchQueue.main.async { receive(reading) } })
        }
    }

    func offerSetup(_ offer: SetupOffer, epoch: UUID, fingerprint: Data) {
        gate.async { [self] in
            guard case .running = state, !probing, setupService == nil, phone.isValid,
                  let device = machine.socketDevices.first as? VZVirtioSocketDevice else { return }
            setupService = SetupService(device: device, queue: gate, offer: offer) { [weak self] in
                guard let self, case .running = state, !discardRequired, incident == nil,
                      machine.state == .running, watchdog?.isActive == true, phone.isValid else { return false }
                return (try? PhoneContinuationGroup.shared.requireNewWork(in: epoch, phone: fingerprint)) != nil
            }
        }
    }

    func listenForFiles(_ accept: @escaping @MainActor (TransferWire) -> Void) {
        gate.async { [self] in
            guard case .running = state, !probing, phone.isValid, socketListener == nil,
                  let device = machine.socketDevices.first as? VZVirtioSocketDevice else { return }
            let listener = VZVirtioSocketListener()
            listener.delegate = self
            incomingFile = accept
            socketListener = listener
            device.setSocketListener(listener, forPort: TransferWire.port)
        }
    }

    func listener(_ listener: VZVirtioSocketListener, shouldAcceptNewConnection connection: VZVirtioSocketConnection,
                  from socketDevice: VZVirtioSocketDevice) -> Bool {
        guard listener === socketListener, connection.destinationPort == TransferWire.port,
              guestConnection == nil, let incomingFile, case .running = state, !discardRequired,
              machine.state == .running, watchdog?.isActive == true, phone.isValid,
              let wire = try? TransferWire(duplicating: connection.fileDescriptor) else { return false }
        guestConnection = connection
        guestWire = wire
        DispatchQueue.main.async { incomingFile(wire) }
        return true
    }

    func endTransfer(_ wire: TransferWire) {
        gate.async { [self] in
            guard guestWire === wire else { return }
            closeTransfer()
        }
    }

    private func closeTransfer() {
        guestWire?.close()
        guestWire = nil
        guestConnection?.close()
        guestConnection = nil
    }

    func share(_ mirror: WorkspaceFolderMirror, allowed: @escaping () -> Bool,
               completion: @escaping @MainActor (Bool) -> Void) {
        gate.async { [self] in
            let current = watchdog
            let valid = { [weak self, weak current] in
                guard let self, let current, self.watchdog === current, current.isActive,
                      case .running = self.state, self.machine.state == .running,
                      !self.discardRequired, self.phone.isValid else { return false }
                return allowed()
            }
            guard valid(), machine.directorySharingDevices.count == 1,
                  let device = machine.directorySharingDevices.first as? VZVirtioFileSystemDevice,
                  device.tag == VZVirtioFileSystemDeviceConfiguration.macOSGuestAutomountTag,
                  folderShare.expose(mirror, on: device, allowed: valid) else {
                return DispatchQueue.main.async { completion(false) }
            }
            let folder = mirror.source
            monitorShare(folder, valid: valid)
            mirror.monitor(allowed: allowed) { [weak self, weak folder] in
                self?.gate.async { [weak self, weak folder] in
                    guard let self, let folder, self.folderShare.exposes(folder) else { return }
                    if !self.folderShare.remove() { self.discardRequired = true }
                    self.phone.revoke()
                }
            }
            DispatchQueue.main.async { completion(true) }
        }
    }

    private func monitorShare(_ folder: WorkspaceFolder, valid: @escaping () -> Bool) {
        gate.asyncAfter(deadline: .now() + .milliseconds(250)) { [weak self, weak folder] in
            guard let self, let folder, folderShare.exposes(folder) else { return }
            guard valid(), folder.current else {
                if !folderShare.remove() { discardRequired = true }
                return phone.revoke()
            }
            monitorShare(folder, valid: valid)
        }
    }

    func stopSharing(completion: @escaping @MainActor (Bool) -> Void) {
        gate.async { [self] in
            let removed = folderShare.remove()
            if !removed {
                discardRequired = true
                phone.revoke()
            }
            DispatchQueue.main.async { completion(removed) }
        }
    }

    func attachUSB(_ choice: WorkspaceUSBChoice, allowed: @escaping () -> Bool,
                   completion: @escaping @MainActor (Bool) -> Void) {
        gate.async { [self] in
            let current = watchdog
            let valid = { [weak self, weak current] in
                guard let self, let current, self.watchdog === current, case .running = self.state,
                      !self.discardRequired, self.machine.state == .running, current.isActive,
                      self.phone.isValid else { return false }
                return allowed()
            }
            guard !usb.busy, valid() else { return DispatchQueue.main.async { completion(false) } }
            usb.attach(choice, to: machine, allowed: valid) { result in
                DispatchQueue.main.async { completion(result) }
            }
        }
    }

    func detachUSB(_ completion: @escaping @MainActor (Bool) -> Void) {
        gate.async { [self] in
            usb.detach { success in DispatchQueue.main.async { completion(success) } }
        }
    }

    private func isolateDevices() {
        monitorService?.stop()
        monitorService = nil
        setupService?.stop()
        setupService = nil
        if !folderShare.remove() { discardRequired = true }
        if socketListener != nil {
            (machine.socketDevices.first as? VZVirtioSocketDevice)?.removeSocketListener(forPort: TransferWire.port)
            socketListener?.delegate = nil
            socketListener = nil
            incomingFile = nil
        }
        closeTransfer()
        if usb.busy { usb.detach { _ in } }
    }

    private func didActivate(_ result: Result<Void, Error>, onStarted: @escaping @MainActor () -> Void = {}) {
        if case .stopping = state { return }
        if let incident, machine.state != .stopped {
            for network in machine.networkDevices { network.attachment = nil }
            return pause(incident)
        }
        if case .failure(let error) = result {
            if machine.state == .stopped {
                didStop(error)
            } else {
                coldStop(error.localizedDescription)
            }
            return
        }
        guard case .activating = state, let protection = watchdog else { return }
        guard machine.state == .running else {
            return coldStop("未能确认客机运行。")
        }
        guard protection.isActive else { return phone.revoke() }
        phone.whenVerified { [self] in
            guard case .activating = state, watchdog === protection else { return }
            guard protection.isActive, phone.canActivate else { return phone.revoke() }
            if let restoreDeadline {
                guard ContinuousClock.now < restoreDeadline else { return coldStop("快照恢复超时。") }
                guard let disk else { return coldStop("无法确认原系统盘。") }
                // Consume the persistent copy only after the native resume has
                // succeeded and the phone freshly authorized this running VM.
                do { try disk.consumeRestoredSnapshot() }
                catch { return coldStop("无法确认已恢复的快照。") }
                self.restoreDeadline = nil
                emergency?.cancel()
                emergency = nil
            }
            publish(.running, onStarted: onStarted)
        }
    }

    private func freeze(_ cause: String, _ occurred: ContinuousClock.Instant, _ detected: ContinuousClock.Instant) {
        guard let watchdog, incident == nil else { return }
        watchdog.invalidate()
        isolateDevices()
        switch state {
        case .locked, .paused:
            for network in machine.networkDevices { network.attachment = nil }
            retireGuard()
            if case .locked = state { return publish(.stopped(cause)) }
            return publish(state)
        case .activating:
            if !probing { return coldStop("启动或恢复时授权已失效。") }
        case .running: break
        default: return
        }
        let loss = Incident(cause: cause, start: min(injectedAt ?? occurred, occurred), detected: detected)
        incident = loss
        let wasRunning = if case .running = state { true } else { false }
        state = .freezing
        DispatchQueue.main.async { [self] in
            render(.freezing)
            let detached = screenDetached()
            let time = ContinuousClock.now
            gate.async { [self] in
                guard self.incident === loss else { return }
                guard detached else { return coldStop("无法确认窗口已隔离。") }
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
        guard machine.canPause else { return coldStop("客机拒绝暂停。") }
        loss.pausing = true
        machine.pause { [self] result in
            guard incident === loss else { return }
            loss.pausing = false
            if case .failure(let error) = result {
                return coldStop("暂停失败：\(error.localizedDescription)")
            }
            guard machine.state == .paused else { return coldStop("暂停回执与客机状态不一致。") }
            loss.paused = ContinuousClock.now - loss.start
            finish(loss)
        }
    }

    private func finish(_ loss: Incident) {
        guard incident === loss, let blocked = loss.blocked, let paused = loss.paused else { return }
        guard machine.state == .paused, machine.networkDevices.allSatisfy({ $0.attachment == nil }) else {
            return coldStop("无法确认客机已暂停且网络已断开。")
        }
        if usb.busy {
            guard ContinuousClock.now < loss.start + .seconds(1) else {
                return coldStop("未确认 USB 断开。")
            }
            gate.asyncAfter(deadline: .now() + .milliseconds(10)) { [weak self] in self?.finish(loss) }
            return
        }
        incident = nil
        let report = FreezeReport(cause: loss.cause, detection: loss.detection, blocked: blocked, paused: paused)
        if probing {
            retireGuard()
            return publish(.paused(report))
        }
        guard report.withinBudget else { return coldStop("冻结超过 10 秒，无法保留进度。") }
        guard let watchdog else { return coldStop("冻结守护已失效。") }
        watchdog.protectIsolatedStop()
        guard !discardRequired, let snapshot, let disk else {
            discardRequired = true
            return stopAfterIsolation(saved: nil, reason: loss.cause, until: loss.start + FreezeReport.limit)
        }
        let start = beginOperation(timeout: "快照保存超时。")
        savingStarted = start
        do {
            try disk.checkpoint()
            let destination = try snapshot.destination()
            guard ContinuousClock.now < start + Self.operationLimit else { throw PhoneError.order }
            publish(.saving)
            machine.saveMachineStateTo(url: destination) { [self] error in
                guard nativeOperation == start else { return }
                nativeOperation = nil
                guard case .saving = state else { return }
                guard !discardRequired, error == nil, ContinuousClock.now < start + Self.operationLimit,
                      machine.state == .paused, disk.issue(requiring: .any) == nil else {
                    return coldStop("快照未完成或磁盘状态已改变。")
                }
                do {
                    try snapshot.seal(before: start + Self.operationLimit)
                    stopAfterIsolation(saved: report, reason: "快照无法保留。")
                } catch { coldStop("无法验证加密快照。") }
            }
        } catch {
            nativeOperation = nil
            coldStop("磁盘读写未完成或快照存储不可用。")
        }
    }

    private func armStopDeadline(seconds: Double) {
        emergency?.cancel()
        let timer = DispatchSource.makeTimerSource(flags: .strict, queue: .global(qos: .userInteractive))
        timer.schedule(deadline: .now() + max(0, seconds))
        timer.setEventHandler { RuntimeGuard.unconfirmedStop() }
        emergency = timer
        timer.activate()
    }

    private func coldStop(_ reason: String) {
        if probing { return fail(reason) }
        discardRequired = true
        stopAfterIsolation(saved: nil, reason: reason)
    }

    private func stopAfterIsolation(saved: FreezeReport?, reason: String, until deadline: ContinuousClock.Instant? = nil) {
        if case .stopping = state { return }
        let restoringUntil = restoreDeadline
        restoreDeadline = nil
        if restoringUntil != nil { disk?.cancelRestore() }
        incident = nil
        watchdog?.invalidate()
        isolateDevices()
        for network in machine.networkDevices { network.attachment = nil }
        phone.reset()
        publish(.stopping)
        armStopDeadline(seconds: deadline.map { ($0 - ContinuousClock.now) / .seconds(1) } ?? 5)
        if let restoringUntil, nativeOperation != nil, machine.state == .restoring {
            confirmIsolatedRestore(until: restoringUntil)
        }
        stopWhenPossible(saved: saved, reason: reason)
    }

    private func confirmIsolatedRestore(until deadline: ContinuousClock.Instant) {
        DispatchQueue.main.async { [weak self] in
            guard let self, self.screenDetached() else { return }
            self.gate.async {
                guard case .stopping = self.state, self.discardRequired, self.nativeOperation != nil,
                      self.machine.state == .restoring, self.machine.networkDevices.allSatisfy({ $0.attachment == nil }),
                      let watchdog = self.watchdog, ContinuousClock.now + .seconds(5) < deadline else { return }
                watchdog.protectIsolatedStop()
                self.armStopDeadline(seconds: (deadline - ContinuousClock.now) / .seconds(1))
            }
        }
    }

    private func stopWhenPossible(saved: FreezeReport?, reason: String) {
        guard case .stopping = state else { return }
        if nativeOperation == nil && machine.state == .stopped {
            return stoppedAfterIsolation(saved: saved, reason: reason)
        }
        guard nativeOperation == nil, machine.canStop else {
            gate.asyncAfter(deadline: .now() + .milliseconds(20)) { [weak self] in
                self?.stopWhenPossible(saved: saved, reason: reason)
            }
            return
        }
        machine.stop { [self] error in
            guard case .stopping = state else { return }
            guard machine.state == .stopped else {
                return fail("未收到虚拟机关机回执，将紧急结束本次进程。")
            }
            stoppedAfterIsolation(saved: error == nil ? saved : nil, reason: reason)
        }
    }

    private func stoppedAfterIsolation(saved: FreezeReport?, reason: String,
                                       settleUntil: ContinuousClock.Instant = .now + .seconds(1)) {
        guard case .stopping = state else { return }
        let issue = disk?.resumeIssue
        if saved != nil, !discardRequired, issue == .busy, ContinuousClock.now < settleUntil {
            gate.asyncAfter(deadline: .now() + .milliseconds(20)) { [weak self] in
                self?.stoppedAfterIsolation(saved: saved, reason: reason, settleUntil: settleUntil)
            }
            return
        }
        emergency?.cancel()
        emergency = nil
        retireGuard()
        if let saved, let disk, let snapshot, let start = savingStarted, issue == nil, !discardRequired {
            // The VM is stopped and its disk key has already been revoked.
            // Only the public recipient is needed for the remaining file copy.
            publish(.archiving)
            DispatchQueue.global(qos: .userInitiated).async { [self] in
                let result = Result {
                    let source = try snapshot.restoreSource()
                    try disk.archiveSnapshot(from: source) {
                        guard gate.sync(execute: { !self.discardRequired && self.machine.state == .stopped }) else {
                            throw PhoneError.order
                        }
                    }
                }
                gate.async { [self] in
                    guard case .archiving = state else { return }
                    switch result {
                    case .success:
                        var report = saved
                        report.saveDuration = ContinuousClock.now - start
                        publish(.paused(report))
                    case .failure:
                        publish(.stopped("快照保存失败，系统盘已保留。"))
                    }
                }
            }
        } else {
            publish(.stopped("\(reason) 未保留运行进度。系统盘保留，需重新授权后冷启动。"))
        }
    }

    func discardSession() {
        gate.async { [self] in
            discardRequired = true
            switch state {
            case .stopped, .securing, .stopping, .archiving, .failed, .detachFailed: break
            default: coldStop("本次会话已结束。")
            }
        }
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
            if case .running = next {
                onStarted()
                if let protection {
                    gate.async { [weak self, weak protection] in
                        guard let protection else { return }
                        self?.checkSharedNetwork(protection, previous: nil)
                    }
                }
            }
        }
    }

    private func fail(_ reason: String) {
        watchdog?.invalidate()
        isolateDevices()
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
        isolateDevices()
        switch state {
        case .securing, .stopped, .stopping, .archiving: return
        case .saving, .freezing, .overdue:
            return coldStop("虚拟机在冻结期间意外停止。")
        case .paused where !probing: return
        case .activating where restoreDeadline != nil:
            return coldStop("快照恢复期间客机已停止。")
        default: break
        }
        retireGuard()
        if error == nil, let disk, case .running = state {
            publish(.securing)
            DispatchQueue.global(qos: .userInitiated).async { [self] in
                // No freeze/discard path enters this branch. Flush and persist
                // firmware before certifying a cold GA05 source for export.
                let issue: String?
                do {
                    try disk.persist()
                    do {
                        try disk.confirmGuestShutdown()
                        issue = nil
                    } catch { issue = "系统盘已保存，未能确认备份所需的关机记录。请重新启动并正常关机。" }
                } catch { issue = "未保存本次固件状态。请保持手机授权直至关机完成。" }
                gate.async { [self] in
                    if issue == nil { phone.finishVerifiedWorkspace() }
                    else { phone.reset() }
                    publish(.stopped(issue))
                }
            }
            return
        }
        phone.reset()
        incident = nil
        if let error = error as? VZError, error.code == .virtualMachineLimitExceeded {
            publish(.stopped(WorkspaceNotice.limitExceeded))
        } else {
            publish(.stopped(error?.localizedDescription))
        }
    }

    func guestDidStop(_ virtualMachine: VZVirtualMachine) {
        didStop(nil)
    }

    func virtualMachine(_ virtualMachine: VZVirtualMachine, networkDevice: VZNetworkDevice,
                        attachmentWasDisconnectedWithError error: Error) {
        guard virtualMachine === machine, watchdog != nil else { return }
        switch state {
        case .activating, .running: networkStatus.lastFailure = error.localizedDescription
        default: return
        }
        // Virtualization sets attachment to nil *after* invoking this delegate.
        // Let the running-state check read the property after the callback.
    }

    // Start only after the running view has been authorized and rendered. An
    // attachment can change later without a corresponding "connected" callback.
    private func checkSharedNetwork(_ protection: RuntimeGuard, previous: String?) {
        guard watchdog === protection, case .running = state, machine.state == .running,
              !discardRequired, incident == nil, phone.isValid,
              let network = machine.networkDevices.first else { return }
        let issue: String?
        switch networkStatus.checkRunning(attached: network.attachment != nil, canActivate: phone.canActivate) {
        case .clear: issue = nil
        case .offline(let reason): issue = reason
        case .retryNAT:
            guard protection.isActive else { return }
            // A proof can become due during the guard check. Skip the attach
            // in that case but keep observing the existing device.
            if phone.canActivate {
                network.attachment = VZNATNetworkDeviceAttachment()
                guard protection.isActive, phone.isValid else {
                    network.attachment = nil
                    return phone.revoke()
                }
            }
            issue = nil
        }
        if issue != previous { DispatchQueue.main.async { self.networkChanged(issue) } }
        gate.asyncAfter(deadline: .now() + 1) { [weak self, weak protection] in
            guard let protection else { return }
            self?.checkSharedNetwork(protection, previous: issue)
        }
    }

    func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: Error) {
        didStop(error)
    }
}

import CryptoKit
import Foundation
import Network
import Security

typealias AuthorizationLoss = (String, ContinuousClock.Instant, ContinuousClock.Instant) -> Void

protocol RuntimeAuthorization: AnyObject {
    var queue: DispatchQueue { get }
    var isValid: Bool { get }
    var canActivate: Bool { get }
    func whenVerified(_ action: @escaping () -> Void)
    func arm(onLoss: @escaping AuthorizationLoss) -> Bool
    func revoke()
    func reset()
    func finishVerifiedWorkspace()
}

extension RuntimeAuthorization {
    func finishVerifiedWorkspace() { reset() }
}

final class PhoneAuthorization: RuntimeAuthorization, @unchecked Sendable {
    static let period = PhoneTiming.period
    static let responseLimit = PhoneTiming.responseLimit
    let queue = DispatchQueue(label: "lab.phone", qos: .userInteractive)
    private var session: PhoneSession?
    // Survives reset and close. A stale caller must never reach a new header,
    // even if both approvals have the same epoch and manifest.
    private var usedForBackup = false

    struct FileRequester {
        let connected: () -> Bool
        let cancelled: @MainActor () -> Void
    }

    static func groupedVerificationCode(_ raw: String) -> String? {
        guard raw.count == 8, raw.allSatisfy({ $0.isASCII && $0.isHexDigit }) else { return nil }
        let uppercase = raw.uppercased()
        return "\(uppercase.prefix(4)) \(uppercase.suffix(4))"
    }

    static func check(_ pin: PhonePin, enroll: Bool = false) -> Never {
        let phone = PhoneAuthorization()
        let scope = enroll ? PhoneProof.manualEnrollment : Data(SHA256.hash(data: Data("GrapheneAnchor/diagnostic".utf8)))
        phone.connect(pin: pin, workspace: scope, permission: enroll ? .pair : .diagnostic, prompt: { code in
            print(enroll ? "仅登记这台 Mac，不授权磁盘。请在 Android 核对 \(code) 并确认。" : "仅检查授权，不启动虚拟机。请在 Android 核对 \(code) 并确认。")
            fflush(stdout)
        }, approved: {
            if enroll {
                phone.queue.sync { phone.reset() }
                print("已登记 Mac。读写、预览和导出仍需单独批准。")
                exit(0)
            }
            print("首次验签通过，正在检查持续授权…")
            fflush(stdout)
            phone.queue.asyncAfter(deadline: .now() + 5.1) {
                guard phone.isValid, let count = phone.session?.verified, count >= 3 else {
                    fputs("未完成三轮连续验签。\n", stderr)
                    exit(1)
                }
                phone.reset()
                print("通过：已独立验证 \(count) 轮签名并关闭连接。")
                exit(0)
            }
        }, rejected: { reason in
            fputs("授权检查失败：\(reason)\n", stderr)
            exit(1)
        })
        withExtendedLifetime(phone) { dispatchMain() }
    }

    func connect(pin: PhonePin, workspace: Data, permission: PhonePermission = .diagnostic,
                 manifest: Data = Data(), requiring expected: UUID? = nil,
                 requester: FileRequester? = nil,
                 prompt: @escaping @MainActor (String) -> Void,
                 approved: @escaping @MainActor () -> Void, rejected: @escaping @MainActor (String) -> Void) {
        let epoch = PhonePower.shared.join(self, requiring: expected)
        queue.async { [self] in
            guard let epoch, PhonePower.shared.accepts(epoch), PhoneContinuationGroup.shared.allowsNewWork(in: epoch) else {
                DispatchQueue.main.async { rejected("主机状态已改变，请重新发起请求。") }
                return
            }
            let connection: PhoneSession
            do {
                connection = try associate {
                    try PhoneSession(queue: queue, pin: pin, workspace: workspace, permission: permission,
                                     identity: MacIdentity.load(pin: pin), epoch: epoch, manifest: manifest,
                                     prompt: prompt, approved: approved)
                }
            } catch {
                DispatchQueue.main.async { rejected(error.localizedDescription) }
                return
            }
            connection.requester = requester
            connection.onLoss = { reason, _, _ in DispatchQueue.main.async { rejected(reason) } }
            connection.start()
        }
    }

    private func associate(_ create: () throws -> PhoneSession) throws -> PhoneSession {
        dispatchPrecondition(condition: .onQueue(queue))
        guard session == nil else { throw LabError("上次授权尚未结束。") }
        guard !usedForBackup else { throw PhoneError.order }
        let connection = try create()
        usedForBackup = connection.permission.isBackup
        session = connection
        connection.onClose = { [weak self] in self?.session = nil }
        return connection
    }

    private func backupSession(_ request: PhoneBackupManifest, epoch: UUID) throws -> PhoneSession {
        guard let session, session.epoch == epoch, session.matchesBackup(request) else { throw PhoneError.order }
        return session
    }

    func takeBackupMetadata(_ request: PhoneBackupManifest, epoch: UUID) throws -> Data {
        try Task.checkCancellation()
        return try queue.sync { try backupSession(request, epoch: epoch).takeBackupMetadata() }
    }

    func requireBackup(_ request: PhoneBackupManifest, epoch: UUID) throws {
        try Task.checkCancellation()
        try queue.sync {
            _ = try backupSession(request, epoch: epoch)
            try Task.checkCancellation()
        }
    }

    // The caller stages and checks the entire archive outside the power lock.
    func publishBackup(_ request: PhoneBackupManifest, epoch: UUID, _ commit: () throws -> Void) throws {
        try Task.checkCancellation()
        try queue.sync { try backupSession(request, epoch: epoch).publishBackup(commit) }
    }

    func diskLink(for volume: Data) throws -> PhoneBlockLink {
        try queue.sync {
            guard isValid, let session, session.allowsNewWork,
                  let link = session.diskLink, link.volume == volume else { throw PhoneError.order }
            try link.check()
            if session.permission.permitsContinuation { try session.establish() }
            return link
        }
    }

    // ID of the live, independently approved disk session. Never reusable
    // across boot, recovery, a different volume, or a pairing change.
    func runningHeaderHash(volume: Data, epoch: UUID) throws -> Data {
        try queue.sync {
            guard let session, session.epoch == epoch, session.valid, session.allowsNewWork,
                  session.permission.isOpeningDisk, session.diskLink?.volume == volume,
                  let hash = session.headerHash else { throw PhoneError.order }
            return hash
        }
    }

    func permitsOperation(_ permission: PhonePermission, digest: Data, epoch: UUID) -> Bool {
        queue.sync {
            guard let session, permission.isWorkspaceOperation, session.permission == permission,
                  session.epoch == epoch, session.valid, session.allowsNewWork else { return false }
            return session.scope == digest
        }
    }

    // Serialize only the final local publish with both operation denial and
    // epoch revocation. Bulk reads, writes, and fsync stay outside these locks.
    func publishExport(_ digest: Data, epoch: UUID, _ commit: () throws -> Void) throws {
        try queue.sync {
            guard let session, session.permission == .exportFromGuest,
                  session.epoch == epoch, session.scope == digest, session.valid, session.allowsNewWork else {
                throw PhoneError.order
            }
            try session.publishExport(commit)
        }
    }

    var isValid: Bool {
        dispatchPrecondition(condition: .onQueue(queue))
        return session?.valid == true
    }

    // Read the current proof state without synchronously waiting on the VM queue from SwiftUI.
    func verificationStatus() async -> PhoneVerificationStatus? {
        await withCheckedContinuation { reply in
            queue.async { [self] in
                reply.resume(returning: session?.valid == true ? session?.displayStatus : nil)
            }
        }
    }

    var canActivate: Bool {
        dispatchPrecondition(condition: .onQueue(queue))
        return session?.canActivate == true
    }

    func arm(onLoss: @escaping AuthorizationLoss) -> Bool {
        guard isValid, let session, session.allowsNewWork, session.permission.isOpeningDisk else { return false }
        session.onLoss = onLoss
        return true
    }

    func whenVerified(_ action: @escaping () -> Void) {
        guard isValid, let session, session.allowsNewWork else { return revoke() }
        if session.canActivate { action() }
        else { session.afterProof.append(action) }
    }

    func revoke() {
        dispatchPrecondition(condition: .onQueue(queue))
        session?.reject("已撤销授权")
    }

    func revoke(ifConnectedDuring epoch: UUID) {
        dispatchPrecondition(condition: .onQueue(queue))
        if session?.epoch == epoch { revoke() }
    }

    func reset() {
        dispatchPrecondition(condition: .onQueue(queue))
        if session?.pendingProtectedApproval == true { return revoke() }
        session?.close()
    }

    // Only after the guest stopped normally and the disk confirmed persistence.
    // A limited background grant is bound to the entire original group.
    func finishVerifiedWorkspace() {
        dispatchPrecondition(condition: .onQueue(queue))
        guard let session, session.permission.isOpeningDisk, session.valid, session.allowsNewWork else {
            return reset()
        }
        session.close(verifiedShutdown: true)
    }

    func monitorBinding(_ store: MachineStore) throws {
        try queue.sync {
            guard isValid, let session, session.allowsNewWork, session.permission == .presence else { throw PhoneError.order }
            try session.establish()
            session.bindingStore = store
            session.prepareMacInfo()
        }
    }

    func libraryReady(epoch: UUID) throws {
        try queue.sync {
            guard let session, session.epoch == epoch, session.permission == .presence,
                  session.bindingStore != nil else { throw PhoneError.order }
            try session.prepareContinuation()
        }
    }

    // The data channel can be live for seconds before VZ finishes restoring.
    // Only the running workspace, or an installer that has started, can opt in.
    func workspaceRunning(volume: Data, epoch: UUID) throws {
        try queue.sync {
            guard let session, session.epoch == epoch, session.permission.isOpeningDisk,
                  session.diskLink?.volume == volume else { throw PhoneError.order }
            try session.prepareContinuation()
        }
    }

    func installationStarted(on link: PhoneBlockLink) {
        queue.async { [self] in
            guard let session, session.diskLink === link, session.permission.isCreatingDisk else { return }
            do { try session.prepareContinuation() }
            catch { session.reject(error.localizedDescription) }
        }
    }
}

private final class PhoneSession {
    private enum Stage { case preparing, connecting, approval, response, checking, idle, closed }
    private enum Readiness { case pending, established, queued(Data), awaitingProof, confirmed }
    private let queue: DispatchQueue
    private let pin: PhonePin
    private let identity: MacIdentity
    private let peer: PhoneContinuationGroup.Binding
    let epoch: UUID
    private let manifest: Data
    private let workspace: Data
    let permission: PhonePermission
    private(set) var diskLink: PhoneBlockLink?
    var afterProof: [() -> Void] = []
    private let connection: NWConnection
    private let timer: DispatchSourceTimer
    private let prompt: @MainActor (String) -> Void
    private var approved: (@MainActor () -> Void)?
    var onLoss: AuthorizationLoss?
    var onClose: (() -> Void)?
    var requester: PhoneAuthorization.FileRequester?
    var bindingStore: MachineStore?
    private var proof: PhoneProof?
    private var crypto: PhoneCryptoClient?
    private var ticket: Data?
    private(set) var verified = 0
    private(set) var displayStatus: PhoneVerificationStatus?
    private var approvalPending = false
    private var backupDelivered = false
    private var stage = Stage.preparing
    private var next = ContinuousClock.now
    private var deadline = ContinuousClock.now
    private var lastVerifiedStart: ContinuousClock.Instant?
    private var macInfo: Data?
    private var readiness = Readiness.pending
    var headerHash: Data? { proof.map { Data(SHA256.hash(data: $0.header)) } }
    var scope: Data { workspace }
    var pendingProtectedApproval: Bool { permission.locksOnDenial && approved != nil && proof != nil }

    func matchesBackup(_ request: PhoneBackupManifest) -> Bool {
        permission.isBackup && permission == request.permission && workspace == request.digest &&
            manifest == request.bytes && verified > 0 && valid && allowsNewWork
    }

    func takeBackupMetadata() throws -> Data {
        var result: Data?
        try PhonePower.shared.publish(epoch, until: deadline) {
            result = try proof?.takeBackupMetadata()
        }
        guard let result else { throw PhoneError.order }
        backupDelivered = true
        return result
    }

    func publishBackup(_ commit: () throws -> Void) throws {
        guard backupDelivered else { throw PhoneError.order }
        try PhonePower.shared.publish(epoch, until: deadline) {
            // A throwing rename may already have changed the destination.
            backupDelivered = false
            try commit()
        }
    }

    func publishExport(_ commit: () throws -> Void) throws {
        try PhonePower.shared.publish(epoch, until: deadline, commit)
    }

    init(queue: DispatchQueue, pin: PhonePin, workspace: Data, permission: PhonePermission,
         identity: MacIdentity, epoch: UUID, manifest: Data,
         prompt: @escaping @MainActor (String) -> Void,
         approved: @escaping @MainActor () -> Void) throws {
        self.queue = queue
        self.pin = pin
        self.identity = identity
        peer = PhoneContinuationGroup.Binding(epoch: epoch, phone: pin.fingerprint, mac: identity.publicKey)
        self.epoch = epoch
        self.manifest = manifest
        self.workspace = workspace
        self.permission = permission
        self.prompt = prompt
        self.approved = approved
        timer = DispatchSource.makeTimerSource(flags: .strict, queue: queue)
        connection = try PhoneTLS.connection(pin: pin, port: 39443, queue: queue)
    }

    var valid: Bool {
        PhonePower.shared.accepts(epoch) && (stage == .idle || stage == .response || stage == .checking) && approved == nil && ContinuousClock.now < deadline &&
            (!permission.needsData || diskLink?.live == true)
    }

    var allowsNewWork: Bool {
        guard proof?.continuationDeadline == nil else { return false }
        if permission.isBackup {
            return PhoneContinuationGroup.shared.allowsBackup(peer, header: proof?.header, permission: permission)
        }
        return PhoneContinuationGroup.shared.allowsNewWork(in: epoch)
    }

    var canActivate: Bool {
        valid && allowsNewWork && stage == .idle && ContinuousClock.now < next
    }

    func establish() throws {
        guard let proof, verified > 0 else { throw PhoneError.order }
        try PhoneContinuationGroup.shared.establish(peer, header: proof.header)
        if case .pending = readiness { readiness = .established }
    }

    func prepareContinuation() throws {
        guard case .established = readiness, valid, allowsNewWork, afterProof.isEmpty,
              permission.permitsContinuation, let headerHash else { throw PhoneError.order }
        let body = Data("RDY1".utf8) + headerHash
        let signature = try identity.sign(body)
        guard (8...72).contains(signature.count), valid else { throw PhoneError.binding }
        readiness = .queued(body + Data([UInt8(signature.count)]) + signature)
    }

    private func envelope(_ request: Data) throws -> Data {
        var prefix = Data()
        if let macInfo, allowsNewWork {
            guard permission == .presence, verified > 0, bindingStore != nil else { throw PhoneError.order }
            self.macInfo = nil
            prefix = macInfo
        }
        if case .queued(let receipt) = readiness {
            guard verified > 0, valid, allowsNewWork else { throw PhoneError.order }
            prefix.append(receipt)
            readiness = .awaitingProof
        }
        return prefix.isEmpty ? request : prefix + request
    }

    func start() {
        deadline = .now + .seconds(12)
        timer.setEventHandler { [weak self] in self?.tick() }
        schedule()
        timer.activate()
        guard permission.isLocalDisk else { return connectControl() }
        let callback = queue
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            do {
                let service = try PhoneCryptoClient { [weak self] in
                    callback.async { [weak self] in self?.reject("独立加解密服务已断开，必须重新授权。") }
                }
                callback.async { [weak self] in
                    guard let self, stage == .preparing else { return service.invalidate() }
                    prepareTicket(service)
                }
            } catch {
                callback.async { [weak self] in self?.reject(error.localizedDescription) }
            }
        }
    }

    private func prepareTicket(_ service: PhoneCryptoClient) {
        crypto = service
        do {
            try service.requestTicket { [weak self] id in
                self?.queue.async { [weak self] in
                    guard let self, stage == .preparing else { return }
                    guard let id, id.count == 32 else { return reject(PhoneError.binding.rawValue) }
                    ticket = id
                    connectControl()
                }
            }
        } catch { reject(error.localizedDescription) }
    }

    private func connectControl() {
        guard stage == .preparing, ContinuousClock.now < deadline, PhonePower.shared.accepts(epoch), allowsNewWork,
              permission.isLocalDisk == (ticket != nil) else { return reject(PhoneError.order.rawValue) }
        stage = .connecting
        // Initial radio pairing can require a system confirmation. No disk
        // authorization exists yet. Established proof deadlines do not change.
        let pairing = pin.isBluetooth && (permission == .pair || permission == .presence)
        deadline = .now + .seconds(pairing ? 30 : 5)
        schedule()
        connection.stateUpdateHandler = { [weak self] state in
            guard let self, stage != .closed else { return }
            switch state {
            case .ready: handshakeComplete()
            case .failed, .cancelled, .waiting: reject("手机连接已断开或身份验证失败。请检查 Android 测试端。")
            default: break
            }
        }
        connection.start(queue: queue)
    }

    private func handshakeComplete() {
        guard PhonePower.shared.accepts(epoch), allowsNewWork, stage == .connecting, ContinuousClock.now < deadline else { return reject(PhoneError.binding.rawValue) }
        do {
            let request = try PhoneProof(pin: pin, workspace: workspace, binding: PhoneTLS.binding(connection, bluetooth: pin.isBluetooth),
                                         permission: permission, identity: identity, manifest: manifest, sessionID: ticket)
            ticket = nil
            guard PhonePower.shared.accepts(epoch), allowsNewWork, ContinuousClock.now < deadline else { throw PhoneError.order }
            guard let displayCode = PhoneAuthorization.groupedVerificationCode(request.code) else {
                return reject("核对码无效，已取消请求。")
            }
            guard try requesterStillWaiting() else { return }
            try PhoneContinuationGroup.shared.admit(peer, header: request.header, permission: permission)
            proof = request
            stage = .approval
            deadline = .now + .seconds(permission == .presence ? 5 : 60)
            schedule()
            send(request.hello)
            DispatchQueue.main.async { [prompt] in prompt(displayCode) }
            receive()
        } catch { reject(error.localizedDescription) }
    }

    // Check again after TLS and signing, before sending anything to approve.
    // After submission all denial, timeout and disconnect rules still apply.
    private func requesterStillWaiting() throws -> Bool {
        guard let requester else { return true }
        guard stage == .connecting, proof == nil, permission == .importToGuest || permission == .exportFromGuest
        else { throw PhoneError.order }
        if requester.connected() { return true }
        close()
        DispatchQueue.main.async { requester.cancelled() }
        return false
    }

    private func schedule() {
        var wake = stage == .idle ? min(next, deadline) : deadline
        if stage == .approval, requester != nil {
            wake = min(wake, ContinuousClock.now + .milliseconds(250))
        }
        timer.schedule(deadline: .now() + max(0, (wake - .now) / .seconds(1)))
    }

    private func tick() {
        guard stage != .closed else { return }
        guard PhonePower.shared.accepts(epoch) else { return reject("主机授权已失效") }
        let now = ContinuousClock.now
        if stage == .preparing && now >= deadline { return reject("独立加解密服务启动超时。请重新发起请求。") }
        guard now < deadline else { return reject(stage == .approval ? "手机审批超时" : "手机验证超时") }
        if stage == .approval, requester?.connected() == false {
            return reject("文件请求已中断，工作区已锁定。")
        }
        if stage == .idle, now >= next { challenge() }
        else { schedule() }
    }

    func prepareMacInfo() {
        guard !pin.isSimulator, permission == .presence, verified > 0, valid else { return }
        let callback = queue
        DispatchQueue.global(qos: .utility).async { [weak self] in
            let fields = MacInfoCollector.collect()
            guard let frame = try? MacInfoFrame.encode(fields) else { return }
            callback.async { [weak self] in
                guard let self, valid, bindingStore != nil else { return }
                macInfo = frame
            }
        }
    }

    private func challenge() {
        do {
            if let bindingStore, try bindingStore.phonePinData() != pin.stored { throw PhoneError.pairing }
            guard let request = try proof?.issue(at: next), let proof else { throw PhoneError.order }
            stage = .response
            deadline = proof.responseDeadline(for: next)
            next += PhoneAuthorization.period
            guard ContinuousClock.now < deadline else { return reject("手机验证超时") }
            schedule()
            send(try envelope(request))
        } catch { reject(error.localizedDescription) }
    }

    private func send(_ data: Data) {
        connection.send(content: data, completion: .contentProcessed { [weak self] error in
            if error != nil { self?.reject("无法发送验证请求") }
        })
    }

    private func receive() {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 512) { [weak self] data, _, ended, error in
            guard let self, stage != .closed else { return }
            guard !ended, error == nil, let data, !data.isEmpty else {
                return reject("手机已拒绝、撤销或断开连接")
            }
            guard ContinuousClock.now < deadline else { return reject("手机验证超时") }
            do {
                try process(data)
                if stage != .closed { receive() }
            } catch { reject(error.localizedDescription) }
        }
    }

    private func process(_ data: Data) throws {
        guard PhonePower.shared.accepts(epoch) else { throw PhoneError.order }
        switch stage {
        case .approval:
            guard allowsNewWork else { throw PhoneError.order }
            if permission.isBackup {
                guard let complete = try proof?.receiveBackup(data) else { throw PhoneError.order }
                guard complete else { return }
                guard ContinuousClock.now < deadline else { throw PhoneError.order }
            } else if data != Data([1]) { throw PhoneError.order }
            next = .now
            challenge()
        case .response:
            guard let complete = try proof?.receive(data) else { throw PhoneError.order }
            guard complete else { return }
            guard let proof, ContinuousClock.now < deadline else { throw PhoneError.order }
            let continuing = proof.continuationDeadline != nil
            if continuing {
                guard case .confirmed = readiness, verified > 0, valid, afterProof.isEmpty else { throw PhoneError.order }
            }
            if permission.isLocalDisk, let link = diskLink {
                let round = verified
                let limit = proof.responseDeadline(for: next)
                deadline = min(deadline, limit, ContinuousClock.now + .milliseconds(300))
                stage = .checking
                schedule()
                if continuing {
                    try PhoneContinuationGroup.shared.update(peer, header: proof.header, continuing: true)
                }
                try link.verifyRenewal(until: deadline, proof: proof) { [weak self, weak link] accepted in
                    guard let self, let link else { return }
                    self.queue.async { [weak self] in
                        guard let self, stage != .closed else { return }
                        guard stage == .checking, verified == round, diskLink === link, accepted,
                              ContinuousClock.now < deadline, PhonePower.shared.accepts(epoch) else {
                            return reject("独立验签超时或授权已失效。")
                        }
                        do {
                            try link.confirmRenewal(until: limit)
                            try finishVerification(proof)
                        } catch { reject(error.localizedDescription) }
                    }
                }
                return
            }
            try finishVerification(proof)
        default: throw PhoneError.order
        }
    }

    private func finishVerification(_ proof: PhoneProof) throws {
        let continuing = proof.continuationDeadline != nil
        if continuing && !afterProof.isEmpty { throw PhoneError.order }
        try PhoneContinuationGroup.shared.update(peer, header: proof.header, continuing: continuing)
        guard ContinuousClock.now < deadline,
              allowsNewWork || (permission.permitsContinuation && valid && afterProof.isEmpty) else {
            throw PhoneError.order
        }
        verified += 1
        if case .awaitingProof = readiness { readiness = .confirmed }
        let scheduled = next - PhoneAuthorization.period
        lastVerifiedStart = scheduled
        stage = .idle
        deadline = proof.responseDeadline(for: next)
        guard ContinuousClock.now < deadline else { throw PhoneError.order }
        if permission == .presence {
            guard PhonePower.shared.bindPresence(epoch, until: deadline) else { throw PhoneError.order }
            if !continuing {
                PhoneContinuationGroup.shared.recordNormalPresence(header: proof.header, scheduled: scheduled)
            }
        }
        if permission.permitsContinuation {
            displayStatus = PhoneVerificationStatus(validUntil: deadline, deadline: proof.continuationDeadline,
                                                    revision: proof.latestRevision, previous: displayStatus)
        }
        schedule()
        if continuing {
            if !permission.isLocalDisk { diskLink?.renew(until: deadline) }
            guard valid else { throw PhoneError.order }
            return
        }
        if permission.needsData, diskLink == nil {
            guard allowsNewWork else { throw PhoneError.order }
            let link = try PhoneBlockLink(pin: pin, volume: workspace, identity: identity, permission: permission, epoch: epoch, deadline: deadline) { [weak self] in
                self?.queue.async { [weak self] in self?.reject("手机磁盘通道已失效") }
            }
            diskLink = link
            link.start(header: proof.header, signedRound: proof.signedRound, scheduled: scheduled, service: crypto) { [weak self] in
                self?.queue.async { [weak self] in self?.completeApproval() }
            }
            let remaining = max(0, (link.connectionDeadline - .now) / .seconds(1))
            queue.asyncAfter(deadline: .now() + remaining) { [weak self] in
                if let self, approved != nil { reject("手机磁盘通道连接超时") }
            }
        } else {
            if !permission.isLocalDisk { diskLink?.renew(until: deadline) }
            completeApproval()
            if canActivate {
                let waiting = afterProof
                afterProof.removeAll()
                for action in waiting { action() }
            }
        }
    }

    private var canApprove: Bool {
        guard PhonePower.shared.accepts(epoch), allowsNewWork, stage == .idle,
              ContinuousClock.now < min(next, deadline) else { return false }
        guard permission.needsData else { return true }
        guard let diskLink else { return false }
        return diskLink.live && ContinuousClock.now < diskLink.connectionDeadline
    }

    private func completeApproval() {
        guard approved != nil, !approvalPending, canApprove else { return }
        approvalPending = true
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            let action = queue.sync { () -> (@MainActor () -> Void)? in
                guard self.canApprove, self.requester?.connected() != false else {
                    self.reject(PhoneError.order.rawValue)
                    return nil
                }
                defer {
                    self.approved = nil
                    self.requester = nil
                }
                return self.approved
            }
            action?()
        }
    }

    func reject(_ reason: String) {
        guard stage != .closed else { return }
        // Fail the epoch on the authorization queue, even if the UI is busy
        // displaying a file picker or an accessory prompt.
        if permission.locksOnDenial { PhonePower.shared.revoke(ifCurrent: epoch) }
        let now = ContinuousClock.now
        let notify = onLoss
        close()
        if now >= deadline, let lastVerifiedStart {
            notify?("\(reason)（从上次有效挑战发起计）", lastVerifiedStart, now)
        } else {
            notify?(reason, now, now)
        }
    }

    func close(verifiedShutdown: Bool = false) {
        guard stage != .closed else { return }
        stage = .closed
        if permission == .presence && verified > 0 { PhonePower.shared.revoke(ifCurrent: epoch) }
        let independent = proof.map { PhoneContinuationGroup.shared.remove(peer, header: $0.header) } == true
        afterProof.removeAll()
        if verifiedShutdown && independent { diskLink?.finishVerifiedWorkspace() }
        else { diskLink?.close() }
        diskLink = nil
        crypto?.invalidate()
        crypto = nil
        proof = nil
        requester = nil
        macInfo = nil
        readiness = .pending
        approved = nil
        onLoss = nil
        timer.cancel()
        connection.stateUpdateHandler = nil
        connection.cancel()
        onClose?()
        onClose = nil
    }
}

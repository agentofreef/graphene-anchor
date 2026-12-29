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
}

final class PhoneAuthorization: RuntimeAuthorization, @unchecked Sendable {
    static let period = Duration.seconds(2)
    static let responseLimit = Duration.seconds(1)
    let queue = DispatchQueue(label: "lab.phone", qos: .userInteractive)
    private var session: PhoneSession?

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
                 prompt: @escaping @MainActor (String) -> Void,
                 approved: @escaping @MainActor () -> Void, rejected: @escaping @MainActor (String) -> Void) {
        let epoch = PhonePower.shared.join(self, requiring: expected)
        queue.async { [self] in
            guard let epoch, PhonePower.shared.accepts(epoch), PhoneContinuationGroup.shared.allowsNewWork(in: epoch) else {
                DispatchQueue.main.async { rejected("主机状态已改变，请重新发起请求。") }
                return
            }
            guard session == nil else {
                DispatchQueue.main.async { rejected("上次授权尚未结束。") }
                return
            }
            let identity: MacIdentity
            do { identity = try MacIdentity.load(pin: pin) }
            catch {
                DispatchQueue.main.async { rejected(error.localizedDescription) }
                return
            }
            let connection = PhoneSession(queue: queue, pin: pin, workspace: workspace, permission: permission,
                                          identity: identity, epoch: epoch, manifest: manifest, prompt: prompt, approved: approved)
            session = connection
            connection.onLoss = { reason, _, _ in DispatchQueue.main.async { rejected(reason) } }
            connection.onClose = { [weak self] in self?.session = nil }
            connection.start()
        }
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

    var isValid: Bool {
        dispatchPrecondition(condition: .onQueue(queue))
        return session?.valid == true
    }

    var canActivate: Bool {
        dispatchPrecondition(condition: .onQueue(queue))
        return session?.canActivate == true
    }

    func arm(onLoss: @escaping AuthorizationLoss) -> Bool {
        guard isValid, let session, session.allowsNewWork, session.permission == .openVolume else { return false }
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
        session?.close()
    }

    func monitorBinding(_ store: MachineStore) throws {
        try queue.sync {
            guard isValid, let session, session.allowsNewWork, session.permission == .presence else { throw PhoneError.order }
            try session.establish()
            session.bindingStore = store
            session.prepareMacInfo()
        }
    }
}

enum PhoneTLS {
    static func connection(pin: PhonePin, port: NWEndpoint.Port, queue: DispatchQueue) -> NWConnection {
        let tls = NWProtocolTLS.Options()
        let options = tls.securityProtocolOptions
        sec_protocol_options_set_min_tls_protocol_version(options, .TLSv13)
        sec_protocol_options_set_max_tls_protocol_version(options, .TLSv13)
        sec_protocol_options_set_tls_resumption_enabled(options, false)
        sec_protocol_options_set_tls_tickets_enabled(options, false)
        sec_protocol_options_set_verify_block(options, { _, peer, complete in
            let trust = sec_trust_copy_ref(peer).takeRetainedValue()
            guard let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
                  let leaf = chain.first else { return complete(false) }
            complete(pin.matchesCertificate(SecCertificateCopyData(leaf) as Data))
        }, queue)
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        return NWConnection(host: pin.host, port: port, using: NWParameters(tls: tls, tcp: tcp))
    }

    static func binding(_ connection: NWConnection) throws -> Data {
        let label = "EXPORTER-Channel-Binding"
        guard let tls = connection.metadata(definition: NWProtocolTLS.definition) as? NWProtocolTLS.Metadata,
              let binding = sec_protocol_metadata_create_secret(tls.securityProtocolMetadata, label.utf8.count, label, 32)
        else { throw PhoneError.binding }
        return Data(binding as DispatchData)
    }
}

private final class PhoneSession {
    private enum Stage { case connecting, approval, response, idle, closed }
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
    var bindingStore: MachineStore?
    private var proof: PhoneProof?
    private(set) var verified = 0
    private var approvalPending = false
    private var stage = Stage.connecting
    private var next = ContinuousClock.now
    private var deadline = ContinuousClock.now
    private var lastVerifiedStart: ContinuousClock.Instant?
    private var macInfo: Data?

    init(queue: DispatchQueue, pin: PhonePin, workspace: Data, permission: PhonePermission,
         identity: MacIdentity, epoch: UUID, manifest: Data,
         prompt: @escaping @MainActor (String) -> Void,
         approved: @escaping @MainActor () -> Void) {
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
        connection = PhoneTLS.connection(pin: pin, port: 39443, queue: queue)
    }

    var valid: Bool {
        PhonePower.shared.accepts(epoch) && (stage == .idle || stage == .response) && approved == nil && ContinuousClock.now < deadline &&
            (!permission.needsData || diskLink?.live == true)
    }

    var allowsNewWork: Bool {
        proof?.continuationDeadline == nil && PhoneContinuationGroup.shared.allowsNewWork(in: epoch)
    }

    var canActivate: Bool {
        valid && allowsNewWork && stage == .idle && ContinuousClock.now < next
    }

    func establish() throws {
        guard let proof, verified > 0 else { throw PhoneError.order }
        try PhoneContinuationGroup.shared.establish(peer, header: proof.header)
    }

    func start() {
        deadline = .now + .seconds(5)
        timer.setEventHandler { [weak self] in self?.tick() }
        schedule()
        timer.activate()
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
            let request = try PhoneProof(pin: pin, workspace: workspace, binding: PhoneTLS.binding(connection),
                                         permission: permission, identity: identity, manifest: manifest)
            guard let displayCode = PhoneAuthorization.groupedVerificationCode(request.code) else {
                return reject("核对码无效，已取消请求。")
            }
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

    private func schedule() {
        let wake = stage == .idle ? min(next, deadline) : deadline
        timer.schedule(deadline: .now() + max(0, (wake - .now) / .seconds(1)))
    }

    private func tick() {
        guard stage != .closed else { return }
        guard PhonePower.shared.accepts(epoch) else { return reject("主机授权已失效") }
        let now = ContinuousClock.now
        guard now < deadline else { return reject(stage == .approval ? "手机审批超时" : "手机验证超时") }
        if stage == .idle, now >= next { challenge() }
        else { schedule() }
    }

    func prepareMacInfo() {
        guard !pin.isSimulator, permission == .presence, verified > 0, valid else { return }
        let local: String?
        if case let .hostPort(.ipv4(address), _) = connection.currentPath?.localEndpoint {
            local = address.rawValue.map(String.init).joined(separator: ".")
        } else {
            local = nil
        }
        let callback = queue
        DispatchQueue.global(qos: .utility).async { [weak self] in
            var fields = MacInfoCollector.collect()
            if let local {
                fields["ip"] = local
                fields["mac"] = MacInfoCollector.macAddress(for: local)
            }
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
            if let macInfo, allowsNewWork {
                guard permission == .presence, verified > 0, bindingStore != nil else { throw PhoneError.order }
                self.macInfo = nil
                send(macInfo + request)
            } else { send(request) }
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
            guard allowsNewWork, data == Data([1]) else { throw PhoneError.order }
            next = .now
            challenge()
        case .response:
            guard let complete = try proof?.receive(data) else { throw PhoneError.order }
            guard complete else { return }
            guard let proof, ContinuousClock.now < deadline else { throw PhoneError.order }
            let continuing = proof.continuationDeadline != nil
            if continuing {
                guard verified > 0, valid, afterProof.isEmpty else { throw PhoneError.order }
            }
            try PhoneContinuationGroup.shared.update(peer, header: proof.header, continuing: continuing)
            guard ContinuousClock.now < deadline,
                  allowsNewWork || (permission.permitsContinuation && valid && afterProof.isEmpty) else {
                throw PhoneError.order
            }
            verified += 1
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
            schedule()
            if continuing {
                diskLink?.renew(until: deadline)
                guard valid else { throw PhoneError.order }
                return
            }
            if permission.needsData, diskLink == nil {
                guard allowsNewWork else { throw PhoneError.order }
                let link = PhoneBlockLink(pin: pin, volume: workspace, identity: identity, permission: permission, epoch: epoch, deadline: deadline) { [weak self] in
                    self?.queue.async { [weak self] in self?.reject("手机磁盘通道已失效") }
                }
                diskLink = link
                link.start(header: proof.header) { [weak self] in
                    self?.queue.async { [weak self] in self?.completeApproval() }
                }
                queue.asyncAfter(deadline: .now() + 5) { [weak self] in
                    if let self, approved != nil { reject("手机磁盘通道连接超时") }
                }
            } else {
                diskLink?.renew(until: deadline)
                completeApproval()
                if canActivate {
                    let waiting = afterProof
                    afterProof.removeAll()
                    for action in waiting { action() }
                }
            }
        default: throw PhoneError.order
        }
    }

    private var canApprove: Bool {
        PhonePower.shared.accepts(epoch) && allowsNewWork && stage == .idle &&
            ContinuousClock.now < min(next, deadline) && (!permission.needsData || diskLink?.live == true)
    }

    private func completeApproval() {
        guard approved != nil, !approvalPending, canApprove else { return }
        approvalPending = true
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            let action = queue.sync { () -> (@MainActor () -> Void)? in
                guard self.canApprove else {
                    self.reject(PhoneError.order.rawValue)
                    return nil
                }
                defer { self.approved = nil }
                return self.approved
            }
            action?()
        }
    }

    func reject(_ reason: String) {
        guard stage != .closed else { return }
        let now = ContinuousClock.now
        let notify = onLoss
        close()
        if now >= deadline, let lastVerifiedStart {
            notify?("\(reason)（从上次有效挑战发起计）", lastVerifiedStart, now)
        } else {
            notify?(reason, now, now)
        }
    }

    func close() {
        guard stage != .closed else { return }
        stage = .closed
        if permission == .presence && verified > 0 { PhonePower.shared.revoke(ifCurrent: epoch) }
        if let proof { PhoneContinuationGroup.shared.remove(peer, header: proof.header) }
        afterProof.removeAll()
        diskLink?.close()
        diskLink = nil
        proof = nil
        macInfo = nil
        approved = nil
        onLoss = nil
        timer.cancel()
        connection.stateUpdateHandler = nil
        connection.cancel()
        onClose?()
        onClose = nil
    }
}

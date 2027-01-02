
// In-process XPC stand-in. Verify the actual signed frames, but never start a
// network connection, use a disk, or release the GAD3 callback automatically.
final class PhoneCryptoClient {
    private var channel: KeyChannel?
    private(set) var available = true
    private(set) var connected: (() -> Void)?
    var pending: ((Bool) -> Void)?

    init(lost: @escaping () -> Void) throws {}
    func requestTicket(_ completion: @escaping (Data?) -> Void) throws { fatalError() }
    func attach(_ descriptor: Int32) throws { fatalError() }
    func transfer(offset: UInt64, length: Int, patch: Data?) throws -> Data { fatalError() }
    func commit(finalize: Bool) throws { fatalError() }

    func start(pin: PhonePin, identity: MacIdentity, header: Data, frame: Data, scheduled: ContinuousClock.Instant,
               connected: @escaping () -> Void) throws {
        channel = try KeyChannel(pin: pin, clientKey: identity.publicKey, header: header, frame: frame,
                                 timestamp: CryptoPeer.timestamp(for: scheduled), lost: {})
        self.connected = connected
    }

    func renew(_ proof: Data, reply: @escaping (Bool) -> Void) throws {
        guard available, let channel, pending == nil else { throw PhoneError.order }
        try channel.renew(proof)
        guard (try? channel.check()) == nil else { throw LabError("未接通的 XPC 数据通道可用") }
        pending = reply
    }

    func invalidate() {
        available = false
        channel?.close()
    }
}

private extension PhoneSession {
    static func checkReadiness() throws {
        let queue = DispatchQueue(label: "test.readiness")
        let signer = P256.Signing.PrivateKey()
        let pin = try PhonePin(PhoneProof.randomBytes() + signer.publicKey.x963Representation)
        for early in [true, false] {
            PhonePower.shared.revoke(sleeping: false)
            guard let epoch = PhonePower.shared.currentEpoch else { throw PhoneError.order }
            let s = try PhoneSession(queue: queue, pin: pin, workspace: PhoneProof.randomBytes(),
                                     permission: .presence, identity: .temporary(), epoch: epoch,
                                     manifest: Data(), prompt: { _ in }, approved: { fatalError() })
            s.timer.activate()
            try queue.sync {
                defer { s.close() }
                let proof = try PhoneProof(pin: pin, workspace: s.workspace, binding: PhoneProof.randomBytes(),
                                          permission: .presence, identity: s.identity, manifest: Data())
                try PhoneContinuationGroup.shared.admit(s.peer, header: proof.header, permission: .presence)
                s.proof = proof
                s.approved = nil
                s.next = .now
                try s.answer(signer)
                guard (try? s.prepareContinuation()) == nil else { throw LabError("未建立就绪") }
                try s.establish()
                let sample = Data("GA03".utf8)
                guard try s.envelope(sample) == sample else { throw PhoneError.order }
                try s.prepareContinuation()
                guard (try? s.prepareContinuation()) == nil else { throw LabError("重复就绪") }
                let frame = try s.envelope(sample)
                let body = Data("RDY1".utf8) + Data(SHA256.hash(data: proof.header))
                let key = try P256.Signing.PublicKey(x963Representation: s.identity.publicKey)
                guard frame.starts(with: body), frame.suffix(4) == sample, frame.count == 41 + Int(frame[36]),
                      key.isValidSignature(try P256.Signing.ECDSASignature(derRepresentation: frame[37..<(frame.count - 4)]), for: body),
                      try s.envelope(sample) == sample else { throw PhoneError.proof }
                s.next = .now
                if early {
                    guard (try? s.answer(signer, background: true)) == nil else { throw LabError("就绪轮次接受了后台证明") }
                    return
                }
                try s.answer(signer)
                s.next = .now
                try s.answer(signer, background: true)
                guard s.valid, !s.allowsNewWork, !s.canActivate else { throw PhoneError.order }
                s.next = .now
                try s.answer(signer)
                guard s.valid, s.canActivate, try s.envelope(sample) == sample else { throw PhoneError.order }
            }
        }
        print("Readiness is session-bound and one-shot. Timed proof requires a completed normal round.")
    }

    static func checkApprovalLoss() throws {
        let queue = DispatchQueue(label: "test.approval")
        let pin = try PhonePin(PhoneProof.randomBytes() + P256.Signing.PrivateKey().publicKey.x963Representation)
        let body = Data([0x47, 0x41, 0x58, 0x31])
        let resource = Data(SHA256.hash(data: body))
        for op in [PhonePermission.importToGuest, .exportFromGuest, .attachUSB, .shareFolder, .protectFile, .exportFiles] {
            var events = ["denied", "expired", "completed", "stale"]
            if op == .importToGuest || op == .exportFromGuest { events += ["beforeSubmission", "duringApproval"] }
            for event in events {
                PhonePower.shared.revoke(sleeping: false)
                guard let epoch = PhonePower.shared.currentEpoch else { throw PhoneError.order }
                let s = try PhoneSession(queue: queue, pin: pin, workspace: resource, permission: op,
                                         identity: .temporary(), epoch: epoch, manifest: body, prompt: { _ in },
                                         approved: { fatalError("unverified approval") })
                s.timer.activate()
                try queue.sync {
                    if event == "beforeSubmission" {
                        s.stage = .connecting
                        s.requester = PhoneAuthorization.FileRequester(connected: { false }, cancelled: {})
                        guard try !s.requesterStillWaiting(), s.stage == .closed, s.proof == nil,
                              PhonePower.shared.accepts(epoch) else { throw PhoneError.order }
                        return
                    }
                    var connected = true
                    if event == "duringApproval" {
                        s.stage = .connecting
                        s.requester = PhoneAuthorization.FileRequester(connected: { connected }, cancelled: {})
                        guard try s.requesterStillWaiting() else { throw PhoneError.order }
                    }
                    s.stage = .approval
                    s.proof = try PhoneProof(pin: pin, workspace: resource, binding: PhoneProof.randomBytes(),
                        permission: op, identity: s.identity, manifest: body)
                    switch event {
                    case "duringApproval":
                        connected = false
                        s.deadline = .now + .seconds(60)
                        s.tick()
                    case "expired":
                        s.deadline = .now - .milliseconds(1)
                        s.tick()
                    case "denied": s.reject("拒绝")
                    case "completed":
                        s.approved = nil
                        s.close()
                    default:
                        PhonePower.shared.revoke(ifCurrent: epoch)
                        let fresh = PhonePower.shared.currentEpoch
                        s.reject("迟到的拒绝")
                        guard fresh != nil, fresh == PhonePower.shared.currentEpoch else { throw PhoneError.order }
                    }
                    guard s.stage == .closed, PhonePower.shared.accepts(epoch) == (event == "completed")
                    else { throw PhoneError.order }
                }
            }
        }
        print("Protected requests lock on refusal or timeout, preserve successful completion and ignore retired epochs.")
    }

    enum Scenario: CaseIterable { case connect, timeout, lateReply, revoked, unavailable, denied, background, readWrite }

    static func exercise(_ scenario: Scenario) throws {
        let signer = P256.Signing.PrivateKey()
        let pin = try PhonePin(PhoneProof.randomBytes() + signer.publicKey.x963Representation)
        let queue = DispatchQueue(label: "test.authorization")
        PhonePower.shared.revoke(sleeping: false)
        let settings = try MachineSettings().newPhoneVolume(for: pin)
        guard let volume = settings.phoneVolumeID, let epoch = PhonePower.shared.currentEpoch else { throw PhoneError.order }
        let permission: PhonePermission
        switch scenario {
        case .connect: permission = .openLocal
        case .denied: permission = .createLocal
        case .readWrite: permission = .createSession
        default: permission = .openSession
        }
        let service = try PhoneCryptoClient(lost: {})
        let session = try PhoneSession(queue: queue, pin: pin, workspace: volume, permission: permission,
                                       identity: .temporary(), epoch: epoch, manifest: Data(), prompt: { _ in },
                                       approved: { fatalError("意外交付") })
        session.timer.activate()
        defer { queue.sync { session.close() } }
        try queue.sync {
            let proof = try PhoneProof(pin: pin, workspace: session.workspace, binding: PhoneProof.randomBytes(),
                                       permission: session.permission, identity: session.identity, manifest: Data())
            try PhoneContinuationGroup.shared.admit(session.peer, header: proof.header, permission: session.permission)
            session.proof = proof
            session.crypto = service
            session.next = .now
            try session.answer(signer)
        }
        guard let link = queue.sync(execute: { session.diskLink }) else { throw PhoneError.order }
        let rounds = scenario == .timeout ? 3 : 2
        for round in 2...rounds {
            let scheduled = queue.sync { session.next }
            Thread.sleep(forTimeInterval: max(0, (scheduled - .now) / .seconds(1)) + 0.01)
            try queue.sync {
                if scenario == .background {
                    guard (try? session.answer(signer, background: true)) == nil,
                          session.proof?.continuationDeadline != nil, session.stage == .response,
                          service.pending == nil else { throw LabError("未接通时接受了后台证明") }
                    return
                }
                try session.answer(signer)
                guard session.stage == .checking, session.verified == round - 1,
                      session.deadline <= .now + .milliseconds(300), let reply = service.pending else {
                    throw LabError("未等待本轮独立验签")
                }
                service.pending = nil
                switch scenario {
                case .lateReply: Thread.sleep(forTimeInterval: 0.32)
                case .revoked: PhonePower.shared.revoke(ifCurrent: epoch)
                case .unavailable: service.invalidate()
                default: break
                }
                reply(scenario != .denied)
            }
            // Drain the asynchronous reply before inspecting either deadline.
            try queue.sync {
                guard !session.valid, !session.canActivate, !session.canApprove, !session.approvalPending,
                      !link.live, (try? link.check()) == nil,
                      (try? link.deliver { fatalError("未认证就交付") }) == nil else {
                    throw LabError("未接通时启动或交付")
                }
                switch scenario {
                case .background:
                    guard session.verified == 1 else { throw PhoneError.order }
                case .lateReply, .revoked, .unavailable, .denied:
                    guard session.stage == .closed, session.verified == 1 else { throw LabError("失效后续签") }
                default:
                    guard session.stage == .idle, session.verified == round, session.diskLink === link,
                          session.deadline == scheduled + .seconds(3) else { throw LabError("普通续签失败") }
                }
            }
        }
        switch scenario {
        case .connect:
            service.connected?()
            guard queue.sync(execute: { link.live && session.canApprove && session.approvalPending }) else {
                throw LabError("接通后无法完成审批")
            }
        case .timeout:
            // Hold the control queue past five seconds so its timeout cannot win the race.
            try queue.sync {
                Thread.sleep(forTimeInterval: 1.1)
                service.connected?()
                guard !link.live, !session.canApprove else { throw LabError("迟到的 GAD3 接通了数据通道") }
            }
            guard queue.sync(execute: { session.stage == .closed && !link.live }) else {
                throw LabError("续签延长了 5 秒建连上限")
            }
        case .readWrite:
            guard (try? link.publishInstallation(settings) { fatalError("未认证就发布工作区") }) == nil,
                  (try? link.localDisk { _ in fatalError("未认证就读写") }) == nil else { throw PhoneError.order }
        default: break
        }
        print("通过 \(scenario)")
    }

    // Supply a control response directly instead of sending challenges over TLS.
    func answer(_ signer: P256.Signing.PrivateKey, background: Bool = false) throws {
        func signed(_ data: Data, by key: P256.Signing.PrivateKey) throws -> Data {
            let signature = try key.signature(for: data).derRepresentation
            return Data([UInt8(signature.count)]) + signature
        }
        guard let request = try proof?.issue(at: next) else { throw PhoneError.order }
        stage = .response
        deadline = next + PhoneTiming.responseLimit
        next += PhoneTiming.period
        let body = request + Data([1])
        guard background else { return try process(body + signed(body, by: signer)) }
        let temporary = P256.Signing.PrivateKey()
        var grant = Data("GAB1".utf8)
        withUnsafeBytes(of: Int64(1).bigEndian) { grant.append(contentsOf: $0) }
        withUnsafeBytes(of: Int64(60_000).bigEndian) { grant.append(contentsOf: $0) }
        grant.append(temporary.publicKey.x963Representation)
        let delegation = try signed(grant + request.prefix(165), by: signer)
        try process(body + Data([0]) + grant + delegation + signed(grant + body, by: temporary))
    }
}

@main
private enum Tests {
    static func main() {
        for raw: UInt8 in [17, 18] {
            guard let op = PhonePermission(rawValue: raw), op.requiresManifest, op.locksOnDenial,
                  !op.needsData, !op.permitsContinuation, !op.isLocalDisk, !op.isWorkspaceOperation else {
                fputs("Missing foreground-only GA03 permission \(raw)\n", stderr)
                exit(1)
            }
        }
        do { try PhoneSession.checkBackups() }
        catch { fputs("Backup authorization regression failed: \(error)\n", stderr); exit(1) }
        do { try PhoneSession.checkReadiness() }
        catch { fputs("Readiness regression failed: \(error)\n", stderr); exit(1) }
        do { try PhoneSession.checkConcurrentWorkspaces() }
        catch { fputs("Concurrent authorization regression failed: \(error)\n", stderr); exit(1) }
        do { try PhoneSession.checkApprovalLoss() }
        catch { fputs("Protected approval regression failed\n", stderr); exit(1) }
        for scenario in PhoneSession.Scenario.allCases {
            do { try PhoneSession.exercise(scenario) }
            catch {
                fputs("失败 \(scenario) — \(error.localizedDescription)\n", stderr)
                exit(1)
            }
        }
    }
}

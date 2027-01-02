
private struct BackupFixture {
    let identity = MacIdentity.temporary()
    let signer = P256.Signing.PrivateKey()
    let pin: PhonePin
    let context: Data
    let config = Data("{}".utf8)
    let sealed = Data(repeating: 9, count: 30)

    init() throws {
        pin = try PhonePin(PhoneProof.randomBytes() + signer.publicKey.x963Representation)
        var bytes = try PhoneProof.randomBytes()
        bytes.append(contentsOf: SHA256.hash(data: identity.publicKey))
        bytes.append(pin.fingerprint)
        bytes.append(try PhoneProof.randomBytes())
        for number: UInt64 in [1_799_000_000, 138_110_042_112] {
            withUnsafeBytes(of: number.bigEndian) { bytes.append(contentsOf: $0) }
        }
        bytes.append(try PhoneProof.randomBytes())
        context = bytes
    }

    func manifest(_ exporting: Bool, path: String = "/卷/a.gabackup", body: Data? = nil,
                  fields: Data? = nil) throws -> PhoneBackupManifest {
        try PhoneBackupManifest(exporting: exporting, context: fields ?? context, path: path,
                                metadata: body ?? (exporting ? config : sealed), identity: identity, pin: pin)
    }

    func proof(_ request: PhoneBackupManifest, as op: PhonePermission? = nil) throws -> PhoneProof {
        try PhoneProof(pin: pin, workspace: request.digest, binding: PhoneProof.randomBytes(),
                       permission: op ?? request.permission, identity: identity, manifest: request.bytes)
    }

    func receipt(_ proof: PhoneProof, result: Data) throws -> Data {
        var value = Data([UInt8(result.count >> 8), UInt8(truncatingIfNeeded: result.count)])
        value.append(result)
        let signed = Data("GVC1".utf8) + Data(SHA256.hash(data: proof.header)) + value
        let signature = try signer.signature(for: signed).derRepresentation
        return Data([1]) + value + Data([UInt8(signature.count)]) + signature
    }

    func checkManifest() throws {
        let request = try manifest(true)
        let name = Data("/卷/a.gabackup".utf8)
        var bytes = Data("GAV1".utf8) + Data([17]) + context
        bytes.append(Data([0, UInt8(name.count)]) + name)
        bytes.append(Data([0, 2]) + config)
        guard request.bytes == bytes, request.digest.elementsEqual(SHA256.hash(data: bytes)),
              request.permission == .exportVolume, try manifest(false).permission == .restoreVolume,
              (try? proof(request, as: .restoreVolume)) == nil else { throw LabError("GAV1 wire format") }
        for range in [0..<32, 32..<64, 64..<96, 96..<128, 128..<136, 136..<144, 144..<176] {
            var invalid = context
            invalid.resetBytes(in: range)
            guard (try? manifest(true, fields: invalid)) == nil else { throw LabError("Empty context field") }
        }
        for offset in [32, 64, 143] {
            var invalid = context
            invalid[offset] ^= 1
            guard (try? manifest(true, fields: invalid)) == nil else { throw LabError("Wrong peer or size") }
        }
        for seconds: UInt64 in [0, 1, 253_402_300_799, 253_402_300_800, .max] {
            var dated = context
            withUnsafeBytes(of: seconds.bigEndian) { dated.replaceSubrange(128..<136, with: $0) }
            guard ((try? manifest(true, fields: dated)) != nil) == (1...253_402_300_799).contains(seconds)
            else { throw LabError("Creation timestamp bounds") }
        }
        _ = try manifest(true, path: "/\u{301}a.gabackup")
        let long = "/" + String(repeating: "a", count: 1013) + ".gabackup"
        _ = try manifest(true, path: long)
        for path in ["a.gabackup", "/./a.gabackup", "/../a.gabackup", "//a.gabackup", "/a",
                     "/../\u{301}a.gabackup", "/a\0.gabackup", "/a:b.gabackup", "/a\\b.gabackup", "/\u{202e}a.gabackup",
                     "/a\n.gabackup", "/a\u{2028}.gabackup", "/b" + long] {
            guard (try? manifest(true, path: path)) == nil else { throw LabError("Invalid path accepted") }
        }
        for exporting in [true, false] {
            for size in [0, 1, 28, 29, 4096, 4097, 4124, 4125] {
                let request = try? manifest(exporting, body: Data(repeating: 1, count: size))
                let range = exporting ? 1...4096 : 29...4124
                guard (request != nil) == range.contains(size) else { throw LabError("Metadata size") }
            }
        }
    }

    func checkReceipts() throws {
        for exporting in [true, false] {
            let request = try manifest(exporting)
            let result = exporting ? sealed : config
            let original = try proof(request)
            let good = try receipt(original, result: result)
            let lengthIndex = 3 + result.count
            var invalid = [Data([0]), Data([1, 0, 0]), Data([1, 255, 255]), good + Data([0]),
                           try receipt(proof(request), result: result),
                           try receipt(original, result: result + Data([1]))]
            for index in [3, lengthIndex + 1, good.count - 1] {
                var damaged = good
                damaged[index] ^= 1
                invalid.append(damaged)
            }
            for size: UInt8 in [0, 7, 73] { invalid.append(good.prefix(lengthIndex) + Data([size])) }
            for frame in invalid {
                var p = original
                guard (try? p.receiveBackup(frame)) == nil else { throw LabError("Invalid GVC1 receipt") }
            }
            var first = original
            guard try first.receiveBackup(good) else { throw PhoneError.proof }
            let body = try first.issue(at: .now) + Data([1])
            let der = try signer.signature(for: body).derRepresentation
            let answer = body + Data([UInt8(der.count)]) + der
            guard try !first.receive(answer.dropLast()), (try? first.takeBackupMetadata()) == nil,
                  try first.receive(answer.suffix(1)), try first.takeBackupMetadata() == result,
                  (try? first.takeBackupMetadata()) == nil else { throw LabError("First proof gate") }

            var partial = original
            guard try !partial.receiveBackup(good.dropLast()), (try? partial.issue(at: .now)) == nil,
                  (try? PhoneProof(witnessing: original.header, pin: pin, clientKey: identity.publicKey)) == nil
            else { throw LabError("Premature challenge or key access") }
            let max = try manifest(exporting, body: Data(repeating: 1, count: exporting ? 4096 : 4124))
            var p = try proof(max)
            let frame = try receipt(p, result: Data(repeating: 2, count: exporting ? 4124 : 4096))
            for (i, byte) in frame.enumerated() {
                guard try p.receiveBackup(Data([byte])) == (i == frame.count - 1) else { throw PhoneError.proof }
            }
            guard (try? p.receiveBackup(frame)) == nil else { throw LabError("Repeated receipt") }
        }
    }
}

private extension PhoneAuthorization {
    func installForTest(_ session: PhoneSession) throws {
        _ = try associate { session }
    }
}

private extension PhoneSession {
    static func checkDiagnosticReuse(_ phone: PhoneAuthorization, _ f: BackupFixture, epoch: UUID, allowed: Bool) throws {
        try phone.queue.sync {
            let diagnostic = try PhoneSession(queue: phone.queue, pin: f.pin, workspace: PhoneProof.randomBytes(),
                                              permission: .diagnostic, identity: f.identity, epoch: epoch,
                                              manifest: Data(), prompt: { _ in }, approved: {})
            diagnostic.timer.activate()
            defer { diagnostic.close() }
            guard ((try? phone.installForTest(diagnostic)) != nil) == allowed else {
                throw LabError("Unexpected diagnostic reuse policy")
            }
            if allowed { phone.reset() }
        }
    }

    static func checkBackups() throws {
        let fixture = try BackupFixture()
        try fixture.checkManifest()
        try fixture.checkReceipts()
        var failures: [String] = []
        for exporting in [true, false] {
            for event in ["reconnect", "throwingCommit", "cancelled", "denied", "expired", "wrongProof",
                          "revoked", "lostPresence", "deadline", "success"] {
                do { try checkBackup(fixture, exporting: exporting, event: event) }
                catch { failures.append("\(exporting ? "export" : "restore") \(event) — \(error)") }
            }
        }
        guard failures.isEmpty else { throw LabError(failures.joined(separator: "\n")) }
        print("GAV1 and GVC1 passed for both directions, including presence, proof, delivery and publish gates.")
    }

    static func expectCancellation(_ action: @escaping @Sendable () throws -> Void) throws {
        let cancelled = DispatchSemaphore(value: 0)
        Task.detached {
            withUnsafeCurrentTask { $0?.cancel() }
            do { try action() }
            catch is CancellationError { cancelled.signal() }
            catch { return }
        }
        guard cancelled.wait(timeout: .now() + 1) == .success else {
            throw LabError("Backup call did not throw CancellationError")
        }
    }

    static func checkBackup(_ f: BackupFixture, exporting: Bool, event: String) throws {
        let phone = PhoneAuthorization()
        let queue = phone.queue
        PhonePower.shared.revoke(sleeping: false)
        guard let epoch = PhonePower.shared.currentEpoch else { throw PhoneError.order }
        let group = PhoneContinuationGroup.shared
        let request = try f.manifest(exporting)
        let proof = try f.proof(request)
        let result = exporting ? f.sealed : f.config
        let frame = try f.receipt(proof, result: result)
        let presence = try PhoneProof.randomBytes()
        let volume = try PhoneProof(pin: f.pin, workspace: PhoneProof.randomBytes(), binding: PhoneProof.randomBytes(),
                                    permission: .openSession, identity: f.identity, manifest: Data()).header
        let op = request.permission
        let s = try PhoneSession(queue: queue, pin: f.pin, workspace: request.digest, permission: op,
                                 identity: f.identity, epoch: epoch, manifest: request.bytes,
                                 prompt: { _ in }, approved: { fatalError("unexpected delivery") })
        s.timer.activate()
        let peer = s.peer
        defer {
            queue.sync { s.close() }
            group.remove(peer, header: presence)
        }
        func denied(_ candidate: PhoneContinuationGroup.Binding) -> Bool {
            (try? group.admit(candidate, header: proof.header, permission: op)) == nil
        }
        guard denied(peer) else { throw LabError("Missing presence") }
        try group.admit(peer, header: presence, permission: .presence)
        guard denied(peer) else { throw LabError("Pending presence") }
        try group.establish(peer, header: presence)
        guard denied(.init(epoch: epoch, phone: peer.phone, mac: Data())),
              denied(.init(epoch: epoch, phone: Data(), mac: peer.mac)) else { throw LabError("Wrong peer") }
        try group.update(peer, header: presence, continuing: true)
        guard denied(peer) else { throw LabError("Delegated presence") }
        try group.update(peer, header: presence, continuing: false)
        try group.admit(peer, header: volume, permission: .openSession)
        guard denied(peer) else { throw LabError("Concurrent volume") }
        group.remove(peer, header: volume)
        try group.admit(peer, header: proof.header, permission: op)
        guard (try? group.admit(peer, header: volume, permission: .createSession)) == nil,
              (try? group.admit(peer, header: volume, permission: op)) == nil,
              (try? group.update(peer, header: presence, continuing: true)) == nil else {
            throw LabError("Concurrent admission or delegation")
        }
        try queue.sync {
            try phone.installForTest(s)
            s.proof = proof
            s.stage = .approval
            s.deadline = .now + .seconds(60)
            if event == "denied" {
                do { try s.process(Data([0])) } catch { s.reject("拒绝") }
                return
            }
            let deadline = s.deadline
            try s.process(frame.prefix(2))
            guard s.stage == .approval, s.deadline == deadline else { throw LabError("Extended approval") }
            if event == "expired" {
                s.deadline = .now - .milliseconds(1)
                s.tick()
                return
            }
            // Complete the receipt without sending a live challenge over TLS.
            guard try s.proof?.receiveBackup(frame.dropFirst(2)) == true else { throw PhoneError.proof }
        }
        guard (try? phone.takeBackupMetadata(request, epoch: epoch)) == nil else { throw LabError("Before proof") }
        if event == "expired" || event == "denied" {
            guard !PhonePower.shared.accepts(epoch) else { throw LabError("Missing authorization lock") }
            return
        }
        try queue.sync {
            s.next = .now
            if event == "wrongProof" {
                do { try s.answer(P256.Signing.PrivateKey()) } catch { s.reject("签名无效") }
                return
            }
            try s.answer(f.signer)
            guard s.approvalPending, !s.valid, s.diskLink == nil, s.crypto == nil, s.ticket == nil else {
                throw LabError("Unexpected disk path")
            }
            s.approved = nil // Simulate dispatch of the main-queue callback.
        }
        if event == "wrongProof" {
            guard !PhonePower.shared.accepts(epoch), (try? phone.takeBackupMetadata(request, epoch: epoch)) == nil
            else { throw LabError("Accepted invalid first proof") }
            return
        }
        if event == "cancelled" {
            try expectCancellation { try phone.requireBackup(request, epoch: epoch) }
            try expectCancellation { _ = try phone.takeBackupMetadata(request, epoch: epoch) }
        }
        let other = try f.manifest(exporting, path: "/b.gabackup")
        guard (try? phone.publishBackup(request, epoch: epoch) { fatalError("premature publish") }) == nil
        else { throw LabError("Publish before delivery") }
        guard (try? phone.takeBackupMetadata(request, epoch: UUID())) == nil,
              (try? phone.takeBackupMetadata(f.manifest(!exporting), epoch: epoch)) == nil,
              (try? phone.takeBackupMetadata(other, epoch: epoch)) == nil,
              (try? phone.diskLink(for: request.digest)) == nil,
              try phone.takeBackupMetadata(request, epoch: epoch) == result,
              (try? phone.takeBackupMetadata(request, epoch: epoch)) == nil,
              (try? phone.publishBackup(other, epoch: epoch) { fatalError("wrong manifest") }) == nil
        else { throw LabError("Delivery scope") }
        try phone.requireBackup(request, epoch: epoch)
        switch event {
        case "reconnect":
            queue.sync { phone.reset() }
            let ordinary = PhoneAuthorization()
            try checkDiagnosticReuse(ordinary, f, epoch: epoch, allowed: true)
            try checkDiagnosticReuse(ordinary, f, epoch: epoch, allowed: true)
            let replacement = try PhoneSession(queue: queue, pin: f.pin, workspace: request.digest, permission: op,
                                               identity: f.identity, epoch: epoch, manifest: request.bytes,
                                               prompt: { _ in }, approved: { fatalError("replacement approval") })
            replacement.timer.activate()
            defer { queue.sync { replacement.close() } }
            let replacementProof = try f.proof(request)
            queue.sync { replacement.proof = replacementProof }
            guard PhonePower.shared.accepts(epoch), replacementProof.header != proof.header,
                  queue.sync(execute: { (try? phone.installForTest(replacement)) == nil }),
                  (try? phone.takeBackupMetadata(request, epoch: epoch)) == nil,
                  (try? phone.publishBackup(request, epoch: epoch) { fatalError("replacement publish") }) == nil
            else { throw LabError("Same epoch and manifest admitted a replacement session after reset") }
            try checkDiagnosticReuse(phone, f, epoch: epoch, allowed: false)
            return
        case "throwingCommit":
            var attempts = 0
            do {
                try phone.publishBackup(request, epoch: epoch) {
                    attempts += 1
                    throw PhoneError.binding
                }
                throw LabError("Suppressed commit failure")
            } catch PhoneError.binding {}
            guard (try? phone.publishBackup(request, epoch: epoch) { attempts += 1 }) == nil, attempts == 1
            else { throw LabError("Retried a throwing backup commit") }
            return
        case "cancelled":
            try expectCancellation {
                try phone.publishBackup(request, epoch: epoch) { fatalError("cancelled publish") }
            }
            return
        case "revoked": PhonePower.shared.revoke(ifCurrent: epoch)
        case "lostPresence": group.remove(peer, header: presence)
        case "deadline": queue.sync { s.deadline = .now - .milliseconds(1) }
        default:
            var published = false
            try phone.publishBackup(request, epoch: epoch) { published = true }
            guard published,
                  (try? phone.publishBackup(request, epoch: epoch) { fatalError("duplicate publish") }) == nil
            else { throw LabError("Publish count") }
            return
        }
        guard (try? phone.requireBackup(request, epoch: epoch)) == nil,
              (try? phone.publishBackup(request, epoch: epoch) { fatalError("late publish") }) == nil
        else { throw LabError("Published after invalidation") }
    }
}


private extension PhoneSession {
    static func checkConcurrentWorkspaces() throws {
        let slots = CryptoPeer.Slots()
        let first = try slots.reserve()
        let second = try slots.reserve()
        guard first.slot != second.slot, first.slot.hashKey != second.slot.hashKey,
              first.slot.bundleName != second.slot.bundleName, (try? slots.reserve()) == nil else {
            throw LabError("Shared or unbounded XPC slot")
        }
        slots.release(first)
        let replacement = try slots.reserve()
        slots.release(first)
        guard replacement.slot == first.slot, (try? slots.reserve()) == nil else {
            throw LabError("Stale XPC release freed a new allocation")
        }
        slots.release(replacement)
        slots.release(second)
        let endpoint = CryptoPeer.Slots(allowed: [.secondary])
        let only = try endpoint.reserve()
        guard only.slot == .secondary, (try? endpoint.reserve()) == nil else {
            throw LabError("One service process admitted a second disk")
        }
        endpoint.release(only)

        let power = PhonePower.shared
        power.revoke(sleeping: false)
        let short = PhonePower.WorkspaceLease()
        let long = PhonePower.WorkspaceLease()
        guard let epoch = power.currentEpoch,
              power.bindPresence(epoch, until: .now + .seconds(2)),
              power.bindWorkspace(epoch, lease: short, until: .now + .milliseconds(25)),
              power.bindWorkspace(epoch, lease: long, until: .now + .seconds(2)),
              power.bindWorkspace(epoch, lease: long, until: .now + .seconds(3)),
              !power.bindWorkspace(epoch, lease: .init(), until: .now + .seconds(3))
        else { throw LabError("Independent workspace leases") }
        Thread.sleep(forTimeInterval: 0.05)
        guard !power.accepts(epoch), !power.finishWorkspace(epoch, lease: short),
              !power.bindWorkspace(epoch, lease: long, until: .now + .seconds(3))
        else { throw LabError("Sibling masked an expired workspace") }
        power.revoke(ifCurrent: epoch)
        guard let fresh = power.currentEpoch, !power.bindWorkspace(fresh, lease: short, until: .now + .seconds(3)),
              !power.finishWorkspace(epoch, lease: long), power.accepts(fresh) else {
            throw LabError("Stale workspace reached a new login")
        }
        let retired = PhonePower.WorkspaceLease()
        guard power.bindWorkspace(fresh, lease: retired, until: .now + .seconds(1)),
              power.finishWorkspace(fresh, lease: retired),
              !power.finishWorkspace(fresh, lease: retired),
              !power.bindWorkspace(fresh, lease: retired, until: .now + .seconds(3)),
              power.accepts(fresh) else { throw LabError("Retired workspace renewed within the same login") }
        try checkPair(background: false)
        try checkPair(background: true)
        print("Two isolated disk approvals, bounded XPC slots, independent deadlines and global revocation passed.")
    }

    static func checkPair(background: Bool) throws {
        let power = PhonePower.shared
        power.revoke(sleeping: false)
        guard let epoch = power.currentEpoch else { throw PhoneError.order }
        defer { power.revoke(ifCurrent: epoch) }
        let signer = P256.Signing.PrivateKey()
        let pin = try PhonePin(PhoneProof.randomBytes() + signer.publicKey.x963Representation)
        let identity = MacIdentity.temporary()
        let peer = PhoneContinuationGroup.Binding(epoch: epoch, phone: pin.fingerprint, mac: identity.publicKey)
        let group = PhoneContinuationGroup.shared
        func proof(_ permission: PhonePermission, _ volume: Data) throws -> PhoneProof {
            try PhoneProof(pin: pin, workspace: volume, binding: PhoneProof.randomBytes(),
                           permission: permission, identity: identity, manifest: Data())
        }
        let presence = try proof(.presence, PhoneProof.randomBytes()).header
        try group.admit(peer, header: presence, permission: .presence)
        defer { group.remove(peer, header: presence) }
        try group.establish(peer, header: presence)
        guard power.bindPresence(epoch, until: .now + .seconds(2)) else { throw PhoneError.order }
        func open(_ permission: PhonePermission, _ volume: Data) throws -> (PhoneAuthorization, PhoneBlockLink, Data) {
            let phone = PhoneAuthorization()
            let session = try PhoneSession(queue: phone.queue, pin: pin, workspace: volume,
                permission: permission, identity: identity, epoch: epoch, manifest: Data(),
                prompt: { _ in }, approved: { fatalError("unexpected UI approval") })
            session.timer.activate()
            return try phone.queue.sync {
                let frame = try proof(permission, volume)
                let service = try PhoneCryptoClient(lost: {})
                try phone.installForTest(session)
                try group.admit(peer, header: frame.header, permission: permission)
                session.proof = frame
                session.crypto = service
                session.approved = nil
                session.next = .now
                try session.answer(signer)
                service.connected?()
                guard let link = session.diskLink, session.valid else { throw PhoneError.order }
                try session.establish()
                return (phone, link, frame.header)
            }
        }
        let volume = try PhoneProof.randomBytes()
        let (a, aLink, aHeader) = try open(.openSession, volume)
        defer { a.queue.sync { a.reset() } }
        let duplicate = try proof(.openLocal, volume)
        let different = try proof(.openLocal, PhoneProof.randomBytes())
        let other = PhoneContinuationGroup.Binding(epoch: epoch, phone: pin.fingerprint, mac: MacIdentity.temporary().publicKey)
        let anotherPresence = try proof(.presence, PhoneProof.randomBytes()).header
        guard (try? group.admit(peer, header: duplicate.header, permission: .openLocal)) == nil,
              (try? group.admit(other, header: different.header, permission: .openLocal)) == nil,
              (try? group.admit(peer, header: anotherPresence, permission: .presence)) == nil else {
            throw LabError("Duplicate volume, a second login or a different peer was accepted")
        }
        let (b, bLink, bHeader) = try open(.openLocal, PhoneProof.randomBytes())
        defer { b.queue.sync { b.reset() } }
        let third = try proof(.openVolume, PhoneProof.randomBytes())
        guard (try? group.admit(peer, header: third.header, permission: .openVolume)) == nil,
              aLink.live, bLink.live else { throw LabError("Third disk admitted") }
        if background {
            for header in [presence, aHeader, bHeader] { try group.update(peer, header: header, continuing: true) }
            guard !group.allowsNewWork(in: epoch) else { throw PhoneError.order }
        }
        a.queue.sync { a.finishVerifiedWorkspace() }
        guard !aLink.live, bLink.live == !background, power.accepts(epoch) == !background else {
            throw LabError("Normal shutdown changed the wrong authorization")
        }
        if !background {
            try group.requireNewWork(in: epoch, phone: peer.phone)
            aLink.close()
            guard bLink.live else { throw LabError("Retired connection affected its sibling") }
            bLink.close()
            guard !power.accepts(epoch) else { throw LabError("Unexpected disk loss did not lock the login") }
        }
    }
}

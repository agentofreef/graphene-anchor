import CryptoKit
import Foundation
import Network

final class PhoneBlockLink: BlockDelivery {
    let volume: Data
    private let identity: MacIdentity
    let permission: PhonePermission
    let phoneFingerprint: Data
    private let pin: PhonePin
    private var crypto: PhoneCryptoClient?
    private let epoch: UUID
    private let workspaceLease = PhonePower.WorkspaceLease()
    private let queue = DispatchQueue(label: "lab.disk.tls", qos: .userInitiated)
    private let connection: NWConnection
    private let condition = NSCondition()
    private let lost: () -> Void
    // Renewal never moves the initial connection cutoff, even if its timeout callback is queued.
    let connectionDeadline = ContinuousClock.now + .seconds(5)
    private var deadline: ContinuousClock.Instant
    private var closed = false
    private var ready = false
    private var inbox = PhoneInbox()
    private var sequence: Int64 = 0

    init(pin: PhonePin, volume: Data, identity: MacIdentity, permission: PhonePermission,
         epoch: UUID, deadline: ContinuousClock.Instant, lost: @escaping () -> Void) throws {
        self.volume = volume
        self.pin = pin
        self.identity = identity
        self.permission = permission
        self.phoneFingerprint = pin.fingerprint
        self.epoch = epoch
        self.deadline = deadline
        self.lost = lost
        connection = try PhoneTLS.connection(pin: pin, port: 39444, queue: queue)
    }

    func start(header: Data, signedRound: Data, scheduled: ContinuousClock.Instant, service: PhoneCryptoClient?,
               connected: @escaping () -> Void) {
        guard (service != nil) == permission.isLocalDisk else { return close() }
        if permission.isOpeningDisk, !PhonePower.shared.bindWorkspace(epoch, lease: workspaceLease, until: deadline) {
            return close()
        }
        if let service {
            do {
                condition.lock()
                guard !closed, crypto == nil else { condition.unlock(); return close() }
                crypto = service
                condition.unlock()
                try service.start(pin: pin, identity: identity, header: header, frame: signedRound, scheduled: scheduled) { [weak self] in
                    guard let self else { return }
                    condition.lock()
                    guard !ready, proofValid else {
                        return closeAndUnlock()
                    }
                    ready = true
                    condition.unlock()
                    connected()
                }
            } catch { close() }
            return
        }
        connection.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                do {
                    var hello = try Data("GAD3".utf8) + Data(SHA256.hash(data: header)) + PhoneTLS.binding(connection, bluetooth: pin.isBluetooth)
                    let signature = try identity.sign(hello)
                    guard (8...72).contains(signature.count) else { throw PhoneError.binding }
                    hello.append(UInt8(signature.count))
                    hello.append(signature)
                    try send(hello, expecting: 1)
                    receive(connected)
                } catch { close() }
            case .failed, .cancelled, .waiting: close()
            default: break
            }
        }
        connection.start(queue: queue)
    }

    func verifyRenewal(until limit: ContinuousClock.Instant, proof: PhoneProof, reply: @escaping (Bool) -> Void) throws {
        let service = try condition.withLock { () throws -> PhoneCryptoClient in
            deadline = min(deadline, limit)
            // Ordinary rounds continue during TLS/GAD3. Background proofs require an established link.
            guard permission.isLocalDisk, let crypto, proofValid,
                  ready || proof.continuationDeadline == nil,
                  !permission.isOpeningDisk || PhonePower.shared.bindWorkspace(epoch, lease: workspaceLease, until: deadline)
            else { throw PhoneError.order }
            return crypto
        }
        try service.renew(proof.signedRound, reply: reply)
    }

    func renew(until limit: ContinuousClock.Instant) {
        _ = applyDeadline(limit, verifiedByService: false)
    }

    func confirmRenewal(until limit: ContinuousClock.Instant) throws {
        guard applyDeadline(limit, verifiedByService: true) else { throw PhoneError.order }
    }

    private func applyDeadline(_ limit: ContinuousClock.Instant, verifiedByService: Bool) -> Bool {
        condition.lock()
        guard permission.isLocalDisk == verifiedByService, proofValid, ContinuousClock.now < limit,
              !permission.isOpeningDisk || PhonePower.shared.bindWorkspace(epoch, lease: workspaceLease, until: limit) else {
            closeAndUnlock()
            return false
        }
        deadline = limit
        condition.unlock()
        return true
    }

    private var proofValid: Bool {
        !closed && (!permission.isLocalDisk || crypto?.available == true) && PhonePower.shared.accepts(epoch) &&
            ContinuousClock.now < (ready ? deadline : min(deadline, connectionDeadline))
    }

    private var authorized: Bool { ready && proofValid }

    var live: Bool {
        condition.lock()
        defer { condition.unlock() }
        return authorized
    }

    func check() throws {
        guard live else { throw PhoneError.order }
    }

    func localDisk<Result>(_ operation: (PhoneCryptoClient) throws -> Result) throws -> Result {
        do {
            try check()
            guard permission.isLocalDisk, let service = condition.withLock({ crypto }) else { throw PhoneError.order }
            let result = try operation(service)
            try check()
            return result
        } catch {
            close()
            throw error
        }
    }

    func publish(_ commit: () throws -> Void) throws {
        guard permission == .exportFiles || permission == .protectFile else { throw PhoneError.order }
        try commitWhileLive(commit)
    }

    func publishInstallation(_ settings: MachineSettings, _ commit: () throws -> Void) throws {
        guard permission.isLocalDisk, permission.isCreatingDisk, permission == settings.phoneFormat.createPermission,
              volume == settings.phoneVolumeID,
              phoneFingerprint == settings.phoneFingerprint else { throw PhoneError.order }
        try commitWhileLive(commit)
    }

    private func commitWhileLive(_ commit: () throws -> Void) throws {
        condition.lock()
        defer { condition.unlock() }
        guard authorized else { throw PhoneError.order }
        try PhonePower.shared.publish(epoch, until: deadline, commit)
    }

    func deliver(_ operation: () -> Int) throws -> Int {
        condition.lock()
        defer { condition.unlock() }
        guard authorized else { throw PhoneError.order }
        return operation()
    }

    func close() {
        condition.lock()
        closeAndUnlock()
    }

    func finishVerifiedWorkspace() {
        condition.lock()
        closeAndUnlock(verifiedShutdown: true)
    }

    private func closeAndUnlock(verifiedShutdown: Bool = false) {
        guard !closed else { condition.unlock(); return }
        let completed = verifiedShutdown && authorized
        closed = true
        if permission.isOpeningDisk,
           !completed || !PhonePower.shared.finishWorkspace(epoch, lease: workspaceLease) {
            PhonePower.shared.revoke(ifCurrent: epoch)
        }
        let service = crypto
        crypto = nil
        inbox.clear()
        condition.broadcast()
        condition.unlock()
        service?.invalidate()
        connection.forceCancel()
        lost()
    }

    private func receive(_ connected: (() -> Void)? = nil) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 1024 * 1024) { [weak self] data, _, ended, error in
            guard let self else { return }
            condition.lock()
            guard proofValid, !ended, error == nil,
                  let data, ready || data == Data([1]), inbox.append(data) else {
                return closeAndUnlock()
            }
            if !ready {
                inbox.clear()
                ready = true
            }
            condition.signal()
            condition.unlock()
            connected?()
            receive()
        }
    }

    private func send(_ data: Data, expecting: Int) throws {
        condition.lock()
        defer { condition.unlock() }
        guard !closed, ContinuousClock.now < deadline, PhonePower.shared.accepts(epoch) else { throw PhoneError.order }
        try inbox.prepare(expecting)
        connection.send(content: data, completion: .contentProcessed { [weak self] error in
            if error != nil { self?.close() }
        })
    }

    private func take(_ count: Int) throws -> Data {
        let limit = ContinuousClock.now + .seconds(5)
        condition.lock()
        while !closed && inbox.available < count && PhonePower.shared.accepts(epoch) && ContinuousClock.now < min(deadline, limit) {
            _ = condition.wait(until: Date(timeIntervalSinceNow: 0.1))
        }
        guard !closed, PhonePower.shared.accepts(epoch), ContinuousClock.now < min(deadline, limit) else {
            closeAndUnlock()
            throw PhoneError.order
        }
        defer { condition.unlock() }
        return try inbox.take(count)
    }

    func objectExchange(_ request: Data, expecting count: Int) throws -> Data {
        let limit = 10 * 1024 * 1024
        guard permission.isFile, request.count <= limit, count > 0, count <= limit else { throw PhoneError.order }
        do {
            try check()
            try send(request, expecting: count)
            let result = try take(count)
            try check()
            return result
        } catch {
            close()
            throw error
        }
    }

    func exchange(operation: UInt8, offset: UInt64, length: Int, pages: Int, replyBytes: Int,
                  input: (Data) throws -> Data) throws -> (slots: Data, output: Data) {
        try check()
        guard permission == .createVolume || permission == .openVolume, sequence < Int64.max else { throw PhoneError.order }
        sequence += 1
        var header = Data([operation])
        withUnsafeBytes(of: sequence.bigEndian) { header.append(contentsOf: $0) }
        withUnsafeBytes(of: offset.bigEndian) { header.append(contentsOf: $0) }
        withUnsafeBytes(of: Int32(length).bigEndian) { header.append(contentsOf: $0) }
        let first = header.count + pages
        let last = 1 + replyBytes
        try send(header, expecting: first + (operation == 2 ? 0 : last))
        let answer = try take(first)
        guard answer.starts(with: header) else { throw PhoneError.order }
        let slots = Data(answer.dropFirst(header.count))
        var body = try input(slots)
        defer { body.resetBytes(in: body.indices) }
        if !body.isEmpty {
            if operation == 1 {
                condition.lock()
                guard inbox.remaining == last, inbox.available == 0 else {
                    closeAndUnlock()
                    throw PhoneError.order
                }
                inbox.clear()
                condition.unlock()
            }
            try send(body, expecting: last)
        }
        var response = try take(last)
        try check()
        guard response.first == 1 else { throw PhoneError.order }
        response.removeFirst()
        return (slots, response)
    }
}

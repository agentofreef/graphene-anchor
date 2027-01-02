import CryptoKit
import Darwin
import Foundation
import Network

final class KeyChannel: SessionKeySource, @unchecked Sendable {
    let volume: Data
    let creating: Bool
    let sessionDisk: Bool
    private let first: ContinuousClock.Instant
    private let client: P256.Signing.PublicKey
    private let network: NWConnection
    private let bluetooth: Bool
    private let transport = DispatchQueue(label: "lab.crypto.tls", qos: .userInitiated)
    private let timeout: DispatchSourceTimer
    private let lost: () -> Void
    private let condition = NSCondition()
    private var proof: PhoneProof
    private var deadline: ContinuousClock.Instant
    private var inbox = PhoneInbox()
    private var closed = false
    private var hello: Data?
    private var ready = false
    private var secret = Data()
    private var finalized = false

    init(pin: PhonePin, clientKey: Data, header: Data, frame: Data, timestamp: UInt64,
         lost: @escaping () -> Void) throws {
        var witness = try PhoneProof(witnessing: header, pin: pin, clientKey: clientKey)
        let start = try CryptoPeer.start(at: timestamp)
        deadline = try witness.witness(frame, first: start)
        first = start
        proof = witness
        client = try P256.Signing.PublicKey(x963Representation: clientKey)
        volume = Data(header[37..<69])
        guard let permission = PhonePermission(rawValue: header[4]), permission.isLocalDisk else {
            throw PhoneError.order
        }
        creating = permission.isCreatingDisk
        sessionDisk = permission.isSessionDisk
        self.lost = lost
        bluetooth = pin.isBluetooth
        network = try PhoneTLS.connection(pin: pin, port: 39444, queue: transport, monitorIdle: sessionDisk)
        timeout = DispatchSource.makeTimerSource(flags: .strict, queue: transport)
        timeout.setEventHandler { [weak self] in self?.expireIfNeeded() }
        schedule()
        timeout.activate()
    }

    private var valid: Bool { !closed && ContinuousClock.now < deadline }

    private func schedule() {
        timeout.schedule(deadline: .now() + max(0, (deadline - ContinuousClock.now) / .seconds(1)))
    }

    private func expireIfNeeded() {
        condition.lock()
        if valid { schedule(); condition.unlock() }
        else { closeAndUnlock() }
    }

    func renew(_ frame: Data) throws {
        condition.lock()
        defer { condition.unlock() }
        guard valid else { throw PhoneError.order }
        let next = try proof.witness(frame, first: first)
        guard valid, ContinuousClock.now < next, proof.continuationDeadline == nil || ready else {
            throw PhoneError.order
        }
        deadline = next
        schedule()
    }

    func check() throws {
        condition.lock()
        defer { condition.unlock() }
        guard ready, valid else { throw PhoneError.order }
    }

    func withKey(_ use: (SymmetricKey) throws -> Void) throws {
        try condition.withLock {
            guard sessionDisk, valid, ready, !finalized, secret.count == 33 else { throw PhoneError.order }
            try secret.withUnsafeBytes { raw in
                try use(SymmetricKey(data: UnsafeRawBufferPointer(rebasing: raw.dropFirst())))
            }
            guard valid else { throw PhoneError.order }
        }
    }

    func connect() throws -> Data {
        network.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                do {
                    let binding = try PhoneTLS.binding(network, bluetooth: bluetooth)
                    condition.lock()
                    guard valid, hello == nil, !ready else { return closeAndUnlock() }
                    hello = Data("GAD3".utf8) + Data(SHA256.hash(data: proof.header)) + binding
                    condition.broadcast()
                    condition.unlock()
                    receive()
                } catch { close() }
            case .failed, .cancelled, .waiting: close()
            default: break
            }
        }
        network.start(queue: transport)
        condition.lock()
        defer { condition.unlock() }
        while valid, hello == nil { _ = condition.wait(until: Date(timeIntervalSinceNow: 0.1)) }
        guard valid, let hello else { throw PhoneError.binding }
        return Data(hello.suffix(32))
    }

    func authenticate(_ signature: Data) throws {
        guard (8...72).contains(signature.count) else { throw PhoneError.binding }
        let signed: Data = try condition.withLock {
            guard valid, !ready, let hello,
                  let proof = try? P256.Signing.ECDSASignature(derRepresentation: signature),
                  proof.derRepresentation == signature, client.isValidSignature(proof, for: hello)
            else { throw PhoneError.binding }
            self.hello = nil
            return hello + Data([UInt8(signature.count)]) + signature
        }
        var answer = try roundTrip(signed, sessionDisk ? 33 : 1)
        defer { answer.wipeBlock() }
        guard answer.first == 1 else { throw PhoneError.binding }
        try condition.withLock {
            guard valid, !ready, proof.continuationDeadline == nil else { throw PhoneError.order }
            if sessionDisk {
                guard answer.count == 33, answer.dropFirst().contains(where: { $0 != 0 }), secret.isEmpty else {
                    throw PhoneError.binding
                }
                swap(&secret, &answer)
            }
            ready = true
        }
    }

    func finalizeSessionDisk() throws {
        try condition.withLock {
            guard sessionDisk, creating, ready, valid, !finalized else { throw PhoneError.order }
            finalized = true
            secret.wipeBlock()
            secret = Data()
        }
        guard try roundTrip(Data([4]), 1) == Data([1]) else { throw PhoneError.order }
        try check()
    }

    private func receive() {
        network.receive(minimumIncompleteLength: 1, maximumLength: 8192) { [weak self] data, _, ended, error in
            guard let self else { return }
            condition.lock()
            guard valid, !ended, error == nil, let data, inbox.append(data) else { return closeAndUnlock() }
            condition.signal()
            condition.unlock()
            receive()
        }
    }

    func exchange(_ request: Data, _ count: Int) throws -> Data {
        guard !sessionDisk else { throw PhoneError.order }
        return try roundTrip(request, count)
    }

    private func roundTrip(_ request: Data, _ count: Int) throws -> Data {
        condition.lock()
        defer { condition.unlock() }
        guard valid, (1...8192).contains(count) else { throw PhoneError.order }
        try inbox.prepare(count)
        network.send(content: request, completion: .contentProcessed { [weak self] error in
            if error != nil { self?.close() }
        })
        let limit = ContinuousClock.now + .seconds(2)
        while valid, inbox.available < count, ContinuousClock.now < limit {
            _ = condition.wait(until: Date(timeIntervalSinceNow: 0.05))
        }
        guard valid, ContinuousClock.now < limit else { throw PhoneError.order }
        return try inbox.take(count)
    }

    func close() {
        condition.lock()
        closeAndUnlock()
    }

    private func closeAndUnlock() {
        guard !closed else { condition.unlock(); return }
        closed = true
        secret.wipeBlock()
        secret = Data()
        inbox.clear()
        timeout.cancel()
        condition.broadcast()
        condition.unlock()
        network.stateUpdateHandler = nil
        network.forceCancel()
        lost()
    }
}

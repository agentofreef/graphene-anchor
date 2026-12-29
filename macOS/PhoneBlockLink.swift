import CryptoKit
import Foundation
import Network

final class PhoneBlockLink: BlockDelivery {
    let volume: Data
    private let identity: MacIdentity
    let permission: PhonePermission
    let phoneFingerprint: Data
    private let epoch: UUID
    private let queue = DispatchQueue(label: "lab.disk.tls", qos: .userInitiated)
    private let connection: NWConnection
    private let condition = NSCondition()
    private let lost: () -> Void
    private var deadline: ContinuousClock.Instant
    private var closed = false
    private var ready = false
    private var inbox = PhoneInbox()
    private var sequence: Int64 = 0

    init(pin: PhonePin, volume: Data, identity: MacIdentity, permission: PhonePermission,
         epoch: UUID, deadline: ContinuousClock.Instant, lost: @escaping () -> Void) {
        self.volume = volume
        self.identity = identity
        self.permission = permission
        self.phoneFingerprint = pin.fingerprint
        self.epoch = epoch
        self.deadline = deadline
        self.lost = lost
        connection = PhoneTLS.connection(pin: pin, port: 39444, queue: queue)
    }

    func start(header: Data, connected: @escaping () -> Void) {
        if permission == .openVolume, !PhonePower.shared.bindWorkspace(epoch, until: deadline) { return close() }
        connection.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                do {
                    var hello = try Data("GAD3".utf8) + Data(SHA256.hash(data: header)) + PhoneTLS.binding(connection)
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

    func renew(until limit: ContinuousClock.Instant) {
        condition.lock()
        guard !closed, ContinuousClock.now < deadline, PhonePower.shared.accepts(epoch),
              permission != .openVolume || PhonePower.shared.bindWorkspace(epoch, until: limit) else {
            return closeAndUnlock()
        }
        deadline = limit
        condition.unlock()
    }

    var live: Bool {
        condition.lock()
        defer { condition.unlock() }
        return !closed && ready && ContinuousClock.now < deadline && PhonePower.shared.accepts(epoch)
    }

    func check() throws {
        guard live else { throw PhoneError.order }
    }

    func publish(_ commit: () throws -> Void) throws {
        guard permission == .exportFiles || permission == .protectFile else { throw PhoneError.order }
        try commitWhileLive(commit)
    }

    func publishInstallation(_ settings: MachineSettings, _ commit: () throws -> Void) throws {
        guard permission == .createVolume, volume == settings.phoneVolumeID,
              phoneFingerprint == settings.phoneFingerprint else { throw PhoneError.order }
        try commitWhileLive(commit)
    }

    private func commitWhileLive(_ commit: () throws -> Void) throws {
        condition.lock()
        defer { condition.unlock() }
        guard !closed, ready else { throw PhoneError.order }
        try PhonePower.shared.publish(epoch, until: deadline, commit)
    }

    func deliver(_ operation: () -> Int) throws -> Int {
        condition.lock()
        defer { condition.unlock() }
        guard !closed, ready, ContinuousClock.now < deadline, PhonePower.shared.accepts(epoch) else { throw PhoneError.order }
        return operation()
    }

    func close() {
        condition.lock()
        closeAndUnlock()
    }

    private func closeAndUnlock() {
        guard !closed else { condition.unlock(); return }
        closed = true
        if permission == .openVolume { PhonePower.shared.revoke(ifCurrent: epoch) }
        inbox.clear()
        condition.broadcast()
        condition.unlock()
        connection.forceCancel()
        lost()
    }

    private func receive(_ connected: (() -> Void)? = nil) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 1024 * 1024) { [weak self] data, _, ended, error in
            guard let self else { return }
            condition.lock()
            guard !closed, ContinuousClock.now < deadline, PhonePower.shared.accepts(epoch), !ended, error == nil,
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

struct PhoneInbox {
    private var storage = Data()
    private var received = 0
    private var consumed = 0
    var available: Int { received - consumed }
    var remaining: Int { storage.count - received }

    mutating func prepare(_ size: Int) throws {
        guard storage.isEmpty, size > 0 else { throw PhoneError.order }
        storage = try PhoneMemory.buffer(count: size)
    }

    mutating func append(_ data: Data) -> Bool {
        guard !data.isEmpty, data.count <= remaining else { return false }
        storage.withUnsafeMutableBytes { target in
            data.withUnsafeBytes { target[received..<(received + data.count)].copyBytes(from: $0) }
        }
        received += data.count
        return true
    }

    mutating func take(_ size: Int) throws -> Data {
        guard size > 0, size <= available else { throw PhoneError.order }
        if size == storage.count {
            let result = storage
            self = PhoneInbox()
            return result
        }
        var result = try PhoneMemory.buffer(count: size)
        let end = consumed + size
        result.withUnsafeMutableBytes { (output: UnsafeMutableRawBufferPointer) in
            storage.withUnsafeBytes { (source: UnsafeRawBufferPointer) in
                output.copyBytes(from: source[consumed..<end])
            }
        }
        consumed = end
        if consumed == storage.count { clear() }
        return result
    }

    mutating func clear() {
        storage.wipeBlock()
        self = PhoneInbox()
    }
}

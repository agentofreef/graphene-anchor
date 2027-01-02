import CryptoKit
import Darwin
import Foundation

private final class DiskReply<Value> {
    private let semaphore = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var result: Value?
    private var completed = false

    func send(_ value: Value) {
        lock.withLock {
            guard !completed else { return }
            completed = true
            result = value
            semaphore.signal()
        }
    }

    func wait(milliseconds: Int = 5000) throws -> Value {
        let received = semaphore.wait(timeout: .now() + .milliseconds(milliseconds))
        return try lock.withLock {
            completed = true
            defer { result = nil }
            guard received == .success, let result else { throw PhoneError.order }
            return result
        }
    }
}

final class PhoneCryptoClient {
    private static let slots = CryptoPeer.Slots()
    private let connection: NSXPCConnection
    private let lost: () -> Void
    private let lock = NSLock()
    private var closed = false
    var available: Bool { lock.withLock { !closed } }
    // Diagnostic only. The peer check is the signing requirement, never a PID.
    var servicePID: pid_t { connection.processIdentifier }

    init(lost: @escaping () -> Void) throws {
        self.lost = lost
        let app = Bundle.main.bundleURL
        guard app.pathExtension == "app" else { throw PhoneError.binding }
        _ = try CryptoPeer.requirement(at: app, allowed: CryptoPeer.hosts)
        let reservation = try Self.slots.reserve()
        let slot = reservation.slot
        let service = app.appending(path: "Contents/XPCServices/\(slot.bundleName).xpc", directoryHint: .isDirectory)
        let requirement: String
        do { requirement = try CryptoPeer.requirement(at: service, allowed: [slot.rawValue]) }
        catch {
            Self.slots.release(reservation)
            throw error
        }
        connection = NSXPCConnection(serviceName: slot.rawValue)
        connection.remoteObjectInterface = NSXPCInterface(with: CryptoDiskRPC.self)
        connection.setCodeSigningRequirement(requirement)
        connection.interruptionHandler = { [weak self] in self?.invalidate() }
        connection.invalidationHandler = { [weak self] in
            Self.slots.release(reservation)
            self?.invalidate()
        }
        connection.resume()
    }

    private func remote(onError: @escaping () -> Void = {}) throws -> CryptoDiskRPC {
        guard !lock.withLock({ closed }), let proxy = connection.remoteObjectProxyWithErrorHandler({ [weak self] _ in
            self?.invalidate()
            onError()
        }) as? CryptoDiskRPC else { throw PhoneError.order }
        return proxy
    }

    func invalidate() {
        let first = lock.withLock {
            if closed { return false }
            closed = true
            return true
        }
        if first {
            connection.invalidate()
            lost()
        }
    }

    deinit { connection.invalidate() }

    func ticket() throws -> Data {
        let reply = DiskReply<Data?>()
        try requestTicket(reply.send)
        guard let id = try reply.wait(milliseconds: 1500), id.count == 32 else { throw PhoneError.binding }
        return id
    }

    func requestTicket(_ completion: @escaping (Data?) -> Void) throws {
        try remote().ticket(reply: completion)
    }

    func start(pin: PhonePin, identity: MacIdentity, header: Data, frame: Data, scheduled: ContinuousClock.Instant,
               connected: @escaping () -> Void) throws {
        let stamp = try CryptoPeer.timestamp(for: scheduled)
        try remote().begin(pin.material, address: pin.ipcAddress(), client: identity.publicKey, header: header,
                           proof: frame, first: stamp) { [weak self] binding in
            guard let self else { return }
            do {
                guard let binding, binding.count == 32, !self.lock.withLock({ self.closed }) else { throw PhoneError.binding }
                let hello = Data("GAD3".utf8) + Data(SHA256.hash(data: header)) + binding
                let signature = try identity.sign(hello)
                try self.remote().authenticate(signature) { [weak self] accepted in
                    if accepted { connected() } else { self?.invalidate() }
                }
            } catch { self.invalidate() }
        }
    }

    func renew(_ proof: Data, reply: @escaping (Bool) -> Void) throws {
        guard !proof.isEmpty else { throw PhoneError.proof }
        try remote().renew(proof, reply: reply)
    }

    func attach(_ descriptor: Int32) throws {
        let reply = DiskReply<Bool>()
        let duplicate = fcntl(descriptor, F_DUPFD_CLOEXEC, 0)
        guard duplicate >= 0 else { throw PhoneError.order }
        let file = FileHandle(fileDescriptor: duplicate, closeOnDealloc: true)
        defer { try? file.close() }
        try remote { reply.send(false) }.attach(file, reply: reply.send)
        guard try reply.wait(milliseconds: 500) else { throw PhoneError.order }
    }

    func transfer(offset: UInt64, length: Int, patch: Data?) throws -> Data {
        let reply = DiskReply<Data?>()
        let expected = patch == nil ? length : 0
        try remote { reply.send(nil) }.transfer(offset, length: length, patch: patch) { bytes in
            guard var response = bytes else { return reply.send(nil) }
            defer { response.wipeBlock() }
            guard response.count == expected, var output = try? PhoneMemory.buffer(count: expected) else {
                return reply.send(nil)
            }
            output.withUnsafeMutableBytes { _ = response.copyBytes(to: $0) }
            reply.send(output)
        }
        guard let output = try reply.wait() else { throw PhoneError.order }
        return output
    }

    func commit(finalize: Bool) throws {
        let start = ContinuousClock.now
        defer { BlockRequestTiming.reportCommit(since: start) }
        let reply = DiskReply<Bool>()
        try remote { reply.send(false) }.commit(finalize, reply: reply.send)
        guard try reply.wait() else { throw PhoneError.order }
    }
}

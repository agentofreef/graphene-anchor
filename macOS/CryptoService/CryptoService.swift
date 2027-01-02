import Darwin
import Foundation

struct LabError: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

private final class DiskSession: NSObject, CryptoDiskRPC {
    private weak var connection: NSXPCConnection?
    private let slots: CryptoPeer.Slots
    private var reservation: CryptoPeer.Slots.Reservation?
    private let state = NSLock()
    private let worker = DispatchQueue(label: "lab.crypto.disk", qos: .userInitiated)
    private var channel: KeyChannel?
    private var closed = false
    private var ticketID: Data?
    private var busy = false
    private enum Disk {
        case pages(PageCipher)
        case session(SessionDisk)
    }
    private var diskEngine: Disk?
    private var finalized = false

    init(_ connection: NSXPCConnection, slots: CryptoPeer.Slots) {
        self.connection = connection
        self.slots = slots
    }

    func close() {
        let active = state.withLock { () -> KeyChannel? in
            guard !closed else { return nil }
            closed = true
            if channel == nil, let reservation { slots.release(reservation) }
            defer { channel = nil }
            return channel
        }
        guard let active else { return }
        active.close()
        let retiring = active.sessionDisk
        if retiring {
            DispatchQueue.global(qos: .userInteractive).asyncAfter(deadline: .now() + .seconds(1)) {
                _exit(0)
            }
        }
        worker.async { [self] in
            diskEngine = nil
            // The GA05 process must die before a new key can occupy this service.
            if retiring { _exit(0) }
            if let reservation { slots.release(reservation) }
        }
    }

    private func abort() {
        close()
        connection?.invalidate()
    }

    private func active() throws -> KeyChannel {
        try state.withLock {
            guard !closed, let channel else { throw PhoneError.order }
            return channel
        }
    }

    func ticket(reply: @escaping (Data?) -> Void) {
        let id = state.withLock { () -> Data? in
            // A reconnect to a retiring process must fail before requesting
            // any phone approval, even if the old client already invalidated.
            guard !closed, reservation == nil, ticketID == nil, channel == nil,
                  let slot = try? slots.reserve() else { return nil }
            reservation = slot
            ticketID = try? PhoneProof.randomBytes()
            return ticketID
        }
        reply(id)
        if id == nil { abort() }
    }

    private func reserve() -> Bool {
        state.withLock {
            guard !closed, !busy, channel != nil else { return false }
            busy = true
            return true
        }
    }

    private func release() throws {
        try state.withLock {
            guard !closed, busy else { throw PhoneError.order }
            busy = false
        }
    }

    func begin(_ pin: Data, address: String, client: Data, header: Data, proof: Data, first: UInt64,
               reply: @escaping (Data?) -> Void) {
        do {
            guard pin.count == PhonePin.size, client.count == 65, header.count == 165,
                  proof.count <= PhoneProof.maximumResponse else { throw PhoneError.binding }
            let peer = try PhonePin(ipc: pin, address: address)
            let link = try state.withLock { () throws -> KeyChannel in
                guard !closed, channel == nil, reservation != nil, let ticketID,
                      header[69..<101].elementsEqual(ticketID) else { throw PhoneError.order }
                self.ticketID = nil
                let link = try KeyChannel(pin: peer, clientKey: client, header: header,
                                          frame: proof, timestamp: first) { [weak self] in self?.abort() }
                channel = link
                return link
            }
            worker.async { [self] in
                do { reply(try link.connect()) }
                catch { reply(nil); abort() }
            }
        } catch { reply(nil); abort() }
    }

    func authenticate(_ signature: Data, reply: @escaping (Bool) -> Void) {
        guard (8...72).contains(signature.count), reserve() else { reply(false); return abort() }
        worker.async { [self] in
            do {
                try active().authenticate(signature)
                try release()
                reply(true)
            } catch { reply(false); abort() }
        }
    }

    func renew(_ proof: Data, reply: @escaping (Bool) -> Void) {
        do {
            try active().renew(proof)
            reply(true)
        } catch { reply(false); abort() }
    }

    func attach(_ disk: FileHandle, reply: @escaping (Bool) -> Void) {
        guard reserve() else { reply(false); return abort() }
        worker.async { [self] in
            do {
                let link = try active()
                try link.check()
                var meta = stat()
                guard diskEngine == nil, !finalized, fstat(disk.fileDescriptor, &meta) == 0,
                      meta.st_uid == geteuid(), meta.st_nlink == 1,
                      fcntl(disk.fileDescriptor, F_GETFL) & O_ACCMODE == O_RDWR else { throw PhoneError.order }
                try PhoneMemory.disableCaching(disk.fileDescriptor)
                if link.sessionDisk {
                    diskEngine = .session(try SessionDisk(volume: link.volume, file: disk,
                                                        creating: link.creating, source: link))
                } else {
                    diskEngine = .pages(try PageCipher(volume: link.volume, file: disk))
                }
                try link.check()
                try release()
                reply(true)
            } catch { reply(false); abort() }
        }
    }

    func transfer(_ offset: UInt64, length: Int, patch: Data?, reply: @escaping (Data?) -> Void) {
        guard (1...1_048_576).contains(length), patch == nil || patch?.count == length, reserve()
        else { reply(nil); return abort() }
        worker.async { [self] in
            do {
                let link = try active()
                guard !finalized, let diskEngine else { throw PhoneError.order }
                var output: Data
                switch diskEngine {
                case .pages(let cipher):
                    output = try cipher.transfer(offset: offset, length: length, patch: patch,
                                                 exchange: link.exchange, check: link.check)
                case .session(let disk):
                    output = try disk.transfer(offset: offset, length: length, patch: patch)
                }
                defer { output.wipeBlock() }
                try link.check()
                try release()
                reply(output)
            } catch { reply(nil); abort() }
        }
    }

    func commit(_ finalize: Bool, reply: @escaping (Bool) -> Void) {
        guard reserve() else { reply(false); return abort() }
        worker.async { [self] in
            do {
                let link = try active()
                guard !finalized, let diskEngine, !finalize || link.creating else { throw PhoneError.order }
                switch diskEngine {
                case .pages(let cipher):
                    try cipher.commit(finalize: finalize, exchange: link.exchange, check: link.check)
                case .session(let disk):
                    if finalize {
                        try disk.finalize()
                        try link.finalizeSessionDisk()
                    } else {
                        try disk.commit()
                    }
                }
                try link.check()
                finalized = finalize
                try release()
                reply(true)
            } catch { reply(false); abort() }
        }
    }
}

@main
private final class CryptoService: NSObject, NSXPCListenerDelegate {
    private let serviceHash: String
    private let slot: CryptoPeer.Slot
    private let slots: CryptoPeer.Slots

    private init(slot: CryptoPeer.Slot, serviceHash: String) {
        self.slot = slot
        slots = CryptoPeer.Slots(allowed: [slot])
        self.serviceHash = serviceHash
        super.init()
    }

    static func main() {
        do {
            try PhoneMemory.prepare()
            let bundle = Bundle.main.bundleURL
            guard let identifier = Bundle.main.bundleIdentifier, let slot = CryptoPeer.Slot(rawValue: identifier),
                  bundle.deletingLastPathComponent().lastPathComponent == "XPCServices" else {
                throw PhoneError.binding
            }
            let signed = try CryptoPeer.signature(at: bundle, allowed: [slot.rawValue])
            let service = CryptoService(slot: slot, serviceHash: signed.hash)
            let listener = NSXPCListener.service()
            listener.delegate = service
            withExtendedLifetime(service) { listener.resume() }
        } catch { _exit(78) }
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        guard connection.effectiveUserIdentifier == geteuid() else { return false }
        connection.setCodeSigningRequirement("""
        (identifier "local.grapheneanchor.GrapheneAnchorLab" or identifier "local.grapheneanchor.InstallLab") \
        and info[GrapheneAnchorLabBuilder] = "macOS/lab" and entitlement[com.apple.security.virtualization] exists \
        and info[\(slot.hashKey)] = "\(serviceHash)" \
        and !entitlement["com.apple.security.get-task-allow"] exists \
        and !entitlement["com.apple.security.cs.disable-library-validation"] exists
        """)
        let session = DiskSession(connection, slots: slots)
        connection.exportedInterface = NSXPCInterface(with: CryptoDiskRPC.self)
        connection.exportedObject = session
        connection.invalidationHandler = { session.close() }
        connection.interruptionHandler = { [weak connection] in
            session.close()
            connection?.invalidate()
        }
        connection.resume()
        return true
    }
}

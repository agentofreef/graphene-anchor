import Darwin
import Foundation
import Security

@objc(GAEncryptedDisk)
protocol CryptoDiskRPC {
    func ticket(reply: @escaping (Data?) -> Void)
    func begin(_ pin: Data, address: String, client: Data, header: Data, proof: Data, first: UInt64,
               reply: @escaping (Data?) -> Void)
    func authenticate(_ signature: Data, reply: @escaping (Bool) -> Void)
    func renew(_ proof: Data, reply: @escaping (Bool) -> Void)
    func attach(_ disk: FileHandle, reply: @escaping (Bool) -> Void)
    func transfer(_ offset: UInt64, length: Int, patch: Data?, reply: @escaping (Data?) -> Void)
    func commit(_ finalize: Bool, reply: @escaping (Bool) -> Void)
}

enum CryptoPeer {
    enum Slot: String, CaseIterable, Sendable {
        case primary = "local.grapheneanchor.crypto"
        case secondary = "local.grapheneanchor.crypto2"

        var bundleName: String { self == .primary ? "GrapheneAnchorCrypto" : "GrapheneAnchorCrypto2" }
        var hashKey: String { bundleName + "Hash" }
    }

    // The host reserves one signed service per disk. Each service independently
    // enforces a single active key channel until all of its work is retired.
    final class Slots: @unchecked Sendable {
        struct Reservation: Sendable {
            let slot: Slot
            fileprivate let id = UUID()
        }
        private let lock = NSLock()
        private let allowed: [Slot]
        private var busy: [Slot: UUID] = [:]

        init(allowed: [Slot] = Slot.allCases) { self.allowed = allowed }

        func reserve() throws -> Reservation {
            try lock.withLock {
                guard let slot = allowed.first(where: { busy[$0] == nil }) else { throw PhoneError.order }
                let reservation = Reservation(slot: slot)
                busy[slot] = reservation.id
                return reservation
            }
        }

        func release(_ reservation: Reservation) {
            lock.withLock {
                if busy[reservation.slot] == reservation.id { busy[reservation.slot] = nil }
            }
        }
    }

    static let hosts = ["local.grapheneanchor.GrapheneAnchorLab", "local.grapheneanchor.InstallLab"]

    static func signature(at bundle: URL, allowed: [String]) throws -> (identifier: String, hash: String) {
        var code: SecStaticCode?
        var info: CFDictionary?
        let flags = SecCSFlags(rawValue: 0)
        guard SecStaticCodeCreateWithPath(bundle as CFURL, flags, &code) == errSecSuccess, let code,
              SecStaticCodeCheckValidity(code, flags, nil) == errSecSuccess,
              SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let fields = info as? [String: Any],
              let identifier = fields[kSecCodeInfoIdentifier as String] as? String, allowed.contains(identifier),
              let options = fields[kSecCodeInfoFlags as String] as? UInt32, options & 0x10000 != 0,
              let hash = fields[kSecCodeInfoUnique as String] as? Data, hash.count == 20,
              let grants = fields[kSecCodeInfoEntitlementsDict as String] as? [String: Any],
              grants["com.apple.security.get-task-allow"] == nil else { throw PhoneError.binding }
        if let service = Slot(rawValue: identifier) {
            guard bundle.lastPathComponent == service.bundleName + ".xpc" else { throw PhoneError.binding }
            guard grants["com.apple.security.app-sandbox"] as? Bool == true,
                  grants["com.apple.security.network.client"] as? Bool == true,
                  grants.count == 2 else { throw PhoneError.binding }
        }
        return (identifier, hash.map { String(format: "%02x", $0) }.joined())
    }

    static func requirement(at bundle: URL, allowed: [String]) throws -> String {
        let code = try signature(at: bundle, allowed: allowed)
        if let service = Slot(rawValue: code.identifier) {
            guard Bundle.main.object(forInfoDictionaryKey: service.hashKey) as? String == code.hash else {
                throw PhoneError.binding
            }
        }
        return "identifier \"\(code.identifier)\" and cdhash H\"\(code.hash)\""
    }

    static func timestamp(for start: ContinuousClock.Instant) throws -> UInt64 {
        let now = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)
        let delay = ContinuousClock.now - start
        guard delay >= .zero, delay < PhoneTiming.responseLimit else { throw PhoneError.order }
        let elapsed = UInt64(delay / .nanoseconds(1))
        guard elapsed < now else { throw PhoneError.order }
        return now - elapsed
    }

    static func start(at timestamp: UInt64) throws -> ContinuousClock.Instant {
        let instant = ContinuousClock.now
        let now = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)
        guard timestamp <= now, now - timestamp < 1_000_000_000 else { throw PhoneError.order }
        return instant - .nanoseconds(now - timestamp)
    }
}

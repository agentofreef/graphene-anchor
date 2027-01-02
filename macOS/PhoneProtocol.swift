import CryptoKit
import Foundation
import Security

enum PhoneError: String, LocalizedError {
    case pairing = "配对资料无效，请核对 Android 测试端。"
    case binding = "无法确认加密连接，已拒绝授权。"
    case challenge = "无法生成新的验证请求。"
    case order = "验证顺序异常或会话已失效。"
    case continuation = "限时后台验证期间只能继续已批准的操作。请解锁安全机并恢复普通验证后重试。"
    case presenceTimeout = "未能及时获得安全机的新验证，请确认手机已解锁后重试。"
    case proof = "手机应答的会话、序号或签名不匹配。"

    var errorDescription: String? { rawValue }
}

// BLE endpoints belong to a live connection only. Never use the simulator's
// fixed loopback ports for a stored Bluetooth identity.
struct BluetoothPorts: Equatable {
    let control: UInt16
    let data: UInt16

    init(control: UInt16, data: UInt16) throws {
        guard control != data, [control, data].allSatisfy({ $0 >= 1024 && $0 != 39443 && $0 != 39444 }) else {
            throw PhoneError.binding
        }
        self.control = control
        self.data = data
    }
}

struct PhonePin {
    static let size = 97
    let certificateHash: Data
    let signingKey: P256.Signing.PublicKey
    private(set) var isBluetooth = false
    private(set) var bluetoothPorts: BluetoothPorts?

    var isSimulator: Bool { !isBluetooth }
    private static let simulatorAddress = "127.0.0.1"
    var material: Data { certificateHash + signingKey.x963Representation }
    var fingerprint: Data { Data(SHA256.hash(data: material)) }

    func matchesCertificate(_ bytes: Data) -> Bool {
        Data(SHA256.hash(data: bytes)) == certificateHash
    }

    // Only the simulator uses bare material as its stored pin.
    init(_ bytes: Data) throws {
        guard bytes.count == Self.size, bytes.suffix(65).first == 4,
              let key = try? P256.Signing.PublicKey(x963Representation: bytes.suffix(65)),
              key.x963Representation == bytes.suffix(65) else {
            throw PhoneError.pairing
        }
        certificateHash = bytes.prefix(32)
        signingKey = key
    }

    init(bluetooth bytes: Data, ports: BluetoothPorts? = nil) throws {
        try self.init(bytes)
        isBluetooth = true
        bluetoothPorts = ports
    }

    func ipcAddress() throws -> String {
        if isSimulator { return Self.simulatorAddress }
        guard let ports = bluetoothPorts else { throw PhoneError.binding }
        return "ble:\(ports.control):\(ports.data)"
    }

    init(ipc bytes: Data, address: String) throws {
        if address == Self.simulatorAddress {
            try self.init(bytes)
            return
        }
        guard address.utf8.count <= 15, address.hasPrefix("ble:") else { throw PhoneError.binding }
        let parts = address.split(separator: ":", omittingEmptySubsequences: false)
        guard parts.count == 3, let control = UInt16(parts[1]), let data = UInt16(parts[2]),
              address == "ble:\(control):\(data)" else { throw PhoneError.binding }
        try self.init(bluetooth: bytes, ports: BluetoothPorts(control: control, data: data))
    }
}

enum MacInfoFrame {
    private static let allowed: Set<String> = [
        "model", "modelIdentifier", "chip", "memory", "bootVolume", "serial", "osVersion",
        "firmware", "bootUUID", "secureBoot", "sip", "ssv", "ctrr", "bootArgs", "kernelExtensions",
        "userMDM", "depMDM", "fileVault"
    ]

    static func encode(_ fields: [String: String]) throws -> Data {
        guard !fields.isEmpty, fields.allSatisfy({ key, value in
            allowed.contains(key) && (1...256).contains(value.utf8.count) &&
                value.rangeOfCharacter(from: .controlCharacters.union(.newlines)) == nil
        }) else { throw PhoneError.binding }
        let bytes = try JSONEncoder().encode(fields)
        guard bytes.count <= 4096 else { throw PhoneError.binding }
        var message = Data("INF1".utf8)
        withUnsafeBytes(of: UInt16(bytes.count).bigEndian) { message.append(contentsOf: $0) }
        message.append(bytes)
        return message
    }
}

enum PhonePermission: UInt8 {
    case diagnostic = 1, createVolume, openVolume, pair, protectFile, previewFile, exportFiles, presence
    case createLocal = 9, openLocal = 10
    case createSession = 11, openSession = 12
    case importToGuest = 13, exportFromGuest = 14, attachUSB = 15, shareFolder = 16
    case exportVolume = 17, restoreVolume = 18

    var isBackup: Bool { self == .exportVolume || self == .restoreVolume }
    var needsData: Bool { isCreatingDisk || isOpeningDisk || isFile }
    var isWorkspaceOperation: Bool {
        self == .importToGuest || self == .exportFromGuest || self == .attachUSB || self == .shareFolder
    }
    var requiresManifest: Bool { isFile || isWorkspaceOperation || isBackup }
    var locksOnDenial: Bool { isBackup || isWorkspaceOperation || self == .protectFile || self == .exportFiles }
    var isFile: Bool { self == .protectFile || self == .previewFile || self == .exportFiles }
    var isSessionDisk: Bool { self == .createSession || self == .openSession }
    var isLocalDisk: Bool { isSessionDisk || self == .createLocal || self == .openLocal }
    var isOpeningDisk: Bool { self == .openVolume || self == .openLocal || self == .openSession }
    var isCreatingDisk: Bool { self == .createVolume || self == .createLocal || self == .createSession }
    var permitsContinuation: Bool { self == .presence || isOpeningDisk || isCreatingDisk }
}

enum PhoneTiming {
    static let period = Duration.seconds(2)
    static let responseLimit = Duration.seconds(1)
    static let maximumContinuation = Duration.seconds(3 * 60 * 60)
}

struct PhoneProof {
    static let signedLength = 206
    static let maximumResponse = signedLength + 1 + 85 + 2 * (1 + 72)
    static let manualEnrollment = Data(SHA256.hash(data: Data("GrapheneAnchor/enroll".utf8)))
    let header: Data
    let hello: Data
    let code: String
    private let key: P256.Signing.PublicKey
    private let permission: PhonePermission
    private var sequence: UInt64 = 0
    private var challenge: (request: Data, deadline: ContinuousClock.Instant)?
    private var firstScheduled: ContinuousClock.Instant?
    private var buffered = Data()
    private var verifiedTemporaryKey: P256.Signing.PublicKey?
    private(set) var latestRevision: Int64 = 0
    private var activeBody: Data?
    private(set) var continuationDeadline: ContinuousClock.Instant?
    private var invalid = false
    private(set) var signedRound = Data()

    #if !LAB_CRYPTO_SERVICE
    private var backupLength: Int?
    private var backupMetadata: Data?

    init(pin: PhonePin, workspace: Data, binding: Data, permission: PhonePermission,
         identity: MacIdentity, manifest: Data, sessionID: Data? = nil) throws {
        guard workspace.count == 32, binding.count == 32, identity.publicKey.count == 65,
              manifest.count <= 16_384, permission.requiresManifest == !manifest.isEmpty,
              !permission.requiresManifest || Data(SHA256.hash(data: manifest)) == workspace else { throw PhoneError.binding }
        if permission.isBackup {
            backupLength = try PhoneBackupManifest.resultLength(for: manifest, permission: permission,
                                                               identity: identity, pin: pin)
        }
        key = pin.signingKey
        self.permission = permission
        var bytes = Data("GA03".utf8)
        bytes.append(permission.rawValue)
        bytes.append(contentsOf: SHA256.hash(data: key.x963Representation))
        bytes.append(workspace)
        let session = try sessionID ?? Self.randomBytes()
        guard session.count == 32, session.contains(where: { $0 != 0 }),
              sessionID == nil || permission.isLocalDisk else { throw PhoneError.binding }
        bytes.append(session)
        bytes.append(binding)
        bytes.append(contentsOf: SHA256.hash(data: identity.publicKey))
        header = bytes
        let signature = try identity.sign(header)
        guard (8...72).contains(signature.count) else { throw PhoneError.binding }
        bytes.append(identity.publicKey)
        bytes.append(UInt8(signature.count))
        bytes.append(signature)
        withUnsafeBytes(of: UInt16(manifest.count).bigEndian) { bytes.append(contentsOf: $0) }
        bytes.append(manifest)
        hello = bytes
        code = SHA256.hash(data: header).prefix(4).map { String(format: "%02X", $0) }.joined()
    }

    // GVC1 replaces ALLOW only. The ordinary proof still starts at sequence 1.
    mutating func receiveBackup(_ fragment: Data) throws -> Bool {
        do {
            guard !invalid, sequence == 0, let length = backupLength, !fragment.isEmpty,
                  fragment.count <= 3 + length + 1 + 72 - buffered.count else { throw PhoneError.order }
            buffered.append(fragment)
            let prefix = Data([1, UInt8(length >> 8), UInt8(truncatingIfNeeded: length)])
            guard prefix.starts(with: buffered.prefix(3)) else { throw PhoneError.proof }
            let index = 3 + length
            guard let end = try signatureEnd(at: index) else { return false }
            guard buffered.count == end else { throw PhoneError.proof }
            var message = Data("GVC1".utf8)
            message.append(contentsOf: SHA256.hash(data: header))
            message.append(buffered[1..<index])
            try verifySignature(at: index, end: end, using: key, message: message)
            backupMetadata = Data(buffered[3..<index])
            backupLength = nil
            buffered.removeAll()
            return true
        } catch {
            invalid = true
            throw error
        }
    }

    mutating func takeBackupMetadata() throws -> Data {
        guard !invalid, sequence > 0, sequence > 1 || challenge == nil,
              let backupMetadata else { throw PhoneError.order }
        self.backupMetadata = nil
        return backupMetadata
    }
    #endif

    init(witnessing header: Data, pin: PhonePin, clientKey: Data) throws {
        guard header.count == 165, header.starts(with: Data("GA03".utf8)),
              let permission = PhonePermission(rawValue: header[4]), permission.isLocalDisk,
              header[5..<37].elementsEqual(SHA256.hash(data: pin.signingKey.x963Representation)),
              header[133..<165].elementsEqual(SHA256.hash(data: clientKey)),
              (try? P256.Signing.PublicKey(x963Representation: clientKey)) != nil,
              [37, 69, 101].allSatisfy({ start in header[start..<(start + 32)].contains { $0 != 0 } })
        else { throw PhoneError.binding }
        self.header = header
        self.permission = permission
        key = pin.signingKey
        hello = Data()
        code = ""
    }

    mutating func witness(_ signed: Data, first: ContinuousClock.Instant) throws -> ContinuousClock.Instant {
        guard !invalid, signed.count > Self.signedLength, signed.count <= Self.maximumResponse,
              permission.isLocalDisk, sequence < UInt64(Int32.max),
              firstScheduled == nil || firstScheduled == first else { throw PhoneError.proof }
        let scheduled = first + PhoneTiming.period * Int(sequence)
        let now = ContinuousClock.now
        guard scheduled <= now, now < responseDeadline(for: scheduled) else { throw PhoneError.order }
        firstScheduled = first
        sequence += 1
        var prefix = header
        withUnsafeBytes(of: sequence.bigEndian) { prefix.append(contentsOf: $0) }
        guard signed.starts(with: prefix) else { throw PhoneError.proof }
        challenge = (Data(signed.prefix(Self.signedLength - 1)), responseDeadline(for: scheduled))
        try consume(signed)
        return responseDeadline(for: scheduled + PhoneTiming.period)
    }

    static func randomBytes() throws -> Data {
        var bytes = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else {
            throw PhoneError.challenge
        }
        return Data(bytes)
    }

    func responseDeadline(for scheduled: ContinuousClock.Instant) -> ContinuousClock.Instant {
        let limit = scheduled + PhoneTiming.responseLimit
        return min(limit, continuationDeadline ?? limit)
    }

    mutating func issue(at scheduled: ContinuousClock.Instant) throws -> Data {
        #if !LAB_CRYPTO_SERVICE
        guard backupLength == nil else { throw PhoneError.order }
        #endif
        let deadline = responseDeadline(for: scheduled)
        guard !invalid, challenge == nil, sequence < UInt64(Int64.max),
              scheduled <= ContinuousClock.now, ContinuousClock.now < deadline else {
            invalid = true
            challenge = nil
            throw PhoneError.order
        }
        invalid = true
        if sequence == 0 { firstScheduled = scheduled }
        sequence += 1
        var request = header
        withUnsafeBytes(of: sequence.bigEndian) { request.append(contentsOf: $0) }
        request.append(try Self.randomBytes())
        challenge = (request, deadline)
        invalid = false
        return request
    }

    func matchesPrefix(_ bytes: Data) -> Bool {
        guard !invalid, let challenge, ContinuousClock.now < challenge.deadline else { return false }
        return (challenge.request + Data([1])).starts(with: bytes.prefix(Self.signedLength))
    }

    mutating func consume(_ response: Data) throws {
        guard try receive(response) else {
            invalid = true
            throw PhoneError.proof
        }
    }

    mutating func receive(_ fragment: Data) throws -> Bool {
        do {
            guard !invalid, let challenge, !fragment.isEmpty,
                  fragment.count <= Self.maximumResponse - buffered.count else { throw PhoneError.order }
            buffered.append(fragment)
            guard matchesPrefix(buffered) else { throw PhoneError.proof }
            guard buffered.count > Self.signedLength else { return false }
            if buffered[Self.signedLength] == 0 {
                guard sequence > 1, permission.permitsContinuation, let firstScheduled else { throw PhoneError.proof }
                guard try verifyContinuation(from: firstScheduled) else { return false }
            } else {
                guard let end = try signatureEnd(at: Self.signedLength) else { return false }
                guard buffered.count == end else { throw PhoneError.proof }
                try verifySignature(at: Self.signedLength, end: end, using: key, message: buffered.prefix(Self.signedLength))
                activeBody = nil
                continuationDeadline = nil
            }
            guard ContinuousClock.now < challenge.deadline else { throw PhoneError.proof }
            if permission.isLocalDisk { signedRound = buffered }
            self.challenge = nil
            verifiedTemporaryKey = nil
            buffered.removeAll()
            return true
        } catch {
            invalid = true
            self.challenge = nil
            throw error
        }
    }

    private func signatureEnd(at index: Int) throws -> Int? {
        guard buffered.count > index else { return nil }
        let size = Int(buffered[index])
        guard (8...72).contains(size),
              buffered.count <= index + 1 || buffered[index + 1] == 0x30,
              buffered.count <= index + 2 || buffered[index + 2] == size - 2 else { throw PhoneError.proof }
        let end = index + 1 + size
        return buffered.count >= end ? end : nil
    }

    private func verifySignature(at index: Int, end: Int, using signer: P256.Signing.PublicKey, message: Data) throws {
        let bytes = buffered[(index + 1)..<end]
        guard let signature = try? P256.Signing.ECDSASignature(derRepresentation: bytes),
              signature.derRepresentation == bytes, signer.isValidSignature(signature, for: message) else {
            throw PhoneError.proof
        }
    }

    private mutating func verifyContinuation(from start: ContinuousClock.Instant) throws -> Bool {
        let bodyStart = Self.signedLength + 1
        let bodyEnd = bodyStart + 85
        guard Data("GAB1".utf8).starts(with: buffered.dropFirst(bodyStart).prefix(4)) else { throw PhoneError.proof }
        guard buffered.count >= bodyEnd else { return false }
        let body = buffered[bodyStart..<bodyEnd]
        let revision = body.dropFirst(4).prefix(8).reduce(Int64.zero) { ($0 << 8) | Int64($1) }
        let offset = body.dropFirst(12).prefix(8).reduce(Int64.zero) { ($0 << 8) | Int64($1) }
        let point = body.suffix(65)
        let elapsed = ContinuousClock.now - start
        guard revision > 0, revision > latestRevision || (revision == latestRevision && body == activeBody),
              point.first == 4, offset > 0, .milliseconds(offset) > elapsed,
              .milliseconds(offset) <= elapsed + PhoneTiming.maximumContinuation else { throw PhoneError.proof }
        guard let liveIndex = try signatureEnd(at: bodyEnd) else { return false }
        if verifiedTemporaryKey == nil {
            try verifySignature(at: bodyEnd, end: liveIndex, using: key, message: body + header)
            guard let temporary = try? P256.Signing.PublicKey(x963Representation: point),
                  temporary.x963Representation == point else { throw PhoneError.proof }
            verifiedTemporaryKey = temporary
        }
        guard let temporary = verifiedTemporaryKey, let end = try signatureEnd(at: liveIndex) else { return false }
        guard buffered.count == end else { throw PhoneError.proof }
        try verifySignature(at: liveIndex, end: end, using: temporary, message: body + buffered.prefix(Self.signedLength))
        let until = start + .milliseconds(offset)
        guard ContinuousClock.now < until else { throw PhoneError.proof }
        latestRevision = revision
        activeBody = body
        continuationDeadline = until
        return true
    }
}

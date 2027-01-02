import CryptoKit
import Foundation

struct PhoneBackupManifest {
    let permission: PhonePermission
    let digest: Data
    let bytes: Data

    private static let magic = Data("GAV1".utf8)
    private static let contextSize = 176
    private static let logicalSize: UInt64 = 138_110_042_112
    private static let overhead = 12 + 16 // GCM IV and authentication tag

    init(exporting: Bool, context: Data, path: String, metadata: Data,
         identity: MacIdentity, pin: PhonePin) throws {
        permission = exporting ? .exportVolume : .restoreVolume
        guard context.count == Self.contextSize, (1...1023).contains(path.utf8.count),
              metadata.count <= 4096 + Self.overhead else { throw PhoneError.binding }
        var message = Self.magic
        message.append(permission.rawValue)
        message.append(context)
        withUnsafeBytes(of: UInt16(path.utf8.count).bigEndian) { message.append(contentsOf: $0) }
        message.append(contentsOf: path.utf8)
        withUnsafeBytes(of: UInt16(metadata.count).bigEndian) { message.append(contentsOf: $0) }
        message.append(metadata)
        _ = try Self.resultLength(for: message, permission: permission, identity: identity, pin: pin)
        bytes = message
        digest = Data(SHA256.hash(data: message))
    }

    // connect accepts raw manifests. Check the exact bytes again before signing,
    // including the peers actually selected for this TLS connection.
    static func resultLength(for bytes: Data, permission: PhonePermission,
                             identity: MacIdentity, pin: PhonePin) throws -> Int {
        guard permission.isBackup, bytes.starts(with: magic + Data([permission.rawValue])),
              bytes.count >= 5 + contextSize + 4 else { throw PhoneError.binding }
        let context = Data(bytes.dropFirst(5).prefix(contextSize))
        let created = context[128..<136].reduce(UInt64.zero) { ($0 << 8) | UInt64($1) }
        let size = context[136..<144].reduce(UInt64.zero) { ($0 << 8) | UInt64($1) }
        guard [0, 32, 64, 96, 144].allSatisfy({ start in
            context[start..<(start + 32)].contains { $0 != 0 }
        }), context[32..<64].elementsEqual(SHA256.hash(data: identity.publicKey)),
            context[64..<96] == pin.fingerprint, (1...253_402_300_799).contains(created), size == logicalSize
        else { throw PhoneError.binding }

        let fields = bytes.dropFirst(5 + contextSize)
        let length = fields.prefix(2).reduce(0) { ($0 << 8) | Int($1) }
        guard (1...1023).contains(length), fields.count >= length + 4,
              let path = String(data: fields.dropFirst(2).prefix(length), encoding: .utf8),
              path.utf8.first == 47, path.hasSuffix(".gabackup"),
              !path.unicodeScalars.contains(where: {
                  $0 == ":" || $0 == "\\" ||
                      [.control, .format, .lineSeparator, .paragraphSeparator].contains($0.properties.generalCategory)
              }) else { throw PhoneError.binding }
        // Match TransferWire and Android even when a combining mark follows a slash.
        for part in path.utf8.dropFirst().split(separator: 47, omittingEmptySubsequences: false) {
            guard !part.isEmpty, !part.elementsEqual(".".utf8), !part.elementsEqual("..".utf8)
            else { throw PhoneError.binding }
        }

        let metadata = fields.dropFirst(2 + length)
        let count = metadata.prefix(2).reduce(0) { ($0 << 8) | Int($1) }
        let exporting = permission == .exportVolume
        let plain = exporting ? count : count - overhead
        guard metadata.count == count + 2, (1...4096).contains(plain) else { throw PhoneError.binding }
        return exporting ? plain + overhead : plain
    }
}

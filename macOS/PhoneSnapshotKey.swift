import CryptoKit
import Foundation

// Not part of the NBD export. The private key is an encrypted volume record,
// never a standalone file. The running workspace retains only the public key.
enum PhoneSnapshotKey {
    static let pageSize = 16 * 1024
    static let offset = UInt64(PhoneStorage.slotSize) - UInt64(pageSize)
    private static let magic = Data("GASKEY01".utf8)

    static func provision(in storage: BlockStorage, check: () throws -> Void) throws -> Curve25519.KeyAgreement.PublicKey {
        try check()
        let key = Curve25519.KeyAgreement.PrivateKey()
        var raw = key.rawRepresentation
        defer { raw.wipeBlock() }
        var page = try PhoneMemory.buffer(count: pageSize)
        defer { page.wipeBlock() }
        guard raw.count == 32 else { throw PhoneError.order }
        page.withUnsafeMutableBytes { bytes in
            _ = magic.copyBytes(to: bytes)
            raw.withUnsafeBytes { bytes[magic.count..<(magic.count + 32)].copyBytes(from: $0) }
        }
        try check()
        try storage.write(offset: offset, data: page)
        try storage.flush()
        try check()
        return key.publicKey
    }

    static func withRecipient(in storage: BlockStorage, check: () throws -> Void,
                              restore: (Curve25519.KeyAgreement.PrivateKey) throws -> Void) throws -> Curve25519.KeyAgreement.PublicKey {
        try check()
        var page = try storage.read(offset: offset, length: pageSize)
        defer { page.wipeBlock() }
        try check()
        guard page.count == pageSize, page.starts(with: magic),
              page.dropFirst(magic.count + 32).allSatisfy({ $0 == 0 }) else { throw PhoneError.order }
        let key = try page.withUnsafeBytes { (bytes: UnsafeRawBufferPointer) in
            let raw = UnsafeRawBufferPointer(rebasing: bytes[magic.count..<(magic.count + 32)])
            guard raw.contains(where: { $0 != 0 }) else { throw PhoneError.order }
            return try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: raw)
        }
        page.wipeBlock()
        try check()
        try restore(key)
        try check()
        return key.publicKey
    }
}

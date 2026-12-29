import CommonCrypto
import CryptoKit
import Foundation

enum WorkspacePassword {
    private static let saltSize = 16
    private static let digestSize = 32

    static func verify(_ password: String, against check: Data?) throws {
        guard let check else { return }
        guard check.count == saltSize + digestSize else { throw LabError("密码校验数据无效。") }
        let candidate = try digest(password, salt: Array(check.prefix(saltSize)))
        let matches = candidate.withUnsafeBytes { actual in
            check.suffix(digestSize).withUnsafeBytes { expected in
                timingsafe_bcmp(actual.baseAddress!, expected.baseAddress!, digestSize) == 0
            }
        }
        guard matches else { throw LabError("工作区密码不正确。") }
    }

    private static func digest(_ password: String, salt: [UInt8]) throws -> Data {
        let normalized = password.precomposedStringWithCanonicalMapping
        guard !normalized.isEmpty, normalized.utf8.count <= 1024 else {
            throw LabError("请输入工作区密码，最多 1024 个 UTF-8 字节。")
        }
        var output = Data(count: digestSize)
        defer { output.resetBytes(in: 0..<digestSize) }
        let status = output.withUnsafeMutableBytes { bytes in
            normalized.withCString { input in
                CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), input, normalized.utf8.count,
                                     salt, salt.count, CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                                     600_000, bytes.bindMemory(to: UInt8.self).baseAddress, digestSize)
            }
        }
        guard status == kCCSuccess else { throw LabError("无法校验工作区密码。") }
        return Data(SHA256.hash(data: output))
    }
}

import CryptoKit
import Foundation

// Only this bounded manifest is sent over the independent phone control
// connection. Its digest occupies the resource field in the signed GA03 header.
struct WorkspaceManifest: Sendable {
    struct Entry: Sendable {
        let size: UInt64
        let source: String
        let destination: String
        let digest: Data
    }

    let permission: PhonePermission
    let bytes: Data
    let digest: Data
    let diskHeader: Data
    let volume: Data

    init(_ permission: PhonePermission, volume: Data, diskHeader: Data, entries: [Entry],
         nonce: Data? = nil) throws {
        let salt = try nonce ?? PhoneProof.randomBytes()
        guard permission.isWorkspaceOperation, (1...64).contains(entries.count),
              [volume, diskHeader, salt].allSatisfy({ $0.count == 32 && $0.contains { $0 != 0 } })
        else { throw PhoneError.binding }
        var encoded = Data("GAX1".utf8) + Data([permission.rawValue]) + volume + diskHeader + salt
        func number<N: FixedWidthInteger>(_ value: N) {
            withUnsafeBytes(of: value.bigEndian) { encoded.append(contentsOf: $0) }
        }
        func field(_ value: String) throws {
            guard (1...1023).contains(value.utf8.count),
                  !value.unicodeScalars.contains(where: {
                      [.control, .format, .lineSeparator, .paragraphSeparator].contains($0.properties.generalCategory) ||
                      "\\:".unicodeScalars.contains($0)
                  }) else { throw PhoneError.binding }
            number(UInt16(value.utf8.count))
            encoded.append(contentsOf: value.utf8)
        }
        func filename(_ path: String) throws -> Data {
            let parts = path.utf8.dropFirst().split(separator: 47, omittingEmptySubsequences: false)
            guard path.utf8.first == 47, let last = parts.last,
                  parts.allSatisfy({ !$0.isEmpty && !$0.elementsEqual(".".utf8) && !$0.elementsEqual("..".utf8) })
            else { throw PhoneError.binding }
            return Data(last)
        }
        number(UInt16(entries.count))
        var destinations = Set<String>()
        var total: UInt64 = 0
        for entry in entries {
            guard entry.size <= UInt64(Int64.max) - total else { throw PhoneError.binding }
            total += entry.size
            if permission == .attachUSB {
                guard entries.count == 1, entry.size == 0, entry.digest.isEmpty, entry.destination == "虚拟机",
                      entry.source.wholeMatch(of: #/USB [^/·]+ · VID [a-fA-F0-9]{4} PID [a-fA-F0-9]{4} · 实例 [a-fA-F0-9-]{36}/#) != nil,
                      let suffix = entry.source.split(separator: " ").last, let id = UUID(uuidString: String(suffix)),
                      id.uuidString != "00000000-0000-0000-0000-000000000000" else { throw PhoneError.binding }
            } else {
                guard entry.digest.count == 32, entry.digest.contains(where: { $0 != 0 }),
                      try filename(entry.source) == filename(entry.destination),
                      destinations.insert(entry.destination.lowercased()).inserted else { throw PhoneError.binding }
                if permission == .shareFolder {
                    let name = String(decoding: try filename(entry.source), as: UTF8.self)
                    guard entries.count == 1, entry.size == 0,
                          name.lowercased() != "工作区文件传输.app", name.lowercased() != "工作区设置.app",
                          name.lowercased() != "工作区监测.app",
                          entry.destination.utf8.elementsEqual(("/My Shared Files/" + name).utf8)
                    else { throw PhoneError.binding }
                }
            }
            number(entry.size)
            encoded.append(entry.digest)
            try field(entry.source)
            try field(entry.destination)
            guard encoded.count <= 16_384 else { throw LabError("文件清单过长，请分批传输。") }
        }
        self.permission = permission
        self.volume = volume
        self.diskHeader = diskHeader
        bytes = encoded
        digest = Data(SHA256.hash(data: encoded))
    }
}

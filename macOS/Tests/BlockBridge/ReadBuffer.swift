import Foundation

func checkReadBuffers() throws {
    let limit = 1 << 20
    for length in [4096, limit] {
        var source = try PhoneMemory.buffer(count: length)
        source[0] = 0x5a
        for reuse in [false, true] {
            var result = Data()
            try PhoneStorage.readBatches(length: length, reuseLockedBatch: reuse, into: &result) { start, size in
                guard start == 0, size == length else { throw LabError("Unexpected single read range") }
                return source
            }
            let shared = source.withUnsafeBytes { bytes in
                result.withUnsafeBytes { $0.baseAddress == bytes.baseAddress }
            }
            guard shared == reuse, result == source, result.first == 0x5a else {
                throw LabError("Read buffer length \(length), expected reuse \(reuse), observed \(shared)")
            }
        }
    }

    for size in [4095, 4097] {
        var result = Data()
        do {
            try PhoneStorage.readBatches(length: 4096, reuseLockedBatch: true, into: &result) { _, _ in
                try PhoneMemory.buffer(count: size)
            }
            throw LabError("Accepted a \(size)-byte reply for a 4096-byte read")
        } catch PhoneError.order {}
    }

    var result = Data()
    var ranges = [Range<Int>]()
    try PhoneStorage.readBatches(length: limit + 17, reuseLockedBatch: true, into: &result) { start, size in
        ranges.append(start..<(start + size))
        return Data(repeating: start == 0 ? 0x5a : 0xa5, count: size)
    }
    guard ranges == [0..<limit, limit..<(limit + 17)],
          result == Data(repeating: 0x5a, count: limit) + Data(repeating: 0xa5, count: 17) else {
        throw LabError("Incorrect multi-batch read")
    }
}

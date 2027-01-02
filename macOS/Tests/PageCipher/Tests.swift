import CryptoKit
import Darwin
import Foundation

struct LabError: Error {
    let message: String
    init(_ message: String) { self.message = message }
}

private let page = 16_384
private let strideBytes = 68_786_585_600
private let volume = Data(1...32)

private func require(_ ok: Bool, line: Int = #line) throws {
    if !ok { throw LabError("Expectation failed on line \(line)") }
}

private func rejects<Result>(_ action: () throws -> Result, line: Int = #line) throws {
    do { _ = try action() } catch { return }
    throw LabError("Expected rejection on line \(line)")
}

private func be<Integer: FixedWidthInteger>(_ value: Integer) -> Data {
    withUnsafeBytes(of: value.bigEndian) { Data($0) }
}

private func header(_ op: UInt8, _ seq: UInt64, _ offset: Int = 0, _ length: Int = 0) -> Data {
    Data([op]) + be(seq) + be(UInt64(offset)) + be(UInt32(length))
}

private func reply(_ data: Data) throws -> Data {
    var result = try PhoneMemory.buffer(count: data.count)
    result.withUnsafeMutableBytes { _ = data.copyBytes(to: $0) }
    return result
}

private struct Version {
    let slot: UInt8
    let nonce: Data
    let key: Data
    let box: AES.GCM.SealedBox

    init(_ index: Int, _ slot: UInt8, _ generation: UInt32, _ clear: Data, fixedNonce: Data? = nil) throws {
        self.slot = slot
        nonce = fixedNonce ?? (be(UInt64(index)) + be(generation))
        let info = Data("GA04/page".utf8) + volume + be(UInt64(index)) + Data([slot]) + nonce
        let prk = SymmetricKey(data: Data(0..<32))
        key = Data(HMAC<SHA256>.authenticationCode(for: info + [1], using: prk))
        box = try AES.GCM.seal(clear, using: SymmetricKey(data: key),
                               nonce: AES.GCM.Nonce(data: nonce), authenticating: info)
    }
}

private func plan(_ source: Version?, _ target: Version?) -> Data {
    var bytes = Data([(source?.slot ?? 0) + 4 * (target?.slot ?? 0)])
    if let source { bytes += source.nonce + source.box.tag + source.key }
    else { bytes += Data(count: 60) }
    if let target { bytes += target.nonce + target.key }
    else { bytes += Data(count: 44) }
    return bytes
}

private func disk(_ file: FileHandle, _ index: Int, _ slot: UInt8) throws -> Data {
    try file.seek(toOffset: UInt64((Int(slot) - 1) * strideBytes + index * page))
    return try file.read(upToCount: page) ?? Data()
}

private func transfers(_ file: FileHandle) throws {
    let cipher = try PageCipher(volume: volume, file: file)
    var seq: UInt64 = 0
    func send(_ offset: Int, _ length: Int, _ patch: Data?, _ records: Data,
              _ versions: [Version] = []) throws -> Data {
        seq += 1
        let request = header(patch == nil ? 1 : 2, seq, offset, length)
        var calls = 0
        let result = try cipher.transfer(offset: UInt64(offset), length: length, patch: patch, exchange: { frame, expected in
            calls += 1
            if calls == 1 {
                try require(frame == request && expected == 22 + records.count)
                return try reply(request + [1] + records)
            }
            var receipt = request
            for (index, version) in versions.enumerated() {
                try require(try disk(file, offset / page + index, version.slot) == version.box.ciphertext)
                receipt += version.box.tag
            }
            try require(frame == receipt && expected == 22)
            return try reply(request + [1])
        }, check: {})
        try require(calls == (patch == nil ? 1 : 2))
        if patch != nil { try require(result.isEmpty) }
        return result
    }
    func commit(_ final: Bool) throws {
        seq += 1
        let request = header(final ? 4 : 3, seq)
        var calls = 0
        try cipher.commit(finalize: final, exchange: { frame, expected in
            calls += 1
            try require(frame == request && expected == 22)
            return try reply(request + [1])
        }, check: {})
        try require(calls == 1)
    }

    let empty = plan(nil, nil)
    let last = strideBytes / page - 1
    let zeros = Data(count: page)
    let vector = try Version(0x12345, 2, 0, zeros, fixedNonce: Data(0..<12))
    try require(vector.key == Data([
        0xcd, 0x10, 0xa2, 0x00, 0x41, 0x3d, 0xc7, 0xfe, 0xc5, 0x3d, 0x93, 0xf6, 0x45, 0x16, 0xa8, 0x44,
        0xec, 0x87, 0x21, 0x71, 0xc0, 0x24, 0xc0, 0x68, 0x1c, 0xc6, 0xe6, 0x45, 0x0f, 0x7d, 0x4d, 0x79
    ]))
    _ = try send(0x12345 * page, page, zeros, plan(nil, vector), [vector])
    try require(try send(0x12346 * page - 1, 2, nil, plan(vector, nil) + empty) == Data(count: 2))
    try require(try send(strideBytes - 1, 1, nil, empty) == Data([0]))
    var clear = Data(repeating: 0x42, count: page)
    let original = try Version(last, 1, 1, clear)
    _ = try send(last * page, page, clear, plan(nil, original), [original])
    try commit(false)
    clear[9] = 99
    let changed = try Version(last, 2, 2, clear)
    _ = try send(last * page + 9, 1, Data([99]), plan(original, changed), [changed])
    try require(try disk(file, last, 1) == original.box.ciphertext)
    clear[10] = 88
    let latest = try Version(last, 2, 3, clear)
    _ = try send(last * page + 10, 1, Data([88]), plan(changed, latest), [latest])
    try require(try send(last * page, page, nil, plan(latest, nil)) == clear)
    try require(try send(last * page + 9, 2, nil, plan(latest, nil)) == Data([99, 88]))
    try require(try send(last * page, page, nil, empty) == zeros)

    let size = 1 << 20
    let patch = Data(repeating: 0x73, count: size + 37).dropFirst(37)
    var batch = Data(count: 7) + patch
    batch += Data(count: page - 7)
    var writes = Data(), reads = Data(), versions = [Version]()
    for index in 0...64 {
        let version = try Version(index, UInt8(1 + index % 2), 4, batch[index * page..<(index + 1) * page])
        versions.append(version)
        writes += plan(nil, version)
        reads += plan(version, nil)
    }
    _ = try send(7, size, patch, writes, versions)
    try require(try send(7, size, nil, reads) == patch)
    try commit(false)
    try commit(true)
    try rejects { try send(0, 1, nil, empty) }
}

private func failures(_ file: FileHandle) throws {
    let index = 101
    let offset = index * page
    let clear = Data(repeating: 0x17, count: page)
    let source = try Version(index, 1, 1, clear)
    let next = try Version(index, 2, 2, clear)
    try file.seek(toOffset: UInt64(offset))
    try file.write(contentsOf: source.box.ciphertext)
    let read = header(1, 1, offset, page) + [1] + plan(source, nil)
    let write = header(2, 1, offset, page) + [1] + plan(nil, next)

    func deny(_ response: Data, patch: Data? = nil, count: Int = page, delay: Bool = false,
              check: () throws -> Void = {}) throws {
        let cipher = try PageCipher(volume: volume, file: file)
        var calls = 0
        try rejects {
            try cipher.transfer(offset: UInt64(offset), length: count, patch: patch, exchange: { _, _ in
                calls += 1
                if delay { Thread.sleep(forTimeInterval: 2.05) }
                return try reply(response)
            }, check: {
                if calls > 0 { try check() }
            })
        }
        try require(calls == 1)
        try rejects {
            try cipher.commit(finalize: false, exchange: { request, _ in
                calls += 1
                return request + [1]
            }, check: {})
        }
        try require(calls == 1)
    }

    for (start, end) in [(23, 35), (51, 83)] {
        var bad = read
        bad.resetBytes(in: start..<end)
        try deny(bad)
    }
    for (start, end) in [(83, 95), (95, 127)] {
        var bad = write
        bad.resetBytes(in: start..<end)
        try deny(bad, patch: clear)
    }
    for position in [0, 8, 16, 20, 21, 22, 23, 35, 51, 83, 95] {
        var bad = read
        bad[position] ^= 2
        try deny(bad)
    }
    try deny(read.dropLast())
    try deny(read + [0])
    try deny(read.prefix(22) + plan(source, next))
    try deny(write.prefix(22) + plan(source, next), patch: clear)
    try deny(write.prefix(22) + plan(nil, nil), patch: clear)
    var dirtyZero = read.prefix(22) + plan(nil, nil)
    dirtyZero[35] = 1
    try deny(dirtyZero)
    let repeated = try Version(index, 2, 1, clear)
    try deny(header(2, 1, offset, 1) + [1] + plan(source, repeated), patch: Data([1]), count: 1)
    try deny(write, patch: clear, delay: true)
    var during = 0
    try deny(write, patch: clear, check: {
        during += 1
        if during == 3 { Thread.sleep(forTimeInterval: 2.05) }
    })
    try require(during == 3)
    var sealed = 0
    try deny(write, patch: clear, check: {
        sealed += 1
        if sealed == 4 { throw LabError("revoked after seal") }
    })
    try require(sealed == 4)
    var checks = 0
    try deny(read, check: {
        checks += 1
        if checks == 3 { throw LabError("revoked") }
    })
    try require(checks == 3)
    let twoPages = clear + clear
    try deny(header(2, 1, offset, 2 * page) + [1] + plan(nil, next) + plan(nil, nil),
             patch: twoPages, count: twoPages.count)
    try require(try disk(file, index, 2) == Data(count: page))
    try file.seek(toOffset: UInt64(offset))
    try file.write(contentsOf: Data([source.box.ciphertext.first! ^ 1]))
    try deny(read)
    try deny(header(2, 1, offset, 1) + [1] + plan(source, next), patch: Data([1]), count: 1)
    try require(try disk(file, index, 2) == Data(count: page))

    for (start, count) in [(UInt64.max, 1), (UInt64(strideBytes - 1), 2), (0, 0), (0, -1), (0, 1_048_577)] {
        let cipher = try PageCipher(volume: volume, file: file)
        var sent = false
        try rejects {
            try cipher.transfer(offset: start, length: count, patch: nil, exchange: { _, _ in
                sent = true
                return Data()
            }, check: {})
        }
        try require(!sent)
    }
    let cipher = try PageCipher(volume: volume, file: file)
    var calls = 0
    try rejects {
        try cipher.transfer(offset: 0, length: 1, patch: Data(), exchange: { _, _ in
            calls += 1
            return Data()
        }, check: {})
    }
    try require(calls == 0)
    for ack in [Data(), header(2, 2, offset, page) + [1], write.prefix(21) + [0], write.prefix(22) + [0]] {
        let session = try PageCipher(volume: volume, file: file)
        calls = 0
        try rejects {
            try session.transfer(offset: UInt64(offset), length: page, patch: clear, exchange: { _, _ in
                calls += 1
                return try reply(calls == 1 ? write : ack)
            }, check: {})
        }
        try require(calls == 2)
    }
    let interrupted = try PageCipher(volume: volume, file: file)
    try rejects {
        try interrupted.commit(finalize: false, exchange: { _, _ in throw LabError("offline") }, check: {})
    }
    try rejects {
        try interrupted.commit(finalize: false, exchange: { request, _ in request + [1] }, check: {})
    }
}

private func ioOrder(_ file: FileHandle) throws {
    let first = 110
    let offset = UInt64(first * page)
    let clear = Data(repeating: 0x41, count: page)
    let left = try Version(first, 2, 1, clear)
    let right = try Version(first + 2, 1, 1, clear)
    let zeros = Data(count: page)
    func storeEdges(_ erase: Bool) throws {
        try file.seek(toOffset: offset + UInt64(strideBytes))
        try file.write(contentsOf: erase ? zeros : left.box.ciphertext)
        try file.seek(toOffset: offset + UInt64(2 * page))
        try file.write(contentsOf: erase ? zeros : right.box.ciphertext)
    }
    try storeEdges(false)
    let reader = try PageCipher(volume: volume, file: file)
    let read = try reader.transfer(offset: offset, length: 3 * page, patch: nil, exchange: { request, _ in
        try storeEdges(true)
        let records = plan(left, nil) + plan(nil, nil) + plan(right, nil)
        return try reply(Data(count: 5) + request + [1] + records).dropFirst(5)
    }, check: {})
    try require(read == clear + zeros + clear)

    let patch = Data(repeating: 0x62, count: page + 9).dropFirst(7)
    let start = offset + UInt64(page - 1)
    let updatedLeft = try Version(first, 1, 2, clear.dropLast() + patch.prefix(1))
    let middle = try Version(first + 1, 1, 2, patch.dropFirst().dropLast())
    let updatedRight = try Version(first + 2, 2, 2, patch.suffix(1) + clear.dropFirst())
    let records = plan(left, updatedLeft) + plan(nil, middle) + plan(right, updatedRight)
    try storeEdges(false)
    try file.seek(toOffset: offset + UInt64(2 * page))
    try file.write(contentsOf: zeros)
    let rejected = try PageCipher(volume: volume, file: file)
    var calls = 0
    try rejects {
        try rejected.transfer(offset: start, length: patch.count, patch: patch, exchange: { request, _ in
            calls += 1
            return try reply(request + [1] + records)
        }, check: {})
    }
    try require(calls == 1)
    try require(try disk(file, first, 1) == zeros)
    try require(try disk(file, first + 1, 1) == zeros)

    try storeEdges(false)
    let writer = try PageCipher(volume: volume, file: file)
    let request = header(2, 1, Int(start), patch.count)
    var frame = try reply(request + [1] + records)
    try frame.withUnsafeMutableBytes { raw in
        var wipedBeforeWrite = false
        var acknowledged = false
        _ = try writer.transfer(offset: start, length: patch.count, patch: patch, exchange: { frame, _ in
            if frame == request {
                try storeEdges(true)
                return Data(bytesNoCopy: raw.baseAddress!, count: raw.count, deallocator: .none)
            }
            try require(wipedBeforeWrite)
            try require(try disk(file, first, 1) == updatedLeft.box.ciphertext)
            try require(try disk(file, first + 1, 1) == middle.box.ciphertext)
            try require(try disk(file, first + 2, 2) == updatedRight.box.ciphertext)
            try require(frame == request + updatedLeft.box.tag + middle.box.tag + updatedRight.box.tag)
            acknowledged = true
            return try reply(request + [1])
        }, check: {
            if !wipedBeforeWrite && raw.allSatisfy({ $0 == 0 }) {
                try require(try disk(file, first, 1) == zeros)
                wipedBeforeWrite = true
            }
        })
        try require(acknowledged)
    }
}

private func cleanup(_ file: FileHandle) throws {
    let index = 105
    let clear = Data(repeating: 7, count: page)
    let current = try Version(index, 2, 5, clear)
    let stale = try Version(index, 2, 4, clear)
    let offset = index * page
    let expected = header(2, 1, offset, page)
    var frame = try reply(expected + [1] + plan(nil, current))
    let cipher = try PageCipher(volume: volume, file: file)
    try frame.withUnsafeMutableBytes { raw in
        var sentTags = false
        _ = try cipher.transfer(offset: UInt64(offset), length: page, patch: clear, exchange: { request, _ in
            if request == expected {
                return Data(bytesNoCopy: raw.baseAddress!, count: raw.count, deallocator: .none)
            }
            try require(raw.allSatisfy { $0 == 0 })
            sentTags = true
            return try reply(expected + [1])
        }, check: {})
        try require(sentTags)
    }
    for (id, source) in [(volume, stale), (Data(repeating: 1, count: 32), current)] {
        let session = try PageCipher(volume: id, file: file)
        var bad = try reply(header(1, 1, offset, page) + [1] + plan(source, nil))
        try bad.withUnsafeMutableBytes { raw in
            try rejects {
                try session.transfer(offset: UInt64(offset), length: page, patch: nil, exchange: { _, _ in
                    Data(bytesNoCopy: raw.baseAddress!, count: raw.count, deallocator: .none)
                }, check: {})
            }
            try require(raw.allSatisfy { $0 == 0 })
        }
    }
}

private func ioFailures(_ path: String) throws {
    let version = try Version(0, 1, 9, Data(count: page))
    for writing in [false, true] {
        let fd = open(path, writing ? O_RDONLY : O_WRONLY)
        try require(fd >= 0)
        let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? file.close() }
        let cipher = try PageCipher(volume: volume, file: file)
        let record = writing ? plan(nil, version) : plan(version, nil)
        var calls = 0
        try rejects {
            try cipher.transfer(offset: 0, length: page, patch: writing ? Data(count: page) : nil,
                                exchange: { request, _ in
                calls += 1
                return try reply(request + [1] + record)
            }, check: {})
        }
        try require(calls == (writing ? 1 : 0))
        if !writing {
            let full = try PageCipher(volume: volume, file: file)
            calls = 0
            _ = try full.transfer(offset: 0, length: page, patch: Data(count: page), exchange: { request, _ in
                calls += 1
                let frame = header(2, 1, 0, page)
                if calls == 1 { return try reply(frame + [1] + plan(nil, version)) }
                try require(request == frame + version.box.tag)
                return try reply(frame + [1])
            }, check: {})
            try require(calls == 2)
        }
    }
}

private func ioLimits(_ file: FileHandle) throws {
    let index = 120
    let version = try Version(index, 1, 1, Data(count: page))
    let writer = try PageCipher(volume: volume, file: file)
    var calls = 0
    var delayed = false
    try rejects {
        try writer.transfer(offset: UInt64(index * page), length: page, patch: Data(count: page),
                            exchange: { request, _ in
            calls += 1
            return try reply(request + [1] + plan(nil, version))
        }, check: {
            if !delayed, try disk(file, index, 1) == version.box.ciphertext {
                delayed = true
                Thread.sleep(forTimeInterval: 2.05)
            }
        })
    }
    try require(delayed && calls == 1)

    let reader = try PageCipher(volume: volume, file: file)
    try require(ftruncate(file.fileDescriptor, off_t(2 * strideBytes - 1)) == 0)
    calls = 0
    try rejects {
        try reader.transfer(offset: UInt64(strideBytes - 1), length: 1, patch: nil, exchange: { request, _ in
            calls += 1
            return try reply(request + [1] + plan(nil, nil))
        }, check: {})
    }
    try require(calls == 0)
}

@main
private enum Tests {
    static func main() throws {
        let path = CommandLine.arguments[1]
        let fd = open(path, O_CREAT | O_EXCL | O_RDWR, 0o600)
        try require(fd >= 0)
        let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? file.close() }
        try rejects { try PageCipher(volume: volume, file: file) }
        try require(ftruncate(fd, 137_573_171_200) == 0)
        try require(fchmod(fd, 0o640) == 0)
        try rejects { try PageCipher(volume: volume, file: file) }
        try require(fchmod(fd, 0o600) == 0)
        try rejects { try PageCipher(volume: volume.dropFirst(), file: file) }
        try rejects { try PageCipher(volume: volume, file: FileHandle.nullDevice) }
        try ioOrder(file)
        try transfers(file)
        try failures(file)
        try cleanup(file)
        try ioFailures(path)
        try ioLimits(file)
        print("GA04 PageCipher tests passed")
    }
}

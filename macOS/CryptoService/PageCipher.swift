import CryptoKit
import Darwin
import Foundation

final class PageCipher {
    private static let slotSize = 64 * 1024 * 1024 * 1024 + 64 * 1024 * 1024
    private static let pageSize = 16_384
    private static let recordSize = 105
    private static let invalid = LabError("GA04 磁盘请求或应答无效。")
    private let file: FileHandle
    private let prefix: Data
    private let lock = NSLock()
    private var sequence: UInt64 = 0
    private var closed = false

    init(volume: Data, file: FileHandle) throws {
        let fd = file.fileDescriptor
        var status = stat()
        guard volume.count == 32, fstat(fd, &status) == 0,
              status.st_mode & (S_IFMT | 0o7777) == S_IFREG | 0o600,
              status.st_size == Int64(2 * Self.slotSize), fcntl(fd, F_GETFL) & O_APPEND == 0 else {
            throw LabError("GA04 卷标识、文件类型、权限或长度异常。")
        }
        self.file = file
        prefix = Data("GA04/page".utf8) + volume
    }

    private func request<Result>(_ op: UInt8, offset: UInt64 = 0, length: Int = 0,
                                 _ process: (Data) throws -> Result) throws -> Result {
        guard lock.try() else { throw Self.invalid }
        defer { lock.unlock() }
        guard !closed, sequence < UInt64(Int64.max) - 1 else { throw Self.invalid }
        closed = true
        guard let size = UInt32(exactly: length), length <= 1 << 20,
              offset <= UInt64(Self.slotSize) - UInt64(size) else { throw Self.invalid }
        sequence += 1
        var header = Data([op])
        withUnsafeBytes(of: sequence.bigEndian) { header.append(contentsOf: $0) }
        withUnsafeBytes(of: offset.bigEndian) { header.append(contentsOf: $0) }
        withUnsafeBytes(of: size.bigEndian) { header.append(contentsOf: $0) }
        let result = try process(header)
        closed = op == 4
        return result
    }

    func commit(finalize: Bool, exchange: (Data, Int) throws -> Data, check: () throws -> Void) throws {
        try request(finalize ? 4 : 3) { header in
            try acknowledge(header, exchange: exchange, check: check)
        }
    }

    private func acknowledge(_ frame: Data, exchange: (Data, Int) throws -> Data,
                             check: () throws -> Void) throws {
        try check()
        var ack = try exchange(frame, 22)
        defer { ack.wipeBlock() }
        guard ack.count == 22, ack.starts(with: frame.prefix(21)), ack.last == 1 else { throw Self.invalid }
        try check()
    }

    func transfer(offset: UInt64, length: Int, patch: Data?, exchange: (Data, Int) throws -> Data,
                  check: () throws -> Void) throws -> Data {
        try request(patch == nil ? 1 : 2, offset: offset, length: length) { header in
            guard length > 0, (patch?.count ?? length) == length else { throw Self.invalid }
            let range = Int(offset)..<(Int(offset) + length)
            let pages = (range.lowerBound / Self.pageSize)...((range.upperBound - 1) / Self.pageSize)
            let expected = 22 + pages.count * Self.recordSize
            let reading = patch == nil
            let needed = pages.filter { index in
                reading || index * Self.pageSize < range.lowerBound || (index + 1) * Self.pageSize > range.upperBound
            }
            let bufferSize = reading ? length : (needed.isEmpty ? 0 : Self.pageSize)
            var buffer = try PhoneMemory.buffer(count: bufferSize == 0 ? 0 : max(16, bufferSize)).suffix(bufferSize)
            var writes = Writes(receipt: header)
            if !reading { writes.ciphertext.reserveCapacity(pages.count * Self.pageSize) }
            var delivered = false
            defer { if !delivered { buffer.wipeBlock() } }

            let cached = try prefetch(needed, check: check)
            try check()
            let deadline = ContinuousClock.now + .seconds(2)
            func authorized() throws {
                guard ContinuousClock.now < deadline else { throw Self.invalid }
                try check()
                guard ContinuousClock.now < deadline else { throw Self.invalid }
            }
            do {
                var response = try exchange(header, expected)
                defer { response.wipeBlock() }
                guard response.count == expected, response.starts(with: header),
                      response[response.startIndex + 21] == 1 else { throw Self.invalid }
                try authorized()
                try response.withUnsafeMutableBytes { bytes in
                    func record(_ index: Int) -> Record {
                        let start = 22 + (index - pages.lowerBound) * Self.recordSize
                        return Record(index: index, request: range,
                                      bytes: .init(rebasing: bytes[start..<(start + Self.recordSize)]))
                    }
                    for index in pages { try record(index).validate(writing: !reading) }
                    for index in pages {
                        try process(record(index), cached: cached, patch: patch, buffer: &buffer,
                                    writes: &writes, check: authorized)
                    }
                }
            }
            try authorized()
            if !reading {
                try write(writes, check: authorized)
                try acknowledge(writes.receipt, exchange: exchange, check: authorized)
                return Data()
            }
            delivered = true
            return buffer
        }
    }

    private struct Writes {
        var receipt: Data
        var positions: [off_t] = []
        var ciphertext = Data()
    }

    private func batches(_ positions: [off_t], check: () throws -> Void,
                         perform: (off_t, Range<Int>) throws -> Void) throws {
        var start = 0
        while start < positions.count {
            var end = start + 1
            while end < positions.count && positions[end] == positions[end - 1] + off_t(Self.pageSize) {
                end += 1
            }
            try perform(positions[start], (start * Self.pageSize)..<(end * Self.pageSize))
            try check()
            start = end
        }
    }

    private func prefetch(_ pages: [Int], check: () throws -> Void) throws -> [off_t: Data] {
        guard !pages.isEmpty else { return [:] }
        try check()
        let positions = [0, Self.slotSize].flatMap { base in
            pages.map { off_t(base + $0 * Self.pageSize) }
        }
        var ciphertext = Data(count: positions.count * Self.pageSize)
        try ciphertext.withUnsafeMutableBytes { bytes in
            try batches(positions, check: check) { position, range in
                let count = pread(file.fileDescriptor, bytes.baseAddress! + range.lowerBound, range.count, position)
                guard count == range.count else { throw LabError("无法读取完整的 GA04 磁盘密文。") }
            }
        }
        var cached: [off_t: Data] = [:]
        for (index, position) in positions.enumerated() {
            let start = index * Self.pageSize
            cached[position] = ciphertext[start..<(start + Self.pageSize)]
        }
        return cached
    }

    private func write(_ writes: Writes, check: () throws -> Void) throws {
        try writes.ciphertext.withUnsafeBytes { bytes in
            try batches(writes.positions, check: check) { position, range in
                let count = pwrite(file.fileDescriptor, bytes.baseAddress! + range.lowerBound, range.count, position)
                guard count == range.count else { throw LabError("无法写入完整的 GA04 磁盘密文。") }
            }
        }
    }

    private struct Record {
        static let sourceNonce = 1..<13
        static let sourceTag = 13..<29
        static let sourceKey = 29..<61
        static let destinationNonce = 61..<73
        static let destinationKey = 73..<105

        let index: Int
        let request: Range<Int>
        let bytes: UnsafeMutableRawBufferPointer
        var source: UInt8 { bytes[0] & 3 }
        var destination: UInt8 { bytes[0] >> 2 }
        var base: Int { index * pageSize }
        var overlap: Range<Int> { request.clamped(to: base..<(base + pageSize)) }
        var full: Bool { overlap.count == pageSize }
        var withinPage: Range<Int> { (overlap.lowerBound - base)..<(overlap.upperBound - base) }
        var withinRequest: Range<Int> {
            (overlap.lowerBound - request.lowerBound)..<(overlap.upperBound - request.lowerBound)
        }

        func validate(writing: Bool) throws {
            func zero(_ range: Range<Int>) -> Bool { bytes[range].allSatisfy { $0 == 0 } }
            guard source <= 2, writing ? (1...2).contains(destination) : destination == 0,
                  !writing || !full || source == 0,
                  source == 0 ? zero(1..<61) : !zero(Self.sourceNonce) && !zero(Self.sourceKey),
                  destination == 0 ? zero(61..<105) : !zero(Self.destinationNonce) && !zero(Self.destinationKey),
                  source == 0 || destination == 0 ||
                    !bytes[Self.sourceNonce].elementsEqual(bytes[Self.destinationNonce])
            else { throw invalid }
        }

        func position(_ slot: UInt8) -> off_t {
            off_t(base + (Int(slot) - 1) * slotSize)
        }

        func takeKey(_ range: Range<Int>) -> SymmetricKey {
            let raw = UnsafeMutableRawBufferPointer(rebasing: bytes[range])
            defer { _ = memset_s(raw.baseAddress, raw.count, 0, raw.count) }
            return SymmetricKey(data: raw)
        }
    }

    private func aad(_ record: Record, slot: UInt8, nonce: Data) -> Data {
        var info = prefix
        withUnsafeBytes(of: UInt64(record.index).bigEndian) { info.append(contentsOf: $0) }
        info.append(slot)
        info.append(nonce)
        return info
    }

    private func process(_ record: Record, cached: [off_t: Data], patch: Data?, buffer: inout Data,
                         writes: inout Writes, check: () throws -> Void) throws {
        let size = Self.pageSize
        defer { if patch != nil && !record.full { buffer.wipeBlock() } }
        if record.source != 0 {
            guard let ciphertext = cached[record.position(record.source)], ciphertext.count == size else {
                throw Self.invalid
            }
            let nonce = Data(record.bytes[Record.sourceNonce])
            let info = aad(record, slot: record.source, nonce: nonce)
            let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce), ciphertext: ciphertext,
                                            tag: Data(record.bytes[Record.sourceTag]))
            try check()
            var clear = try AES.GCM.open(box, using: record.takeKey(Record.sourceKey), authenticating: info)
            defer { clear.wipeBlock() }
            try check()
            guard clear.count == size else { throw Self.invalid }
            if patch == nil {
                buffer.withUnsafeMutableBytes { dest in
                    clear.withUnsafeBytes { dest[record.withinRequest].copyBytes(from: $0[record.withinPage]) }
                }
            } else {
                buffer.withUnsafeMutableBytes { dest in clear.withUnsafeBytes { dest.copyBytes(from: $0) } }
            }
        } else {
            try check()
        }
        guard let patch else { return }
        let nonce = Data(record.bytes[Record.destinationNonce])
        let info = aad(record, slot: record.destination, nonce: nonce)
        let iv = try AES.GCM.Nonce(data: nonce)
        func seal(_ page: Data) throws -> AES.GCM.SealedBox {
            try check()
            let sealed = try AES.GCM.seal(page, using: record.takeKey(Record.destinationKey),
                                          nonce: iv, authenticating: info)
            try check()
            return sealed
        }
        let box: AES.GCM.SealedBox
        if record.full {
            box = try seal(patch.dropFirst(record.withinRequest.lowerBound).prefix(size))
        } else {
            buffer.withUnsafeMutableBytes { dest in
                patch.withUnsafeBytes { dest[record.withinPage].copyBytes(from: $0[record.withinRequest]) }
            }
            box = try seal(buffer)
        }
        guard box.ciphertext.count == size else { throw Self.invalid }
        writes.positions.append(record.position(record.destination))
        writes.ciphertext.append(box.ciphertext)
        writes.receipt.append(box.tag)
    }
}

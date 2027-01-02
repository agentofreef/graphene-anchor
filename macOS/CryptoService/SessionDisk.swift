import CryptoKit
import Darwin
import Foundation

protocol SessionKeySource: AnyObject {
    func withKey(_ use: (SymmetricKey) throws -> Void) throws
    func check() throws
}

final class SessionDisk {
    private static let pageSize = 16_384
    private static let guestCapacity = 64 << 30
    private static let capacity = guestCapacity + (64 << 20)
    private static let metadata = 2 * capacity
    private static let fileSize = metadata + 512 * 1024 * 1024
    private static let rootSize = 2048
    private static let batchSize = 1 << 20
    private static let fanout = 512
    private static let leaves = capacity / pageSize / fanout
    private static let top = leaves + (leaves + fanout - 1) / fanout
    private static let invalid = LabError("GA05 磁盘状态、授权或认证记录异常。")

    private let file: FileHandle
    private let volume: Data
    private let creating: Bool
    private weak var source: SessionKeySource?
    private let lock = NSLock()
    private var closed = false
    private var generation: UInt64 = 0
    private var current = Entry()
    private var previous = Entry()
    private var roots = Data()
    private var pending: [Int: Node] = [:]
    private var staged: [Int: SHA256.Digest] = [:]

    init(volume: Data, file: FileHandle, creating: Bool, source: SessionKeySource) throws {
        self.volume = volume
        self.file = file
        self.creating = creating
        self.source = source
        try source.check()
        guard volume.count == 32 else { throw Self.invalid }
        try validateFile()
        roots = try read(Self.metadata, count: 2 * Self.rootSize)
        if creating {
            guard roots.allSatisfy({ $0 == 0 }) else { throw Self.invalid }
            try publish(finalized: false)
        } else {
            try loadRoots()
        }
        try source.check()
    }

    private func validateFile() throws {
        let descriptor = file.fileDescriptor
        var status = stat()
        let flags = fcntl(descriptor, F_GETFL)
        guard flags >= 0, flags & (O_ACCMODE | O_APPEND) == O_RDWR,
              fstat(descriptor, &status) == 0, status.st_size == Int64(Self.fileSize),
              status.st_uid == geteuid(), status.st_nlink == 1,
              status.st_mode & (S_IFMT | 0o7777) == S_IFREG | 0o600 else { throw Self.invalid }
    }

    private func check() throws {
        guard let source else { throw Self.invalid }
        try source.check()
    }

    private func request<Result>(finalizing: Bool = false, guestRead: Bool = false,
                                 _ perform: () throws -> Result) throws -> Result {
        guard lock.try() else { throw Self.invalid }
        defer { lock.unlock() }
        guard !closed else { throw Self.invalid }
        closed = true
        try check()
        try validateFile()
        guard try read(Self.metadata, count: roots.count) == roots else { throw Self.invalid }
        let result: Result
        if guestRead && !creating && pending.isEmpty && staged.isEmpty {
            result = try withCiphertextCache(perform)
        } else {
            result = try perform()
        }
        try check()
        closed = finalizing
        return result
    }

    // The root check above, all writes and commit readbacks stay uncached.
    // Only encrypted nodes and pages reach this file, and every hit still
    // goes through the authenticated tree and the live key source.
    private func withCiphertextCache<T>(_ read: () throws -> T) throws -> T {
        let fd = file.fileDescriptor
        guard fcntl(fd, F_NOCACHE, 0) == 0 else {
            try PhoneMemory.disableCaching(fd)
            return try read()
        }
        let result = Result(catching: read)
        // Restore the descriptor under the request lock even on a failed read.
        // A reset failure leaves the session closed and discards the result.
        guard fcntl(fd, F_NOCACHE, 1) == 0 else { throw Self.invalid }
        return try result.get()
    }

    private enum Purpose: String {
        case root = "GA05/root"
        case node = "GA05/node"
        case page = "GA05/page"
    }

    private func withWorkingKey(_ purpose: Purpose, at position: Int,
                                _ operation: (SymmetricKey, Data) throws -> Void) throws {
        guard let source else { throw Self.invalid }
        var context = Data(purpose.rawValue.utf8)
        withUnsafeBytes(of: UInt64(position).bigEndian) { context.append(contentsOf: $0) }
        let aad = volume + context
        var completed = false
        try source.check()
        try source.withKey { borrowed in
            guard borrowed.bitCount == 256, !completed else { throw Self.invalid }
            let key = HKDF<SHA256>.deriveKey(inputKeyMaterial: borrowed, salt: volume,
                                            info: context, outputByteCount: 32)
            try operation(key, aad)
            completed = true
        }
        try source.check()
        guard completed else { throw Self.invalid }
    }

    private func seal(_ clear: Data, _ purpose: Purpose, at position: Int) throws -> AES.GCM.SealedBox {
        var box: AES.GCM.SealedBox?
        try withWorkingKey(purpose, at: position) { key, aad in
            box = try AES.GCM.seal(clear, using: key, nonce: AES.GCM.Nonce(), authenticating: aad)
        }
        guard let box else { throw Self.invalid }
        return box
    }

    private func open(_ box: AES.GCM.SealedBox, _ purpose: Purpose, at position: Int) throws -> Data {
        var clear = Data()
        do {
            try withWorkingKey(purpose, at: position) { key, aad in
                clear = try AES.GCM.open(box, using: key, authenticating: aad)
            }
            return clear
        } catch {
            clear.wipeBlock()
            throw error
        }
    }

    private struct Entry {
        let bytes: Data
        var slot: Int { Int(bytes[0]) }
        var alternate: Int { slot == 1 ? 2 : 1 }

        init() { bytes = Data(count: 32) }

        init(_ bytes: Data) throws {
            guard bytes.count == 32, bytes[0] <= 2, bytes[1..<4].allSatisfy({ $0 == 0 }),
                  bytes[0] != 0 || bytes.allSatisfy({ $0 == 0 }) else { throw invalid }
            self.bytes = bytes
        }

        init(slot: Int, box: AES.GCM.SealedBox) {
            bytes = Data([UInt8(slot), 0, 0, 0]) + Data(box.nonce) + box.tag
        }

        func box(_ ciphertext: Data) throws -> AES.GCM.SealedBox {
            try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: bytes[4..<16]),
                                  ciphertext: ciphertext, tag: bytes[16..<32])
        }
    }

    private final class Node {
        var bytes: Data

        init(_ bytes: Data) { self.bytes = bytes }

        func entry(_ index: Int) throws -> Entry {
            let start = index * 32
            return try Entry(bytes.subdata(in: start..<(start + 32)))
        }

        func set(_ index: Int, _ entry: Entry) {
            let start = index * 32
            bytes.replaceSubrange(start..<(start + 32), with: entry.bytes)
        }
    }

    private func loadRoots() throws {
        func decode(_ index: Int) throws -> Data {
            let start = index * Self.rootSize
            let box = try AES.GCM.SealedBox(combined: roots[start..<(start + Self.rootSize)])
            return try open(box, .root, at: Self.metadata + start)
        }
        let body = try decode(0)
        guard try body == decode(1), body[8] == 1, body[73...].allSatisfy({ $0 == 0 }) else {
            throw Self.invalid
        }
        generation = body.withUnsafeBytes { UInt64(bigEndian: $0.loadUnaligned(as: UInt64.self)) }
        current = try Entry(body.subdata(in: 9..<41))
        previous = try Entry(body.subdata(in: 41..<73))
        guard generation > 0, current.slot != 0, current.slot != previous.slot else { throw Self.invalid }
    }

    private func publish(finalized: Bool) throws {
        var body = Data(count: Self.rootSize - 28)
        withUnsafeBytes(of: generation.bigEndian) { body.replaceSubrange(0..<8, with: $0) }
        body[8] = finalized ? 1 : 0
        body.replaceSubrange(9..<41, with: current.bytes)
        body.replaceSubrange(41..<73, with: previous.bytes)
        var records = Data()
        for index in 0..<2 {
            let position = Self.metadata + index * Self.rootSize
            guard let record = try seal(body, .root, at: position).combined else { throw Self.invalid }
            records.append(record)
        }
        try validateFile()
        guard records.count == roots.count, try read(Self.metadata, count: roots.count) == roots else {
            throw Self.invalid
        }
        try write(records, at: Self.metadata)
        try syncThenCheck()
        guard try read(Self.metadata, count: records.count) == records else { throw Self.invalid }
        roots = records
    }

    private func nodePosition(_ identifier: Int, slot: Int) -> Int {
        Self.metadata + Self.pageSize * (2 * identifier + slot)
    }

    private func node(_ identifier: Int, _ entry: Entry, writing: Bool) throws -> Node {
        if let cached = pending[identifier] { return cached }
        let result: Node
        if entry.slot == 0 {
            result = Node(Data(count: Self.pageSize))
        } else {
            let position = nodePosition(identifier, slot: entry.slot)
            let box = try entry.box(read(position, count: Self.pageSize))
            result = Node(try open(box, .node, at: position))
        }
        if writing { pending[identifier] = result }
        return result
    }

    private func leaf(_ identifier: Int, writing: Bool) throws -> Node {
        let root = try node(Self.top, current, writing: writing)
        let branch = identifier / Self.fanout
        let middle = try node(Self.leaves + branch, root.entry(branch), writing: writing)
        return try node(identifier, middle.entry(identifier % Self.fanout), writing: writing)
    }

    private func store(_ identifier: Int, _ node: Node, replacing entry: Entry) throws -> Entry {
        let position = nodePosition(identifier, slot: entry.alternate)
        let box = try seal(node.bytes, .node, at: position)
        staged[position] = SHA256.hash(data: box.ciphertext)
        try write(box.ciphertext, at: position)
        return Entry(slot: entry.alternate, box: box)
    }

    private func verifyStagedCiphertext() throws {
        try check()
        try batches(staged.keys.sorted()) { position, range in
            let bytes = try read(position, count: range.count)
            for offset in stride(from: 0, to: bytes.count, by: Self.pageSize) {
                let page = bytes[offset..<(offset + Self.pageSize)]
                guard SHA256.hash(data: page) == staged[position + offset] else {
                    throw LabError("GA05 暂存密文读回校验失败。")
                }
            }
        }
    }

    func commit() throws {
        try request {
            guard !pending.isEmpty else { return }
            guard generation < UInt64.max, let root = pending[Self.top] else { throw Self.invalid }
            for identifier in pending.keys.sorted() where identifier != Self.top {
                let isLeaf = identifier < Self.leaves
                let parent = isLeaf ? Self.leaves + identifier / Self.fanout : Self.top
                let index = isLeaf ? identifier % Self.fanout : identifier - Self.leaves
                guard let child = pending[identifier], let ancestor = pending[parent] else { throw Self.invalid }
                ancestor.set(index, try store(identifier, child, replacing: ancestor.entry(index)))
            }
            previous = current
            current = try store(Self.top, root, replacing: previous)
            try check()
            try orderStagedWrites()
            try verifyStagedCiphertext()
            generation += 1
            try publish(finalized: !creating)
            pending.removeAll()
            staged.removeAll()
        }
    }

    func finalize() throws {
        try request(finalizing: true) {
            guard creating, generation > 0, pending.isEmpty else { throw Self.invalid }
            try publish(finalized: true)
        }
    }

    private struct Page {
        let number: Int
        let leaf: Node
        let entry: Entry
        let destination: Int

        var index: Int { number % fanout }
        var base: Int { number * pageSize }
        var sourceOffset: Int? { entry.slot == 0 ? nil : base + (entry.slot - 1) * capacity }
        var targetOffset: Int { base + (destination - 1) * capacity }

        init(_ number: Int, _ leaf: Node, staged: [Int: SHA256.Digest]) throws {
            self.number = number
            self.leaf = leaf
            let index = number % fanout
            entry = try leaf.entry(index)
            let position = number * pageSize + (entry.slot - 1) * capacity
            destination = entry.slot != 0 && staged[position] != nil ? entry.slot : entry.alternate
        }
    }

    private func batches(_ positions: [Int?], perform: (Int, Range<Int>) throws -> Void) throws {
        var start = 0
        while start < positions.count {
            guard let position = positions[start] else {
                start += 1
                continue
            }
            var end = start + 1
            while end < positions.count, (end - start) * Self.pageSize < Self.batchSize,
                  positions[end] == position + (end - start) * Self.pageSize {
                end += 1
            }
            try perform(position, (start * Self.pageSize)..<(end * Self.pageSize))
            start = end
        }
    }

    func transfer(offset: UInt64, length: Int, patch: Data?) throws -> Data {
        let guestRead = patch == nil && (1...Self.batchSize).contains(length) &&
            offset <= UInt64(Self.guestCapacity - length)
        return try request(guestRead: guestRead) {
            guard (1...Self.batchSize).contains(length), offset <= UInt64(Self.capacity - length),
                  patch == nil || patch?.count == length else { throw Self.invalid }
            let requestRange = Int(offset)..<(Int(offset) + length)
            let first = requestRange.lowerBound / Self.pageSize
            let last = (requestRange.upperBound - 1) / Self.pageSize
            var pages = [Page]()
            pages.reserveCapacity(last - first + 1)
            for identifier in (first / Self.fanout)...(last / Self.fanout) {
                let node = try leaf(identifier, writing: patch != nil)
                let start = identifier * Self.fanout
                for number in max(first, start)...min(last, start + Self.fanout - 1) {
                    pages.append(try Page(number, node, staged: staged))
                }
            }

            var ciphertext = Data(count: pages.count * Self.pageSize)
            try batches(pages.map(\.sourceOffset)) { position, range in
                ciphertext.replaceSubrange(range, with: try read(position, count: range.count))
            }
            var output = patch == nil ? try PhoneMemory.buffer(count: max(16, length)).suffix(length) : Data()
            for (index, page) in pages.enumerated() {
                try check()
                let start = index * Self.pageSize
                let range = start..<(start + Self.pageSize)
                let overlap = requestRange.clamped(to: page.base..<(page.base + Self.pageSize))
                let withinPage = (overlap.lowerBound - page.base)..<(overlap.upperBound - page.base)
                let withinRequest = (overlap.lowerBound - Int(offset))..<(overlap.upperBound - Int(offset))
                var clear = Data()
                defer { clear.wipeBlock() }
                if let position = page.sourceOffset {
                    let box = try page.entry.box(ciphertext[range])
                    clear = try open(box, .page, at: position)
                }
                if let patch {
                    let box: AES.GCM.SealedBox
                    if overlap.count == Self.pageSize {
                        let full = patch.dropFirst(withinRequest.lowerBound).prefix(Self.pageSize)
                        box = try seal(full, .page, at: page.targetOffset)
                    } else {
                        if page.entry.slot == 0 { clear = Data(count: Self.pageSize) }
                        clear.withUnsafeMutableBytes { destination in
                            patch.withUnsafeBytes { destination[withinPage].copyBytes(from: $0[withinRequest]) }
                        }
                        box = try seal(clear, .page, at: page.targetOffset)
                    }
                    let sealed = box.ciphertext
                    staged[page.targetOffset] = SHA256.hash(data: sealed)
                    ciphertext.replaceSubrange(range, with: sealed)
                    page.leaf.set(page.index, Entry(slot: page.destination, box: box))
                } else if page.entry.slot != 0 {
                    output.withUnsafeMutableBytes { destination in
                        clear.withUnsafeBytes { destination[withinRequest].copyBytes(from: $0[withinPage]) }
                    }
                }
            }
            if patch != nil {
                try batches(pages.map(\.targetOffset)) { position, range in
                    try write(ciphertext[range], at: position)
                }
            }
            return output
        }
    }

    private func read(_ position: Int, count: Int) throws -> Data {
        try check()
        var bytes = Data(count: count)
        let readCount = bytes.withUnsafeMutableBytes {
            pread(file.fileDescriptor, $0.baseAddress, count, off_t(position))
        }
        guard readCount == count else { throw Self.invalid }
        return bytes
    }

    private func write(_ bytes: Data, at position: Int) throws {
        try check()
        let written = bytes.withUnsafeBytes {
            pwrite(file.fileDescriptor, $0.baseAddress, $0.count, off_t(position))
        }
        guard written == bytes.count else { throw Self.invalid }
    }

    // The barrier orders the new slots before the root. Only publish()'s
    // F_FULLFSYNC makes the whole transaction durable before an acknowledgement.
    private func orderStagedWrites() throws {
        if creating { return try syncThenCheck() }
        if fcntl(file.fileDescriptor, F_BARRIERFSYNC) == 0 {
            return try check()
        }
        let failure = errno
        guard failure == ENOTSUP || failure == ENOTTY || failure == EINVAL else {
            throw Self.invalid
        }
        // Unsupported barriers can only fall back to the stronger full flush.
        try check()
        try syncThenCheck()
    }

    private func syncThenCheck() throws {
        guard fcntl(file.fileDescriptor, F_FULLFSYNC) == 0 else { throw Self.invalid }
        try check()
    }
}

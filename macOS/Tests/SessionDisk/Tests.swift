import CryptoKit
import Darwin
import Foundation

struct LabError: Error {
    let message: String
    init(_ message: String) { self.message = message }
}

private let pageSize = 16_384
private let capacity = 68_786_585_600
private let roots = 2 * capacity
private let rootSize = 2048
private let rootPairSize = 2 * rootSize
private let fileSize = roots + 512 * 1024 * 1024
private let volume = Data(1...32)

private func require(_ condition: Bool, line: Int = #line) throws {
    if !condition { throw LabError("Failed on line \(line)") }
}

private func rejects<Result>(_ operation: () throws -> Result, line: Int = #line) throws {
    do { _ = try operation() } catch { return }
    throw LabError("Expected rejection on line \(line)")
}

private final class Source: SessionKeySource {
    private let key = SymmetricKey(size: .bits256)
    private var borrowed = false
    var revoked = false
    var remaining: Int?
    var denyAfterUse = false
    var revokeWhen: (() throws -> Bool)?

    func check() throws {
        precondition(!borrowed)
        if try revokeWhen?() == true { revoked = true }
        if revoked { throw LabError("Revoked") }
    }

    func withKey(_ use: (SymmetricKey) throws -> Void) throws {
        try check()
        borrowed = true
        defer { borrowed = false }
        try use(key)
        if denyAfterUse { throw LabError("Expired during use") }
        if let remaining {
            self.remaining = remaining - 1
            if remaining == 1 { revoked = true }
        }
    }
}

private func read(_ disk: SessionDisk, _ offset: Int, _ length: Int) throws -> Data {
    try disk.transfer(offset: UInt64(offset), length: length, patch: nil)
}

private func write(_ disk: SessionDisk, _ offset: Int, _ patch: Data) throws {
    try require(try disk.transfer(offset: UInt64(offset), length: patch.count, patch: patch).isEmpty)
}

private func raw(_ file: FileHandle, _ offset: Int, _ count: Int) throws -> Data {
    try file.seek(toOffset: UInt64(offset))
    let bytes = try file.read(upToCount: count) ?? Data()
    try require(bytes.count == count)
    return bytes
}

private func replace(_ file: FileHandle, _ offset: Int, _ bytes: Data) throws {
    try file.seek(toOffset: UInt64(offset))
    try file.write(contentsOf: bytes)
}

private func fresh(_ path: String, _ body: (FileHandle, Source) throws -> Void) throws {
    let descriptor = open(path, O_CREAT | O_EXCL | O_RDWR, 0o600)
    try require(descriptor >= 0)
    let file = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
    defer { try? file.close(); unlink(path) }
    try require(ftruncate(descriptor, off_t(fileSize)) == 0)
    try PhoneMemory.disableCaching(descriptor)
    try body(file, Source())
}

private func attach(_ file: FileHandle, _ source: Source, creating: Bool = false) throws -> SessionDisk {
    try SessionDisk(volume: volume, file: file, creating: creating, source: source)
}

private func installed(_ file: FileHandle, _ source: Source) throws -> SessionDisk {
    let creator = try attach(file, source, creating: true)
    try write(creator, 0, Data(repeating: 0x54, count: 2 * pageSize))
    try creator.commit()
    try rejects { try attach(file, source) }
    try creator.finalize()
    try rejects { try creator.finalize() }
    try rejects { try read(creator, 0, 1) }
    return try attach(file, source)
}

// Only the test executable sees this overload. Forward every non-injected
// operation to Darwin, including the real barriers and full device flushes.
private var syncProbe: ((Int32, Int32) -> Int32)?
private var cacheProbe: ((Int32, Int32) -> Int32)?
extension SessionDisk {
    func fcntl(_ fd: Int32, _ command: Int32, _ value: Int32) -> Int32 {
        if command == F_NOCACHE, let cacheProbe { return cacheProbe(fd, value) }
        return Darwin.fcntl(fd, command, value)
    }

    func fcntl(_ fd: Int32, _ command: Int32) -> Int32 {
        if command == F_BARRIERFSYNC || command == F_FULLFSYNC, let syncProbe {
            return syncProbe(fd, command)
        }
        return Darwin.fcntl(fd, command)
    }
}

private func cachedGuestReads(_ file: FileHandle, _ source: Source) throws {
    var calls = [Int32]()
    cacheProbe = { fd, value in
        calls.append(value)
        return Darwin.fcntl(fd, F_NOCACHE, value)
    }
    defer { cacheProbe = nil }
    let disk = try installed(file, source)
    let guestEnd = 64 << 30
    try require(try read(disk, capacity - 1, 1) == Data([0]))
    try require(try read(disk, guestEnd - 1, 2) == Data(count: 2))
    try require(calls.isEmpty)
    try require(try read(disk, 0, 1) == Data([0x54]))
    try require(calls == [0, 1])
    for value: UInt8 in [1, 2, 3] {
        calls.removeAll()
        try write(disk, 0, Data([value]))
        try require(try read(disk, 0, 1) == Data([value]))
        try disk.commit()
        try require(calls.isEmpty)
        try require(try read(disk, 0, 1) == Data([value]))
        try require(calls == [0, 1])
    }
    source.revoked = true
    try rejects { try read(disk, 0, 1) }
    try require(calls == [0, 1])
}

private func cacheFailureCases(_ path: String) throws {
    // Warm each authenticated path, then modify it through a second file descriptor.
    for position in [0, roots, roots + rootSize, roots + pageSize,
                     roots + (2 * 8200 + 1) * pageSize, roots + (2 * 8217 + 1) * pageSize] {
        try fresh(path) { file, source in
            let disk = try installed(file, source)
            try require(try read(disk, 0, 1) == Data([0x54]))
            let other = try FileHandle(forUpdating: URL(fileURLWithPath: path))
            let byte = try raw(other, position, 1)
            try replace(other, position, Data([byte[0] ^ 1]))
            try other.synchronize()
            try other.close()
            try rejects { try read(disk, 0, 1) }
            try rejects { try disk.commit() }
        }
    }
    try fresh(path) { file, source in
        let disk = try installed(file, source)
        var attempted = false
        cacheProbe = { _, value in
            attempted = value == 0
            errno = ENOTSUP
            return -1
        }
        defer { cacheProbe = nil }
        try require(try read(disk, 0, 1) == Data([0x54]))
        try require(attempted)
        try write(disk, 0, Data([0x11]))
        try disk.commit()
    }
    // Simulate a lost descriptor between a failed enable and the uncached retry.
    try fresh(path) { file, source in
        let disk = try installed(file, source)
        cacheProbe = { _, _ in
            try? file.close()
            errno = EBADF
            return -1
        }
        defer { cacheProbe = nil }
        try rejects { try read(disk, 0, 1) }
        try rejects { try disk.commit() }
    }
    enum Fault: CaseIterable { case revokeBeforeRead, revokeAtReset, failedReset }
    for fault in Fault.allCases {
        try fresh(path) { file, source in
            let disk = try installed(file, source)
            var calls = [Int32]()
            cacheProbe = { fd, value in
                calls.append(value)
                if value == 1 && fault == .failedReset { errno = EIO; return -1 }
                if (value == 0 && fault == .revokeBeforeRead) || (value == 1 && fault == .revokeAtReset) {
                    source.revoked = true
                }
                return Darwin.fcntl(fd, F_NOCACHE, value)
            }
            defer { cacheProbe = nil }
            try rejects { try read(disk, 0, 1) }
            try require(calls == [0, 1])
            source.revoked = false
            try rejects { try write(disk, 0, Data([0x23])) }
        }
    }
    print("GA05 ciphertext reads, warm tampering, revocation and cache reset failure passed")
}

private func synchronizationOrder(_ file: FileHandle, _ source: Source) throws {
    var calls = [Int32]()
    syncProbe = { fd, command in
        calls.append(command)
        return Darwin.fcntl(fd, command)
    }
    defer { syncProbe = nil }
    let disk = try installed(file, source)
    try require(calls == Array(repeating: F_FULLFSYNC, count: 4))
    calls.removeAll()
    let original = try raw(file, roots, rootPairSize)
    // installed() populated leaf zero's first slot. The next commit must
    // have written its alternate slot before it can order the root update.
    let nextLeaf = roots + 2 * pageSize
    let previousLeaf = try raw(file, nextLeaf, pageSize)
    var rootChanged = [Bool]()
    var barrierUnavailable = false
    syncProbe = { fd, command in
        calls.append(command)
        do {
            rootChanged.append(try raw(file, roots, rootPairSize) != original)
            try require(try raw(file, nextLeaf, pageSize) != previousLeaf)
        } catch { errno = EIO; return -1 }
        let status = Darwin.fcntl(fd, command)
        if command == F_BARRIERFSYNC && status != 0 { barrierUnavailable = true }
        return status
    }
    try write(disk, 0, Data([0x23]))
    try write(disk, pageSize + 2, Data([0x57]))
    try disk.commit()
    try disk.commit() // a clean flush adds no synchronization
    let expected = barrierUnavailable ? [F_BARRIERFSYNC, F_FULLFSYNC, F_FULLFSYNC] : [F_BARRIERFSYNC, F_FULLFSYNC]
    try require(calls == expected)
    try require(rootChanged == (barrierUnavailable ? [false, false, true] : [false, true]))
    let reopened = try attach(file, source)
    try require(try read(reopened, 0, 1) == Data([0x23]))
    try require(try read(reopened, pageSize + 2, 1) == Data([0x57]))
}

private func synchronizationFailures(_ path: String) throws {
    for failure in [ENOTSUP, ENOTTY, EINVAL, EIO, ENOSPC] {
        try fresh(path) { file, source in
            let disk = try installed(file, source)
            let original = try raw(file, roots, rootPairSize)
            try write(disk, 0, Data([0x29]))
            var calls = [Int32]()
            syncProbe = { fd, command in
                calls.append(command)
                if command == F_BARRIERFSYNC { errno = failure; return -1 }
                return Darwin.fcntl(fd, command)
            }
            defer { syncProbe = nil }
            if [EIO, ENOSPC].contains(failure) {
                try rejects { try disk.commit() }
                try rejects { try disk.commit() }
                try require(calls == [F_BARRIERFSYNC])
                try require(try raw(file, roots, rootPairSize) == original)
            } else {
                try disk.commit()
                try require(calls == [F_BARRIERFSYNC, F_FULLFSYNC, F_FULLFSYNC])
                try require(try read(attach(file, source), 0, 1) == Data([0x29]))
            }
        }
    }
    enum Fault: CaseIterable { case revokeAtBarrier, revokeBeforeFallback, failedFallback, failedRoot }
    for fault in Fault.allCases {
        try fresh(path) { file, source in
            let disk = try installed(file, source)
            let original = try raw(file, roots, rootPairSize)
            try write(disk, 0, Data([0x33]))
            var calls = [Int32]()
            syncProbe = { fd, command in
                calls.append(command)
                if command == F_FULLFSYNC { errno = EIO; return -1 }
                if fault == .failedFallback || fault == .revokeBeforeFallback {
                    source.revoked = fault == .revokeBeforeFallback
                    errno = ENOTSUP
                    return -1
                }
                // Inject the later fault even on systems without barriers.
                let status = Darwin.fcntl(fd, F_FULLFSYNC)
                source.revoked = fault == .revokeAtBarrier
                return status
            }
            defer { syncProbe = nil }
            try rejects { try disk.commit() }
            try rejects { try write(disk, 0, Data([0x44])) }
            try rejects { try read(disk, 0, 1) }
            let revoked = fault == .revokeAtBarrier || fault == .revokeBeforeFallback
            try require(calls == (revoked ? [F_BARRIERFSYNC] : [F_BARRIERFSYNC, F_FULLFSYNC]))
            let changed = try raw(file, roots, rootPairSize) != original
            try require(changed == (fault == .failedRoot))
        }
    }
    print("GA05 barrier, durable root, unsupported operations, I/O failures and revocation passed")
}

private func lifecycle(_ file: FileHandle, _ source: Source) throws {
    try rejects { try attach(file, source) }
    let descriptor = file.fileDescriptor
    try require(fchmod(descriptor, 0o640) == 0)
    try rejects { try attach(file, source, creating: true) }
    try require(fchmod(descriptor, 0o600) == 0)
    try rejects { try SessionDisk(volume: volume.dropFirst(), file: file, creating: true, source: source) }
    try require(fcntl(descriptor, F_SETFL, O_APPEND) == 0)
    try rejects { try attach(file, source, creating: true) }
    try require(fcntl(descriptor, F_SETFL, 0) == 0)
    let disk = try installed(file, source)
    try require(try read(disk, 0, 1) == Data([0x54]))
    try rejects { try disk.finalize() }
    try rejects { try attach(file, source, creating: true) }
    try rejects { try attach(file, Source()) }
    try rejects { try SessionDisk(volume: Data(0..<32), file: file, creating: false, source: source) }
    for (offset, length) in [(UInt64.max, 1), (UInt64(capacity - 1), 2), (0, 0), (0, -1), (0, 1_048_577)] {
        let reader = try attach(file, source)
        try rejects { try reader.transfer(offset: offset, length: length, patch: nil) }
    }
    let reader = try attach(file, source)
    try rejects { try reader.transfer(offset: 0, length: 1, patch: Data()) }
    let truncated = try attach(file, source)
    try require(ftruncate(descriptor, off_t(fileSize - 1)) == 0)
    try rejects { try read(truncated, capacity - 1, 1) }
    try rejects { try attach(file, source) }
    try rejects { try attach(file, source, creating: true) }
}

private func transfers(_ file: FileHandle, _ source: Source) throws {
    let creator = try attach(file, source, creating: true)
    try require(try read(creator, capacity - 1, 1) == Data([0]))
    let edges = [pageSize, 512 * pageSize, 512 * 512 * pageSize, 64 << 30, capacity]
    for edge in edges {
        try write(creator, edge - 3, Data([1, 2, 3]))
        try write(creator, edge - 2, Data([4, 5]))
        try require(try read(creator, edge - 4, 4) == Data([0, 1, 4, 5]))
    }
    try creator.commit()
    try creator.commit()
    try creator.finalize()
    let disk = try attach(file, source)
    for edge in edges.dropLast() {
        try require(try read(disk, edge - 4, 6) == Data([0, 1, 4, 5, 0, 0]))
        try write(disk, edge - 1, Data([6, 7]))
        try write(disk, edge - 2, Data([8, 9, 10]))
    }
    try disk.commit()
    let reopened = try attach(file, source)
    for edge in edges.dropLast() {
        try require(try read(reopened, edge - 4, 6) == Data([0, 1, 8, 9, 10, 0]))
    }
    try require(try read(reopened, capacity - 4, 4) == Data([0, 1, 4, 5]))
    try require(try read(reopened, capacity / 2, pageSize) == Data(count: pageSize))
    var status = stat()
    try require(fstat(file.fileDescriptor, &status) == 0)
    print("GA05 sparse size \(status.st_size), allocated \(status.st_blocks * 512) bytes")
    try require(status.st_size == fileSize && status.st_blocks * 512 < fileSize / 1024)
}

private func corruption(_ file: FileHandle, _ source: Source) throws {
    let writer = try installed(file, source)
    let previous = try raw(file, roots, rootPairSize)
    try require(roots.isMultiple(of: 4096) && rootPairSize == 4096)
    try require(try raw(file, roots + rootPairSize, rootPairSize) == Data(count: rootPairSize))
    let original = try raw(file, 0, pageSize)
    try require(original != Data(count: pageSize) && original != Data(repeating: 0x54, count: pageSize))
    try require(try raw(file, pageSize, pageSize) != original)
    try write(writer, 0, Data([1]))
    let staged = try raw(file, capacity, pageSize)
    try write(writer, 1, Data([2]))
    try require(try raw(file, capacity, pageSize) != staged)
    try require(try raw(file, 0, pageSize) == original)
    try require(try read(attach(file, source), 0, 2) == Data([0x54, 0x54]))
    try writer.commit()
    try require(try read(attach(file, source), 0, 2) == Data([1, 2]))
    try require(try raw(file, 0, pageSize) == original)
    for position in [roots, roots + rootSize] {
        let saved = try raw(file, position, rootSize)
        var torn = saved
        torn[rootSize - 8] ^= 1
        let other = try raw(file, position == roots ? roots + rootSize : roots, rootSize)
        for damage in [Data(count: rootSize), torn, other, previous.dropFirst(position - roots).prefix(rootSize)] {
            try replace(file, position, damage)
            try rejects { try attach(file, source) }
        }
        try replace(file, position, saved)
    }
    let latest = try raw(file, capacity, pageSize)
    for damage in [original, staged, Data(count: pageSize), try raw(file, pageSize, pageSize)] {
        try replace(file, capacity, damage)
        try rejects { try read(attach(file, source), 0, 1) }
        try rejects { try write(attach(file, source), 0, Data(count: pageSize)) }
    }
    try replace(file, capacity, latest)
    try require(try read(attach(file, source), 0, 2) == Data([1, 2]))
    let active = try attach(file, source)
    let committed = try raw(file, roots, rootPairSize)
    try replace(file, roots, previous)
    try rejects { try read(active, 0, 2) }
    try replace(file, roots, committed)
}

private func offlineRollback(_ file: FileHandle, _ source: Source) throws {
    let older: Data
    do {
        let writer = try installed(file, source)
        older = try raw(file, roots, rootPairSize)
        try write(writer, 0, Data([0x19]))
        try writer.commit()
        try require(try read(attach(file, source), 0, 1) == Data([0x19]))
    }
    try replace(file, roots, older)
    try file.synchronize()
    let reopened = try attach(file, source)
    try require(try read(reopened, 0, 1) == Data([0x54]))
    print("GA05 P0 rollback reproduced. Replaying both old roots succeeds while their tree and pages remain intact.")
}

private func staging(_ file: FileHandle, _ source: Source) throws {
    let writer = try installed(file, source)
    let patch = Data(repeating: 0x28, count: pageSize)
    try write(writer, 0, patch)
    let first = try raw(file, capacity, pageSize)
    try write(writer, 0, patch)
    try require(try raw(file, capacity, pageSize) != first)
    try require(try read(writer, 0, pageSize) == patch)
    try replace(file, capacity, first)
    try rejects { try read(writer, 0, pageSize) }
    try rejects { try writer.commit() }
    let retry = try attach(file, source)
    try write(retry, 0, patch)
    try write(retry, 0, Data([0x41]))
    try replace(file, capacity, first)
    try rejects { try retry.commit() }
    try require(try read(attach(file, source), 0, 1) == Data([0x54]))
}

private func damagedBeforeCommit(_ file: FileHandle, _ source: Source) throws {
    let disk = try installed(file, source)
    let originalRoots = try raw(file, roots, rootPairSize)
    let patch = Data(repeating: 0x47, count: 1 << 20)
    try write(disk, 0, patch)
    try write(disk, patch.count, patch)
    try write(disk, capacity - 1, Data([0x91]))
    let lastByte = 2 * patch.count - 1
    let saved = try raw(file, lastByte, 1)
    try replace(file, lastByte, Data([saved[0] ^ 1]))
    try rejects { try disk.commit() }
    try rejects { try disk.commit() }
    try require(try raw(file, roots, originalRoots.count) == originalRoots)
    let prior = try attach(file, source)
    try require(try read(prior, 0, 1) == Data([0x54]))
    try require(try read(prior, lastByte, 1) == Data([0]))
    try require(try read(prior, capacity - 1, 1) == Data([0]))
}

private func revokedAfterRootWrite(_ file: FileHandle, _ source: Source) throws {
    let disk = try installed(file, source)
    let original = try raw(file, roots, rootPairSize)
    try write(disk, 0, Data([0x69]))
    source.revokeWhen = { try raw(file, roots, rootPairSize) != original }
    try rejects { try disk.commit() }
    try require(source.revoked)
    source.revokeWhen = nil
    let published = try raw(file, roots, rootPairSize)
    try rejects { try disk.commit() }
    try rejects { try write(disk, 1, Data([1])) }
    try require(try raw(file, roots, rootPairSize) == published)
    source.revoked = false
    try require(try read(attach(file, source), 0, 1) == Data([0x69]))
}

private func limitedRootWrite(_ file: FileHandle, _ source: Source) throws {
    let creator = try attach(file, source, creating: true)
    try write(creator, 0, Data([0x25]))
    try creator.commit()
    let original = try raw(file, roots, rootPairSize)
    var saved = rlimit()
    try require(getrlimit(RLIMIT_FSIZE, &saved) == 0)
    var limited = saved
    limited.rlim_cur = rlim_t(roots + rootSize)
    let handler = signal(SIGXFSZ, SIG_IGN)
    defer { signal(SIGXFSZ, handler) }
    try require(setrlimit(RLIMIT_FSIZE, &limited) == 0)
    defer {
        let restored = setrlimit(RLIMIT_FSIZE, &saved)
        precondition(restored == 0)
    }
    try rejects { try creator.finalize() }
    try rejects { try creator.finalize() }
    let actual = try raw(file, roots, rootPairSize)
    try require(actual.suffix(rootSize) == original.suffix(rootSize))
    try rejects { try attach(file, source) }
    print(actual == original ? "GA05 root write refused by file limit" : "GA05 short root write rejected")
}

private func lostSource(_ file: FileHandle, _ source: Source) throws {
    func temporarySession() throws -> SessionDisk {
        let temporary = Source()
        return try attach(file, temporary, creating: true)
    }
    let disk = try temporarySession()
    try rejects { try read(disk, 0, 1) }
    try rejects { try attach(file, source) }
}

private func mapping(_ file: FileHandle, _ source: Source) throws {
    let disk = try installed(file, source)
    let positions = [0, 8200, 8217].map { roots + (2 * $0 + 1) * pageSize }
    let first = try positions.map { try raw(file, $0, pageSize) }
    try write(disk, 2, Data([0x37]))
    try disk.commit()
    for (index, position) in positions.enumerated() {
        try require(try raw(file, position, pageSize) == first[index])
        let saved = try raw(file, position + pageSize, pageSize)
        var flipped = saved
        flipped[pageSize - 1] ^= 1
        for damage in [flipped, first[index], Data(count: pageSize)] {
            try replace(file, position + pageSize, damage)
            try rejects { try read(attach(file, source), 3 * pageSize, 1) }
            try rejects { try write(attach(file, source), 0, Data([0])) }
        }
        try replace(file, position + pageSize, saved)
    }
    try require(try read(attach(file, source), 2, 1) == Data([0x37]))
}

private func generations(_ file: FileHandle, _ source: Source) throws {
    let initial = try installed(file, source)
    var expected = try read(initial, 0, 5 * pageSize)
    for generation in 1...5 {
        let disk = try attach(file, source)
        let offset = (generation % 3) * pageSize + 5
        let patch = Data(repeating: UInt8(generation), count: pageSize + 7)
        try write(disk, offset, patch)
        expected.replaceSubrange(offset..<(offset + patch.count), with: patch)
        try write(disk, offset + 3, Data([0x21]))
        expected[offset + 3] = 0x21
        try require(try read(disk, 0, expected.count) == expected)
        try disk.commit()
        try require(try read(attach(file, source), 0, expected.count) == expected)
    }
    let reader = try attach(file, source)
    let writer = try attach(file, source)
    try write(writer, pageSize, Data([0x42]))
    try writer.commit()
    try rejects { try write(reader, pageSize, Data([0x43])) }
}

private func revocation(_ file: FileHandle, _ source: Source) throws {
    let expired = try installed(file, source)
    source.denyAfterUse = true
    try rejects { try read(expired, 0, 1) }
    source.denyAfterUse = false
    for borrow in 1...5 {
        let reader = try attach(file, source)
        source.remaining = borrow
        try rejects { try read(reader, 0, 2 * pageSize) }
        try require(source.revoked)
        try rejects { try attach(file, source) }
        source.revoked = false
        try rejects { try read(reader, 0, 1) }
        let writer = try attach(file, source)
        try write(writer, 0, Data([8]))
        try write(writer, 0, Data([9]))
        source.remaining = borrow
        try rejects { try writer.commit() }
        try require(source.revoked)
        source.revoked = false
        try rejects { try writer.commit() }
        try require(try read(attach(file, source), 0, 1) == Data([0x54]))
    }
    let interrupted = try attach(file, source)
    let before = try raw(file, capacity, 2 * pageSize)
    source.remaining = 5
    try rejects { try write(interrupted, 0, Data(count: 2 * pageSize)) }
    try require(try raw(file, capacity, 2 * pageSize) == before)
    try require(source.revoked)
    source.revoked = false
    let sparse = try attach(file, source)
    source.revoked = true
    try rejects { try read(sparse, capacity - 1, 1) }
}

private func benchmark(_ file: FileHandle, _ source: Source) throws {
    let disk = try attach(file, source, creating: true)
    let chunk = Data(repeating: 0x63, count: (1 << 20) + 7).dropFirst(7)
    let start = ContinuousClock.now
    let offsets = (0..<16).map { 7 + $0 * chunk.count }
    for offset in offsets { try write(disk, offset, chunk) }
    try disk.commit()
    let written = ContinuousClock.now
    try disk.finalize()
    let reader = try attach(file, source)
    let opened = ContinuousClock.now
    for offset in offsets { try require(try read(reader, offset, chunk.count) == chunk) }
    print("GA05 16 MiB, write + commit \(written - start), read + compare \(ContinuousClock.now - opened)")
    let block = Data(repeating: 0x72, count: 4096)
    let blocks = (1..<(offsets.count * chunk.count / block.count)).shuffled().prefix(100)
    var samples = [Duration]()
    for index in blocks {
        let started = ContinuousClock.now
        try write(reader, index * block.count, block)
        try reader.commit()
        samples.append(ContinuousClock.now - started)
    }
    let reopened = try attach(file, source)
    for index in blocks { try require(try read(reopened, index * block.count, block.count) == block) }
    samples.sort()
    print("GA05 4 KiB random write + commit, 100 samples, p50 \(samples[49]), p95 \(samples[94]), max \(samples[99])")
}

@main
private enum Tests {
    static func main() throws {
        try PhoneMemory.prepare()
        let path = CommandLine.arguments[1]
        try fresh(path, synchronizationOrder)
        try synchronizationFailures(path)
        try fresh(path, cachedGuestReads)
        try cacheFailureCases(path)
        for phase in 0...3 {
            try fresh(path) { file, source in
                let creator = try attach(file, source, creating: true)
                if phase >= 2 { try write(creator, 0, Data([2])) }
                try creator.commit()
                if phase == 1 || phase == 2 { try write(creator, 0, Data([1])) }
                if phase == 3 { source.remaining = 2 }
                try rejects { try creator.finalize() }
                source.revoked = false
                try rejects { try attach(file, source) }
            }
        }
        for test in [damagedBeforeCommit, lifecycle, transfers, corruption, offlineRollback, staging,
                     lostSource, mapping, generations, revocation, revokedAfterRootWrite, limitedRootWrite, benchmark] {
            try fresh(path, test)
        }
        print("GA05 SessionDisk tests passed")
    }
}

import CryptoKit
import Darwin
import Foundation

struct LabError: Error {
    let message: String
    init(_ message: String) { self.message = message }
}

private final class Source: SessionKeySource {
    private let key = SymmetricKey(size: .bits256)
    func check() throws {}
    func withKey(_ use: (SymmetricKey) throws -> Void) throws { try use(key) }
}

// Only this single-threaded benchmark can upgrade runtime barriers to full syncs.
private var syncCommand: ((Int32) -> Int32)?
private var forceUncached = false
extension SessionDisk {
    func fcntl(_ fd: Int32, _ cmd: Int32, _ value: Int32) -> Int32 {
        Darwin.fcntl(fd, cmd, forceUncached && cmd == F_NOCACHE ? 1 : value)
    }

    func fcntl(_ fd: Int32, _ cmd: Int32) -> Int32 {
        Darwin.fcntl(fd, syncCommand?(cmd) ?? cmd)
    }
}

private let initial = Data(repeating: 0xff, count: 1 << 20)
private let writes: [(UInt64, Data)] = (0..<144).map { index in
    // 97 is coprime to 256, so the same scattered blocks are overwritten exactly once.
    let offset = (index * 97 % 256) * 4096
    return (UInt64(offset), Data(repeating: UInt8(index + 1), count: 4096))
}

private func sample(_ path: String, round: Int, batch: Int, baseline: Bool) throws {
    let fd = open(path, O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0o600)
    guard fd >= 0 else { throw LabError("Cannot create GA05 test file") }
    let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    defer { unlink(path) }
    let fileSize = 2 * 68_786_585_600 + 512 * 1024 * 1024
    guard ftruncate(fd, off_t(fileSize)) == 0 else { throw LabError("Cannot size GA05 test file") }
    try PhoneMemory.disableCaching(fd)
    let volume = Data(1...32)
    let source = Source()
    defer { withExtendedLifetime(source) {} } // SessionDisk holds a weak reference.
    let creator = try SessionDisk(volume: volume, file: file, creating: true, source: source)
    _ = try creator.transfer(offset: 0, length: initial.count, patch: initial)
    try creator.commit()
    try creator.finalize()

    let disk = try SessionDisk(volume: volume, file: file, creating: false, source: source)
    let commits = (writes.count + batch - 1) / batch
    var requested = [Int32]()
    requested.reserveCapacity(2 * commits)
    syncCommand = { cmd in
        if cmd == F_BARRIERFSYNC || cmd == F_FULLFSYNC { requested.append(cmd) }
        return baseline && cmd == F_BARRIERFSYNC ? F_FULLFSYNC : cmd
    }
    defer { syncCommand = nil }
    let elapsed = try ContinuousClock().measure {
        for start in stride(from: 0, to: writes.count, by: batch) {
            for (offset, data) in writes[start...].prefix(batch) {
                _ = try disk.transfer(offset: offset, length: data.count, patch: data)
            }
            try disk.commit()
        }
    }
    guard requested == (0..<commits).flatMap({ _ in [F_BARRIERFSYNC, F_FULLFSYNC] }) else {
        throw LabError("Expected one barrier then one full sync per runtime commit")
    }
    try file.close()

    let reader = try FileHandle(forUpdating: URL(fileURLWithPath: path))
    try PhoneMemory.disableCaching(reader.fileDescriptor)
    let reopened = try SessionDisk(volume: volume, file: reader, creating: false, source: source)
    var expected = initial
    for (offset, data) in writes {
        expected.replaceSubrange(Int(offset)..<(Int(offset) + data.count), with: data)
    }
    if batch == 8 {
        // Each mode starts with a fresh inode before the full-volume comparison
        // can prime the file cache. F_NOCACHE does not evict existing cached data.
        forceUncached = baseline
        defer { forceUncached = false }
        let time = try ContinuousClock().measure {
            for _ in 0..<4 {
                for (offset, data) in writes {
                    guard try reopened.transfer(offset: offset, length: data.count, patch: nil) == data else {
                        throw LabError("GA05 data mismatch on repeated read")
                    }
                }
            }
        }
        print("GA05 round \(round), \(writes.count * 4) repeated 4 KiB reads, ciphertext cache \(!baseline), \(time)")
    }
    guard try reopened.transfer(offset: 0, length: expected.count, patch: nil) == expected else {
        throw LabError("GA05 data mismatch after reopen")
    }
    try reader.close()
    let mode = baseline ? "full+full" : "barrier+full"
    print("GA05 round \(round) \(mode), \(writes.count) × 4 KiB, batch \(batch), \(commits) commits, write + commit \(elapsed), reopen OK")
}

@main
private enum Bench {
    static func main() throws {
        try PhoneMemory.prepare()
        for round in 1...2 {
            for batch in [1, 8, 32] {
                for baseline in [round == 1, round != 1] {
                    try sample(CommandLine.arguments[1], round: round, batch: batch, baseline: baseline)
                }
            }
        }
    }
}

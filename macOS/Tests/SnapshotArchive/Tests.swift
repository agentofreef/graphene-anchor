import CryptoKit
import Darwin
import Foundation

private typealias Archive = PhoneSnapshotArchive
private let fm = FileManager.default
private let mib = 1 << 20

private enum Failure: Error {
    case expectation(Int)
    case cancelled
}

private func require(_ condition: Bool, line: Int = #line) throws {
    if !condition { throw Failure.expectation(line) }
}

private func rejects<T>(line: Int = #line, _ action: () throws -> T) throws {
    do { _ = try action() }
    catch Failure.expectation(let at) { throw Failure.expectation(at) }
    catch { return }
    throw Failure.expectation(line)
}

private func metadata(_ url: URL) throws -> stat {
    var value = stat()
    try require(lstat(url.path, &value) == 0)
    return value
}

private func missing(_ url: URL) -> Bool {
    var value = stat()
    return lstat(url.path, &value) == -1 && errno == ENOENT
}

private struct Fixture {
    let folder: URL
    let state: URL
    let auxiliary: URL
    let restored: URL
    let restoredAuxiliary: URL
    let key = Curve25519.KeyAgreement.PrivateKey()
    let context = Data("synthetic workspace and snapshot identity".utf8)
    var archive: URL { folder.appending(path: Archive.name) }

    init(_ root: URL) throws {
        folder = root.appending(path: "archive")
        let ram = root.appending(path: "synthetic-sources")
        let aux = root.appending(path: "synthetic-auxiliary")
        for path in [folder, ram, aux] { try require(mkdir(path.path, 0o700) == 0) }
        state = ram.appending(path: "source.vzvmsave")
        auxiliary = aux.appending(path: "AuxiliaryStorage")
        restored = ram.appending(path: "restored.vzvmsave")
        restoredAuxiliary = aux.appending(path: "restored")
    }

    func save(check: () throws -> Void = {}) throws {
        try Archive.save(in: folder, state: state, auxiliary: auxiliary,
                         recipient: key.publicKey, context: context, check: check)
    }

    func restore(recipient: Curve25519.KeyAgreement.PrivateKey? = nil, using: Data? = nil,
                 check: () throws -> Void = {}) throws {
        try Archive.restore(in: folder, state: restored, auxiliary: restoredAuxiliary,
                            recipient: recipient ?? key, context: using ?? context, check: check)
    }

    func assertEmpty(line: Int = #line) throws {
        try require(missing(restored) && missing(restoredAuxiliary), line: line)
    }

    func clearOutputs() throws {
        try fm.removeItem(at: restored)
        try fm.removeItem(at: restoredAuxiliary)
    }

    func seed(_ bytes: Int = 2 * mib + 7, _ extra: Int = 17) throws {
        try Data(repeating: 0x31, count: bytes).write(to: state)
        try Data(repeating: 0x62, count: extra).write(to: auxiliary)
    }

    func assertUnchanged(_ expected: Data, _ inode: ino_t, line: Int = #line) throws {
        try require(try metadata(archive).st_ino == inode, line: line)
        try require(try Data(contentsOf: archive) == expected, line: line)
    }

    // T07. Also check the v1 framing with an independent native HPKE sender.
    func integrity() throws {
        let prefix = Data("GASNAP01".utf8)
        let suite = HPKE.Ciphersuite(kem: .Curve25519_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .AES_GCM_256)
        func be(_ n: UInt64) -> Data { withUnsafeBytes(of: n.bigEndian) { Data($0) } }
        func packet(_ a: UInt64, _ b: UInt64, role: UInt8 = 1, offset: UInt64 = 0) throws -> Data {
            var sender = try HPKE.Sender(recipientKey: key.publicKey, ciphersuite: suite, info: prefix + context)
            let lengths = be(a) + be(b)
            let header = prefix + sender.encapsulatedKey
            var data = header + (try sender.seal(lengths, authenticating: header))
            data += try sender.seal(Data([9]), authenticating: lengths + [0] + be(0) + be(1))
            data += try sender.seal(Data([8]), authenticating: lengths + [role] + be(offset) + be(1))
            return data
        }
        func damaged(_ data: Data, line: Int = #line) throws {
            try data.write(to: archive)
            let inode = try metadata(archive).st_ino
            try rejects(line: line) { try restore() }
            try assertEmpty(line: line)
            try assertUnchanged(data, inode, line: line)
        }

        let small = try packet(1, 1)
        try small.write(to: archive)
        try restore()
        try require(try Data(contentsOf: restored) == Data([9]))
        try require(try Data(contentsOf: restoredAuxiliary) == Data([8]))
        try clearOutputs()
        for i in [0, 7, 8, 39, 40, 71, 72, small.count - 1] {
            var edited = small
            edited[i] ^= 1
            try damaged(edited)
        }
        for size in [0, 7, 39, 71, 72, small.count - 17, small.count - 1] {
            try damaged(small.prefix(size))
        }
        try damaged(small + [0])
        try damaged(small + small.suffix(17))
        try damaged(packet(1, 1, role: 0))
        try damaged(packet(1, 1, offset: 1))
        try damaged(packet(0, 2))
        try damaged(packet(2, 0))
        try damaged(packet(.max, 1))
        try damaged(packet(1, .max))
        try damaged(packet((20 << 30) + 1, 1))
        try damaged(packet(1, (64 << 20) + 1))
        try Archive.discard(in: folder)

        // Equal-sized messages from different positions, files and streams.
        try seed(4 * mib, 2 * mib)
        try save()
        let original = try Data(contentsOf: archive)
        let first = 72..<(72 + 2 * mib + 16)
        for n in [1, 2] {
            let other = (72 + n * first.count)..<(72 + (n + 1) * first.count)
            var swapped = original
            swapped.replaceSubrange(first, with: original[other])
            swapped.replaceSubrange(other, with: original[first])
            try damaged(swapped)
        }
        try Archive.discard(in: folder)
        try save()
        var spliced = try Data(contentsOf: archive)
        try require(spliced != original)
        spliced.replaceSubrange(first, with: original[first])
        try damaged(spliced)
        try Archive.discard(in: folder)
    }

    // T04/T05/T11. Cancel each check, including the one after the last block.
    func cancellation() throws {
        func cancel(at stop: Int, _ operation: (() throws -> Void) throws -> Void) throws {
            var calls = 0
            do {
                try operation {
                    calls += 1
                    if calls == stop { throw Failure.cancelled }
                }
            } catch Failure.cancelled { return }
            throw Failure.expectation(#line)
        }

        try seed()
        var saveCalls = 0
        try save { saveCalls += 1 }
        try Archive.discard(in: folder)
        for stop in 1...saveCalls {
            try cancel(at: stop, save)
            try require(try fm.contentsOfDirectory(atPath: folder.path).isEmpty)
        }
        try save()
        let sealed = try Data(contentsOf: archive)
        let inode = try metadata(archive).st_ino
        var restoreCalls = 0
        try restore { restoreCalls += 1 }
        try clearOutputs()
        for stop in 1...restoreCalls {
            try cancel(at: stop) { try restore(check: $0) }
            try assertEmpty()
            try assertUnchanged(sealed, inode)
        }
        try Archive.discard(in: folder)
    }

    func sizesAndLinks() throws {
        func resize(_ file: URL, to size: off_t) throws {
            try require(truncate(file.path, size) == 0)
        }
        try seed(1, 1)
        for (file, maximum) in [(state, off_t(20) << 30), (auxiliary, off_t(64) << 20)] {
            try resize(file, to: 0)
            try rejects { try save() }
            // Sparse file. Stop before the first bulk read at the upper limit.
            try resize(file, to: maximum)
            do {
                try save { throw Failure.cancelled }
                throw Failure.expectation(#line)
            } catch Failure.cancelled {}
            try resize(file, to: maximum + 1)
            try rejects { try save() }
            try resize(file, to: 1)
        }
        try rejects {
            try Archive.save(in: folder, state: state, auxiliary: state, recipient: key.publicKey,
                             context: context, check: {})
        }
        try rejects {
            try Archive.save(in: folder, state: state, auxiliary: auxiliary, recipient: key.publicKey,
                             context: Data(), check: {})
        }
        let linked = folder.appending(path: "link")
        try fm.linkItem(at: state, to: linked)
        try rejects { try save() }
        try fm.removeItem(at: linked)
        try fm.removeItem(at: auxiliary)
        try fm.createSymbolicLink(at: auxiliary, withDestinationURL: state)
        try rejects { try save() }
        try fm.removeItem(at: auxiliary)
        try require(mkfifo(auxiliary.path, 0o600) == 0)
        try rejects { try save() }
        try fm.removeItem(at: auxiliary)
        try seed(31, 99)

        let alias = state.deletingLastPathComponent().appending(path: "alias")
        try fm.createSymbolicLink(at: alias, withDestinationURL: folder)
        try rejects { try Archive.exists(in: alias) }
        try rejects {
            try Archive.save(in: alias, state: state, auxiliary: auxiliary, recipient: key.publicKey,
                             context: context, check: {})
        }
        try fm.removeItem(at: alias)
        for hard in [false, true] {
            if hard {
                try fm.linkItem(at: state, to: archive)
            } else {
                try fm.createSymbolicLink(at: archive, withDestinationURL: state)
            }
            try rejects { try Archive.exists(in: folder) }
            try rejects { try save() }
            try rejects { try restore() }
            try rejects { try Archive.discard(in: folder) }
            try require(try Data(contentsOf: state) == Data(repeating: 0x31, count: 31))
            try fm.removeItem(at: archive)
        }
        try save()
        let sealed = try Data(contentsOf: archive)
        let inode = try metadata(archive).st_ino
        try fm.linkItem(at: archive, to: linked)
        try rejects { try restore() }
        try rejects { try Archive.discard(in: folder) }
        try fm.removeItem(at: linked)
        try rejects {
            try Archive.restore(in: folder, state: restored, auxiliary: restored,
                                recipient: key, context: context, check: {})
        }
        try assertEmpty()
        for path in [restored, restoredAuxiliary] {
            let existing = Data([1, 3, 5])
            try existing.write(to: path)
            try rejects { try restore() }
            try require(try Data(contentsOf: path) == existing)
            try fm.removeItem(at: path)
            try fm.createSymbolicLink(at: path, withDestinationURL: linked)
            try rejects { try restore() }
            try require(missing(linked))
            try require(try metadata(path).st_mode & S_IFMT == S_IFLNK)
            try fm.removeItem(at: path)
            try assertEmpty()
        }
        try assertUnchanged(sealed, inode)
        try Archive.discard(in: folder)
    }

    func replacements() throws {
        let sentinel = Data([4, 2])
        try seed()
        var raced = false
        try rejects {
            try save {
                if !raced {
                    try sentinel.write(to: archive, options: .withoutOverwriting)
                    raced = true
                }
            }
        }
        try require(raced)
        try require(try Data(contentsOf: archive) == sentinel)
        try require(try fm.contentsOfDirectory(atPath: folder.path) == [Archive.name])
        try fm.removeItem(at: archive)

        var replacement: URL?
        try rejects {
            try save {
                if replacement == nil, let temp = try fm.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil).first {
                    try require(try metadata(temp).st_mode & 0o7777 == 0o600)
                    try fm.removeItem(at: temp)
                    try sentinel.write(to: temp)
                    replacement = temp
                }
            }
        }
        guard let replacement else { throw Failure.expectation(#line) }
        try require(try Data(contentsOf: replacement) == sentinel)
        try fm.removeItem(at: replacement)
        try require(missing(archive))

        var changed = false
        try rejects {
            try save {
                if !changed {
                    try fm.removeItem(at: auxiliary)
                    try Data(repeating: 0x62, count: 17).write(to: auxiliary)
                    changed = true
                }
            }
        }
        try require(changed && missing(archive))
        try save()
        let sealed = try Data(contentsOf: archive)
        changed = false
        try rejects {
            try restore {
                if !changed, !missing(restored), try metadata(restored).st_size > 0 {
                    try fm.removeItem(at: archive)
                    try sealed.write(to: archive)
                    changed = true
                }
            }
        }
        try require(changed)
        try assertEmpty()
        let inode = try metadata(archive).st_ino
        let moved = restored.appendingPathExtension("moved")
        try rejects {
            try restore {
                if missing(moved), !missing(restored), try metadata(restored).st_size > 0 {
                    try fm.moveItem(at: restored, to: moved)
                    try sentinel.write(to: restored)
                }
            }
        }
        try require(try Data(contentsOf: restored) == sentinel)
        try require(try metadata(moved).st_size == 0)
        try require(missing(restoredAuxiliary))
        try fm.removeItem(at: restored)
        try fm.removeItem(at: moved)
        try assertUnchanged(sealed, inode)
        try Archive.discard(in: folder)
    }

    func discardIdentity() throws {
        try seed(31, 19)
        try save()
        let saved = try metadata(archive)
        let original = (device: saved.st_dev, inode: saved.st_ino)
        let bytes = try Data(contentsOf: archive)
        try rejects { try Archive.discard(in: folder, expected: (original.device ^ 1, original.inode)) }
        try rejects { try Archive.discard(in: folder, expected: (original.device, original.inode ^ 1)) }
        try assertUnchanged(bytes, saved.st_ino)

        let backup = folder.appending(path: "original")
        try fm.moveItem(at: archive, to: backup)
        try rejects { try Archive.discard(in: folder, expected: original) }
        try Archive.discard(in: folder)
        try bytes.write(to: archive, options: .withoutOverwriting)
        let replacement = try metadata(archive)
        try require(replacement.st_ino != saved.st_ino)
        try rejects { try Archive.discard(in: folder, expected: original) }
        try assertUnchanged(bytes, replacement.st_ino)
        try fm.removeItem(at: archive)
        try fm.moveItem(at: backup, to: archive)
        try fm.linkItem(at: archive, to: backup)
        try rejects { try Archive.discard(in: folder, expected: original) }
        try fm.removeItem(at: backup)
        try assertUnchanged(bytes, saved.st_ino)
        try Archive.discard(in: folder, expected: original)
        try require(try fm.contentsOfDirectory(atPath: folder.path).isEmpty)
        try rejects { try Archive.discard(in: folder, expected: original) }
    }

    func roundTrip() throws {
        try require(Archive.name == "Snapshot.ga")
        try require(try !Archive.exists(in: folder))
        let source = Data(repeating: 0x67, count: 4 * mib + 19)
        let aux = Data(repeating: 0x81, count: 2 * mib)
        try source.write(to: state)
        try aux.write(to: auxiliary)
        var chunks = 0
        try save { chunks += 1 }
        try require(chunks >= 4)
        try require(try Archive.exists(in: folder))
        try require(try fm.contentsOfDirectory(atPath: folder.path) == [Archive.name])
        let sealed = try Data(contentsOf: archive)
        try require(try metadata(archive).st_mode & 0o7777 == 0o600)
        for marker in [source.prefix(64), aux.prefix(64), context] {
            try require(sealed.range(of: marker) == nil)
        }
        try rejects { try save() }
        try rejects { try restore(recipient: .init()) }
        try assertEmpty()
        try rejects { try restore(using: context + [0]) }
        try assertEmpty()
        try fm.removeItem(at: state)
        try fm.removeItem(at: auxiliary)
        chunks = 0
        try restore { chunks += 1 }
        try require(chunks >= 4)
        try require(try Data(contentsOf: restored) == source)
        try require(try Data(contentsOf: restoredAuxiliary) == aux)
        for file in [restored, restoredAuxiliary] {
            try require(try metadata(file).st_mode & 0o7777 == 0o600)
        }
        try clearOutputs()
        try require(try Data(contentsOf: archive) == sealed)
        try Archive.discard(in: folder)
        try require(try !Archive.exists(in: folder))
        try Archive.discard(in: folder)
    }
}

// The writer receives only a synthetic public key. It exits before the
// recipient checks the archive and restores the two deleted sources.
private func benchmark(_ root: URL, writer: Bool) throws {
    let context = Data("synthetic benchmark".utf8)
    let state = root.appending(path: "bench-state")
    let aux = root.appending(path: "bench-aux")
    let parts = [(state, 128), (aux, 64)]
    let total = Double(parts.reduce(0) { $0 + $1.1 })

    func measure(_ label: String, _ operation: () throws -> Void) throws {
        let start = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)
        try operation()
        let seconds = Double(clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) - start) / 1e9
        var usage = rusage()
        try require(getrusage(RUSAGE_SELF, &usage) == 0)
        print(label, String(format: "%.0f MiB in %.3f s, %.1f MiB/s, peak RSS %.1f MiB",
                            total, seconds, total / seconds, Double(usage.ru_maxrss) / Double(mib)))
    }

    if writer {
        guard let bytes = try FileHandle.standardInput.read(upToCount: 32) else { throw Failure.expectation(#line) }
        let recipient = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: bytes)
        try measure("save") {
            try Archive.save(in: root, state: state, auxiliary: aux, recipient: recipient, context: context, check: {})
        }
        return
    }

    func block(_ index: Int, _ count: Int) -> Data {
        Data(repeating: UInt8(index + count), count: mib)
    }
    for (url, count) in parts {
        try Data().write(to: url, options: .withoutOverwriting)
        let file = try FileHandle(forWritingTo: url)
        defer { try? file.close() }
        for i in 0..<count { try autoreleasepool { try file.write(contentsOf: block(i, count)) } }
    }
    let key = Curve25519.KeyAgreement.PrivateKey()
    let child = Process()
    let input = Pipe()
    child.executableURL = URL(fileURLWithPath: CommandLine.arguments[0])
    child.arguments = ["--writer"]
    child.currentDirectoryURL = root
    child.standardInput = input
    try child.run()
    try input.fileHandleForWriting.write(contentsOf: key.publicKey.rawRepresentation)
    try input.fileHandleForWriting.close()
    child.waitUntilExit()
    try require(child.terminationStatus == 0)
    for (url, _) in parts { try fm.removeItem(at: url) }
    try require(try Archive.exists(in: root))
    try measure("restore") {
        try Archive.restore(in: root, state: state, auxiliary: aux, recipient: key, context: context, check: {})
    }
    for (url, count) in parts {
        try require(try metadata(url).st_size == count * mib)
        let file = try FileHandle(forReadingFrom: url)
        defer { try? file.close() }
        for i in 0..<count {
            try autoreleasepool { try require(try file.read(upToCount: mib) == block(i, count)) }
        }
    }
    try Archive.discard(in: root)
}

#if DISCARD_RACE
// Only the separate race executable resolves String arguments to this
// overload. Use real Darwin renames to inject a swap after the last check
// and, optionally, a second writer before the rollback.
func renameatx_np(_ src: Int32, _ from: String, _ dst: Int32, _ to: String, _ flags: UInt32) -> Int32 {
    guard from == Archive.name else { return Darwin.renameatx_np(src, from, dst, to, flags) }
    guard Darwin.renameatx_np(src, from, src, "pinned", flags) == 0,
          Darwin.renameatx_np(src, "replacement", src, from, flags) == 0,
          Darwin.renameatx_np(src, from, dst, to, flags) == 0 else { return -1 }
    if Darwin.renameatx_np(src, "new", src, from, flags) != 0 && errno != ENOENT { return -1 }
    return 0
}

private func testRollback(_ root: URL) throws {
    for collision in [false, true] {
        let dir = root.appending(path: UUID().uuidString)
        try require(mkdir(dir.path, 0o700) == 0)
        let archive = dir.appending(path: Archive.name)
        let replacement = dir.appending(path: "replacement")
        try Data([1]).write(to: archive)
        try Data([2]).write(to: replacement)
        if collision { try Data([3]).write(to: dir.appending(path: "new")) }
        let original = try metadata(archive)
        let other = try metadata(replacement)
        try rejects { try Archive.discard(in: dir, expected: (original.st_dev, original.st_ino)) }
        try require(try metadata(dir.appending(path: "pinned")).st_ino == original.st_ino)
        try require(try Data(contentsOf: archive) == Data([collision ? 3 : 2]))
        let items = try fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)
        try require(items.count == (collision ? 3 : 2))
        let retained = try items.first { try metadata($0).st_ino == other.st_ino }
        guard let retained else { throw Failure.expectation(#line) }
        try require(try Data(contentsOf: retained) == Data([2]))
    }
}
#endif

@main
private enum Tests {
    static func main() {
        do {
            let writer = CommandLine.arguments.dropFirst() == ["--writer"]
            let temporary = ProcessInfo.processInfo.environment["TMPDIR"] ?? fm.temporaryDirectory.path
            guard let path = realpath(writer ? "." : temporary, nil) else { throw Failure.expectation(#line) }
            defer { free(path) }
            let base = URL(fileURLWithPath: String(cString: path), isDirectory: true)
            if writer {
                try require(UUID(uuidString: base.lastPathComponent) != nil)
                try benchmark(base, writer: true)
                return
            }
            let root = base.appending(path: UUID().uuidString)
            try require(mkdir(root.path, 0o700) == 0)
            defer { try? fm.removeItem(at: root) }
            #if DISCARD_RACE
            try testRollback(root)
            print("SnapshotArchive discard race PASS")
            #else
            try benchmark(root, writer: false)
            let fixture = try Fixture(root)
            try fixture.roundTrip()
            try fixture.integrity()
            try fixture.cancellation()
            try fixture.sizesAndLinks()
            try fixture.replacements()
            try fixture.discardIdentity()
            print("SnapshotArchive PASS")
            #endif
        } catch {
            if case Failure.expectation(let line) = error {
                print("SnapshotArchive FAIL at line \(line)")
            } else {
                print("SnapshotArchive FAIL (\(type(of: error)))")
            }
            exit(1)
        }
    }
}

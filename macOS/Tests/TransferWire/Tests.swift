import CryptoKit
import Darwin
import Foundation

private enum Failure: Error { case assertion(Int), revoked }

private func expect(_ condition: @autoclosure () throws -> Bool, line: Int = #line) throws {
    if try !condition() { throw Failure.assertion(line) }
}

private func reject(_ operation: () throws -> Void, line: Int = #line) throws {
    do { try operation() }
    catch let failure as Failure {
        if case .assertion = failure { throw failure }
        return
    } catch { return }
    throw Failure.assertion(line)
}

// One worker per endpoint. Surface failures on both sides and bound hangs.
private final class Worker: @unchecked Sendable {
    private let done = DispatchSemaphore(value: 0)
    private var result: Result<Void, Error>?

    init(_ body: @escaping () throws -> Void) {
        DispatchQueue.global().async {
            self.result = Result { try body() }
            self.done.signal()
        }
    }

    func finish(timeout: Double = 5) throws {
        guard done.wait(timeout: .now() + timeout) == .success, let result else {
            throw Failure.assertion(#line)
        }
        try result.get()
    }
}

private func sockets(_ body: (Int32, Int32) throws -> Void) throws {
    var pair = [Int32](repeating: -1, count: 2)
    try expect(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0)
    defer { pair.forEach { _ = Darwin.close($0) } }
    try body(pair[0], pair[1])
}

private let fm = FileManager.default

private func folder() throws -> URL {
    let url = URL(fileURLWithPath: fm.currentDirectoryPath).appendingPathComponent(UUID().uuidString)
    try fm.createDirectory(at: url, withIntermediateDirectories: false)
    return url
}

private func contents(_ directory: URL) throws -> [String] {
    try fm.contentsOfDirectory(atPath: directory.path).sorted()
}

private func sample(_ name: String, count: Int) throws -> URL {
    let file = try folder().appendingPathComponent(name)
    try Data((0..<count).map { UInt8(truncatingIfNeeded: $0) }).write(to: file)
    return file
}

private let emptyDigest = Data(SHA256.hash(data: Data()))
private let testDigest = Data(SHA256.hash(data: Data([1, 2, 3])))

private func validationCases() throws {
    try expect(TransferDirection.importToGuest.rawValue == 13 && TransferDirection.exportFromGuest.rawValue == 14)
    try expect(TransferWire.port == 53931)
    for digest in [Data(), Data(repeating: 0, count: 32), Data(repeating: 1, count: 31), Data(repeating: 1, count: 33)] {
        try reject { _ = try TransferFile(path: "/x", size: 1, digest: digest) }
    }
    let valid = try TransferFile(path: "/a/É", size: 0, digest: emptyDigest)
    let limit = String(repeating: "/" + String(repeating: "a", count: 255), count: 3) +
        "/" + String(repeating: "x", count: 254)
    _ = try TransferFile(path: limit, size: 0, digest: emptyDigest)
    for path in ["", "/", "file", "/a/", "//f", "/a//b", "/a/.", "/../f", "/a/\u{301}/../b",
                 "/a/\u{301}//b", "/a:b", "/a\\b", "/a\0b", "/a\tb", "/a\nb", "/a\u{85}",
                 "/a\u{202e}b", "/a\u{2028}b", "/a\u{2029}b", "/a\u{e0001}b", "/a:\u{301}",
                 limit + "a", "/" + String(repeating: "é", count: 512)] {
        try reject { _ = try TransferFile(path: path, size: 0, digest: emptyDigest) }
        try reject { _ = try TransferHello(direction: .importToGuest, files: [], destination: path) }
    }
    func export(_ files: [TransferFile]) throws {
        _ = try TransferHello(direction: .exportFromGuest, files: files, destination: "")
    }
    let many = try (0...64).map { try TransferFile(path: "/\($0)", size: UInt64($0), digest: emptyDigest) }
    try export(Array(many.prefix(64)))
    try reject { try export(many) }
    try reject { try export([]) }
    try reject { try export([valid, valid]) }
    try reject { try export([valid, TransferFile(path: "/b/e\u{301}", size: 4, digest: emptyDigest)]) }
    try reject { _ = try TransferFile(path: "/foo", size: .max, digest: emptyDigest) }
    try reject { try export([TransferFile(path: "/a", size: UInt64(Int64.max), digest: emptyDigest), many[1]]) }
    try reject { _ = try TransferHello(direction: .importToGuest, files: [valid], destination: "/a") }
    try reject { _ = try TransferHello(direction: .exportFromGuest, files: [valid], destination: "/a") }
    try reject { _ = try TransferInputs(urls: []) }
}

private func exchange(_ direction: TransferDirection, _ inputs: TransferInputs, _ output: TransferOutput,
                      publish: @escaping (_ commit: () throws -> Void) throws -> Void = { try $0() },
                      sender: @escaping () throws -> Void = {}, receiver: @escaping () throws -> Void = {},
                      fails: Bool = false) throws {
    try sockets { a, b in
        let guest = try TransferWire(duplicating: a)
        let host = try TransferWire(duplicating: b)
        defer { guest.close(); host.close() }
        let importing = direction == .importToGuest
        let hello = try TransferHello(direction: direction, files: importing ? [] : inputs.files,
                                      destination: importing ? output.path : "")
        let worker = Worker {
            let operation = {
                try guest.sendHello(hello)
                if importing {
                    let files = try guest.receive(output, expected: nil, publish: publish, check: receiver)
                    try expect(files == inputs.files)
                } else {
                    try guest.send(inputs, check: sender)
                }
            }
            if fails { try reject(operation) } else { try operation() }
        }
        let operation = {
            let request = try host.receiveHello(confirmPeer: true)
            try host.checkRequester()
            try expect(request.direction == direction && request.files == hello.files &&
                       request.destination == hello.destination)
            if importing {
                try host.send(inputs, check: sender)
            } else {
                let files = try host.receive(output, expected: request.files, publish: publish, check: receiver)
                try expect(files == request.files)
            }
        }
        if fails { try reject(operation) } else { try operation() }
        try worker.finish()
        try reject { try host.send(inputs, check: {}) }
    }
}

private func roundTrips() throws {
    let urls = try [sample("空白", count: 0), sample("a.bin", count: 65_536),
                    sample("大 文件.dat", count: 1_048_579)]
    let inputs = try TransferInputs(urls: urls)
    try inputs.verify()
    for (url, file) in zip(urls, inputs.files) {
        try expect(file.digest == Data(SHA256.hash(data: Data(contentsOf: url))))
    }
    for direction in [TransferDirection.importToGuest, .exportFromGuest] {
        let destination = try folder()
        let output = try TransferOutput(directory: destination)
        let targets = urls.map { destination.appendingPathComponent($0.lastPathComponent) }
        try expect(output.path == destination.path)
        try expect(output.targets(for: inputs.files) == targets.map(\.path))
        try exchange(direction, inputs, output)
        try expect(contents(destination) == urls.map(\.lastPathComponent).sorted())
        for (source, target) in zip(urls, targets) {
            try expect(Data(contentsOf: source) == Data(contentsOf: target))
        }
        try reject { _ = try output.targets(for: inputs.files) }
    }
}

private func subfolder(_ parent: URL, _ name: String) throws -> URL {
    let url = parent.appendingPathComponent(name, isDirectory: true)
    try fm.createDirectory(at: url, withIntermediateDirectories: false)
    return url
}

private func folderImports() throws {
    let library = try folder(), destination = try folder(), output = try TransferOutput(directory: destination)
    let source = try subfolder(folder(), "选中 É")
    let a = try subfolder(source, "A")
    let b = try subfolder(subfolder(source, "B"), "nested")
    let flat = try sample("same", count: 1)
    let root = source.lastPathComponent
    let paths = [root + "/A/same", root + "/B/nested/same", root + "/empty file", "same"]
    let data = [Data([4, 2]), Data(repeating: 3, count: 65_537), Data(), Data([0])]
    for (path, bytes) in zip(paths.dropLast(), data) {
        try bytes.write(to: source.deletingLastPathComponent().appendingPathComponent(path))
    }
    _ = try subfolder(source, "empty directory")
    try Data([9]).write(to: a.appendingPathComponent(".DS_Store"))
    try Data([9]).write(to: b.appendingPathComponent(".hidden"))
    let hidden = b.appendingPathComponent("hidden by flag")
    try Data([9]).write(to: hidden)
    try expect(chflags(hidden.path, UInt32(UF_HIDDEN)) == 0)
    try Data([9]).write(to: subfolder(source, ".private").appendingPathComponent("skip"))
    let inputs = try TransferInputs(importing: [source, flat], excluding: library, check: {})
    try inputs.verify()
    let targets = try inputs.targets(in: output.path)
    try expect(targets.map { Data($0.utf8) } == paths.map { Data((output.path + "/" + $0).utf8) })
    try expect(inputs.files.map(\.name) == ["same", "same", "empty file", "same"])
    for (file, path) in zip(inputs.files, paths) {
        let expected = path == "same" ? flat.path : source.deletingLastPathComponent().path + "/" + path
        try expect(file.path.utf8.elementsEqual(expected.utf8))
    }
    try reject { _ = try TransferHello(direction: .exportFromGuest, files: inputs.files, destination: "") }
    try reject { _ = try output.targets(for: inputs.files) }
    for bad in ["", "relative", "/a/", "/../b", "/" + String(repeating: "x", count: 1020)] {
        try reject { _ = try inputs.targets(in: bad) }
    }
    try exchange(.importToGuest, inputs, output)
    for (path, bytes) in zip(targets, data) {
        try expect(Data(contentsOf: URL(fileURLWithPath: path)) == bytes)
    }
    let copy = destination.appendingPathComponent("选中 É")
    try expect(contents(copy) == ["A", "B", "empty file"])
    try expect(contents(copy.appendingPathComponent("A")) == ["same"])
    try expect(contents(copy.appendingPathComponent("B/nested")) == ["same"])
    try exchange(.importToGuest, inputs, output, fails: true)
}

private func importSelectionFailures() throws {
    let base = try folder(), library = try subfolder(base, "Library")
    let secret = library.appendingPathComponent("excluded")
    try Data([1]).write(to: secret)
    let source = try subfolder(base, "Tree")
    let leaf = try subfolder(source, "sub")
    let file = leaf.appendingPathComponent("file")
    func select(_ urls: [URL]) throws -> TransferInputs {
        try TransferInputs(importing: urls, excluding: library, check: {})
    }
    try reject { _ = try select([]) }
    try reject { _ = try select([source]) }
    try Data().write(to: leaf.appendingPathComponent(".DS_Store"))
    try reject { _ = try select([source]) }
    try Data([1]).write(to: file)
    try reject { _ = try select([URL(fileURLWithPath: file.path, isDirectory: true)]) }
    try expect(select([leaf.appendingPathComponent(".DS_Store"), file]).files.count == 1)
    try expect(chmod(file.path, 0) == 0)
    try reject { _ = try select([source]) }
    try expect(chmod(file.path, 0o600) == 0)
    let cloud = try subfolder(subfolder(folder(), "Library"), "CloudStorage")
    try Data([1]).write(to: cloud.appendingPathComponent("file"))
    let link = base.appendingPathComponent("redirect")
    try fm.createSymbolicLink(at: link, withDestinationURL: source)
    for bad in [base, library, secret, link, link.appendingPathComponent("sub/file"),
                cloud, cloud.appendingPathComponent("file"), URL(string: "file:///a%2Fb")!] {
        try reject { _ = try select([bad]) }
    }
    try reject { _ = try select([source, file]) }
    try reject { _ = try select([source, sample("tree", count: 1)]) }
    let special = leaf.appendingPathComponent("other")
    try fm.createSymbolicLink(at: special, withDestinationURL: library)
    try reject { _ = try select([source]) }
    try fm.removeItem(at: special)
    try fm.linkItem(at: file, to: special)
    try reject { _ = try select([source]) }
    try fm.removeItem(at: special)
    try expect(mkfifo(special.path, 0o600) == 0)
    try reject { _ = try select([source]) }
    try fm.removeItem(at: special)
    do {
        try expect(chmod(leaf.path, 0) == 0)
        defer { _ = chmod(leaf.path, 0o700) }
        try reject { _ = try select([source]) }
    }

    let original = try select([source])
    try fm.moveItem(at: leaf, to: base.appendingPathComponent("moved"))
    try fm.createSymbolicLink(at: leaf, withDestinationURL: base.appendingPathComponent("moved"))
    try reject { try original.verify() }
    let destination = try folder()
    try exchange(.importToGuest, original, TransferOutput(directory: destination), fails: true)
    try expect(contents(destination).isEmpty)

    let many = try folder()
    for index in 0..<64 { try Data().write(to: many.appendingPathComponent("\(index)")) }
    try expect(select([many]).files.count == 64)
    try reject { _ = try select([many, sample("extra", count: 1)]) }
    try Data().write(to: many.appendingPathComponent("65"))
    try reject { _ = try select([many]) }
    var ticks = 0
    try reject {
        _ = try TransferInputs(importing: [many], excluding: library) {
            ticks += 1
            if ticks == 8 { throw Failure.revoked }
        }
    }
    try expect(ticks == 8)
}

private func folderPublication() throws {
    let library = try folder(), source = try subfolder(folder(), "project")
    let child = try subfolder(source, "child")
    let sentinel = Data([99])
    try Data([1, 2, 3]).write(to: child.appendingPathComponent("file"))
    let inputs = try TransferInputs(importing: [source], excluding: library, check: {})
    try reject { _ = try TransferHello(direction: .exportFromGuest, files: inputs.files, destination: "") }
    let mixed = try TransferInputs(importing: [sample("first", count: 2), source], excluding: library, check: {})
    let outside = try folder()
    for kind in ["file", "folder", "link"] {
        let dir = try folder(), target = dir.appendingPathComponent("project")
        switch kind {
        case "file": try sentinel.write(to: target)
        case "folder": _ = try subfolder(dir, "project")
        default: try fm.createSymbolicLink(at: target, withDestinationURL: outside)
        }
        // Detect a later root conflict before even the first flat file.
        try exchange(.importToGuest, mixed, TransferOutput(directory: dir), fails: true)
        try expect(contents(dir) == ["project"] && contents(outside).isEmpty)
        if kind == "file" { try expect(Data(contentsOf: target) == sentinel) }
        if kind == "folder" { try expect(contents(target).isEmpty) }
    }

    let denied = try folder()
    try exchange(.importToGuest, inputs, TransferOutput(directory: denied),
                 publish: { _ in throw Failure.revoked }, fails: true)
    try expect(contents(denied).isEmpty)
    enum Change: CaseIterable { case insertLink, move, replaceAncestor, conflict, revoke }
    for change in Change.allCases {
        let dir = try folder(), root = dir.appendingPathComponent("project")
        let nested = root.appendingPathComponent("child"), target = nested.appendingPathComponent("file")
        let moved = try folder().appendingPathComponent("moved")
        var intercepted = false
        try exchange(.importToGuest, inputs, TransferOutput(directory: dir), publish: { commit in
            if change == .insertLink && fm.fileExists(atPath: root.path) {
                intercepted = true
                try fm.createSymbolicLink(at: nested, withDestinationURL: outside)
            } else if fm.fileExists(atPath: nested.path) {
                intercepted = true
                switch change {
                case .insertLink: throw Failure.assertion(#line)
                case .move:
                    try fm.moveItem(at: nested, to: moved)
                    try fm.createSymbolicLink(at: nested, withDestinationURL: outside)
                case .replaceAncestor:
                    // Preserve the leaf inode at its original path but replace
                    // a parent. Checking only the leaf would accept this.
                    try fm.moveItem(at: root, to: moved)
                    _ = try subfolder(dir, "project")
                    try fm.moveItem(at: moved.appendingPathComponent("child"), to: nested)
                case .conflict: try sentinel.write(to: target, options: .withoutOverwriting)
                case .revoke: throw Failure.revoked
                }
            }
            try commit()
        }, fails: true)
        try expect(intercepted && contents(outside).isEmpty)
        if change == .move { try expect(contents(moved).isEmpty) }
        if change == .conflict { try expect(Data(contentsOf: target) == sentinel) }
        if change == .revoke || change == .replaceAncestor { try expect(!fm.fileExists(atPath: target.path)) }
    }

    // A sibling added after approval is never part of this transfer.
    try Data([7]).write(to: child.appendingPathComponent("late"))
    let destination = try folder()
    try exchange(.importToGuest, inputs, TransferOutput(directory: destination))
    try expect(contents(destination.appendingPathComponent("project/child")) == ["file"])

    // Reusing a batch-created parent does not grant the next file a permit.
    let pair = try TransferInputs(importing: [source], excluding: library, check: {})
    let interrupted = try folder(), output = try TransferOutput(directory: interrupted)
    let parent = interrupted.appendingPathComponent("project/child")
    let first = parent.appendingPathComponent("file")
    var revoked = false
    try exchange(.importToGuest, pair, output, publish: { commit in
        if fm.fileExists(atPath: first.path) {
            revoked = true
            throw Failure.revoked
        }
        try commit()
    }, fails: true)
    try expect(revoked && contents(parent) == ["file"] && Data(contentsOf: first) == Data([1, 2, 3]))
    try exchange(.importToGuest, pair, output, fails: true)
    try expect(contents(parent) == ["file"])
}

// Backdate access time before taking the metadata snapshot. Verify the probe
// with a positive read on the same file after the denial.
private func denied() throws {
    let source = try sample("denied", count: 32)
    var times = [timeval(tv_sec: 1000, tv_usec: 0), timeval(tv_sec: 2000, tv_usec: 0)]
    try expect(utimes(source.path, &times) == 0)
    let inputs = try TransferInputs(urls: [source])
    func accessed() throws -> Bool {
        var state = stat()
        try expect(lstat(source.path, &state) == 0)
        return state.st_atimespec.tv_sec != 1000
    }
    try expect(accessed())
    // Reset only atime after the local fingerprint. Changing it also changes
    // ctime, which must not be inspected until permission arrives.
    try expect(utimes(source.path, &times) == 0)
    let destination = try folder()
    let output = try TransferOutput(directory: destination)
    for importing in [true, false] {
        try sockets { a, b in
            let guest = try TransferWire(duplicating: a), host = try TransferWire(duplicating: b)
            let worker = Worker {
                try guest.sendHello(TransferHello(direction: importing ? .importToGuest : .exportFromGuest,
                                                  files: importing ? [] : inputs.files,
                                                  destination: importing ? output.path : ""))
                try reject {
                    if importing { _ = try guest.receive(output, expected: nil, check: {}) }
                    else { try guest.send(inputs, check: {}) }
                }
            }
            _ = try host.receiveHello()
            var pending = pollfd(fd: b, events: Int16(POLLIN), revents: 0)
            try expect(poll(&pending, 1, 250) == (importing ? 1 : 0))
            if importing {
                try reject { try host.send(inputs) { throw Failure.revoked } }
            }
            host.close()
            try worker.finish()
            try expect(!accessed() && contents(destination).isEmpty)
        }
    }
    _ = try Data(contentsOf: source)
    try expect(accessed())
}

@main
private enum Tests {
    static func main() throws {
        try roundTrips()
        print("PASS import and export, multi-file, empty, exact and partial chunks")
        try folderImports()
        print("PASS mixed folder import, exact approval paths, repeated basenames and hidden entries")
        try folderPublication()
        print("PASS folder conflict preflight, publication races, revocation and fixed selection")
        try hashAndPublish()
        try closeBeforeCommit()
        try corruptContent()
        print("PASS fingerprint, corrupted body, publish authorization and lock boundaries")
        #if TRANSFER_WIRE_TEST_COPY
        try copyInterruption()
        try changedDestination()
        print("PASS simulated non-cloning volume, interrupted copy and cleanup warning")
        #else
        try validationCases()
        try importSelectionFailures()
        print("PASS folder selection exclusions, links, permissions, cancellation and 64-file limit")
        try changedBlock()
        try overflowIndex()
        print("PASS path and manifest validation")
        try denied()
        print("PASS denial after local fingerprint, no reread or publication")
        try fileSafety()
        try revokeDuringBatch()
        try cancelAndDisconnect()
        print("PASS conflicts, links, replacements, revocation, concurrent cancellation and SIGPIPE")
        try invalidHello()
        try importFrames()
        print("PASS flat GAT2 compatibility and import-only tree framing, path and integrity checks")
        try malformedTransfer()
        try cancelledBeforeApproval()
        try missingAcknowledgements()
        print("PASS malformed frames, truncation, exact approval binding and missing acknowledgements")
        try interruptPublication()
        try cancelBlockedWrite()
        print("PASS revocation, cancellation, name collision and directory replacement before publication, blocked write")
        if CommandLine.arguments.contains("--deadlines") { try deadlines() }
        #endif
    }
}

private func mustTimeOut(after seconds: Int, _ body: () throws -> Void) throws {
    let start = ContinuousClock.now
    do { try body() }
    catch TransferFailure.timeout {
        let elapsed = start.duration(to: .now)
        try expect(elapsed >= .seconds(seconds) - .milliseconds(500) && elapsed < .seconds(seconds + 4))
        return
    }
    throw Failure.assertion(#line)
}

private func deadlines() throws {
    let inputs = try TransferInputs(urls: [sample("idle", count: 1)])
    let output = try TransferOutput(directory: folder())
    let waits = [false, true].map { importing in
        Worker {
            try sockets { a, b in
                let guest = try TransferWire(duplicating: a), host = try TransferWire(duplicating: b)
                try mustTimeOut(after: 180) {
                    try guest.sendHello(TransferHello(direction: importing ? .importToGuest : .exportFromGuest,
                                                      files: importing ? [] : inputs.files,
                                                      destination: importing ? output.path : ""))
                    _ = try host.receiveHello()
                    // Time spent outside the wire must count against the same budget.
                    Thread.sleep(forTimeInterval: 6)
                    if importing { _ = try guest.receive(output, expected: nil, check: {}) }
                    else { try guest.send(inputs, check: {}) }
                }
                Thread.sleep(forTimeInterval: 0.25)
                do {
                    if importing { try host.send(inputs, check: {}) }
                    else { _ = try host.receive(output, expected: inputs.files, check: {}) }
                    throw Failure.assertion(#line)
                } catch TransferFailure.timeout {}
            }
        }
    }
    try sockets { a, b in
        let guest = try TransferWire(duplicating: a), host = try TransferWire(duplicating: b)
        try guest.sendHello(TransferHello(direction: .exportFromGuest, files: inputs.files, destination: ""))
        let hello = try host.receiveHello()
        try mustTimeOut(after: 15) {
            _ = try host.receive(output, expected: hello.files, check: {})
        }
    }
    print("PASS 15s idle deadline and TransferFailure.timeout")
    for worker in waits { try worker.finish(timeout: 185) }
    try expect(contents(URL(fileURLWithPath: output.path)).isEmpty)
    print("PASS 180s approval deadline in both directions and late host attempts")
}

private func fileSafety() throws {
    let url = try sample("chosen", count: 10)
    let dir = url.deletingLastPathComponent()
    let alias = dir.appendingPathComponent("alias")
    let redirected = try folder().appendingPathComponent("redirected")
    try fm.createSymbolicLink(at: alias, withDestinationURL: url)
    try fm.createSymbolicLink(at: redirected, withDestinationURL: dir)
    let pipe = dir.appendingPathComponent("pipe")
    try expect(mkfifo(pipe.path, 0o600) == 0)
    for bad in [alias, redirected.appendingPathComponent("chosen"), dir, pipe,
                URL(string: "file://elsewhere/a")!, URL(string: "file:///a%2Fb")!] {
        try reject { _ = try TransferInputs(urls: [bad]) }
    }
    try reject { _ = try TransferOutput(directory: redirected) }
    try reject { _ = try TransferOutput(directory: url) }
    let duplicate = try sample("CHOSEN", count: 10)
    try reject { _ = try TransferInputs(urls: [url, duplicate]) }
    let hard = dir.appendingPathComponent("hard")
    try fm.linkItem(at: url, to: hard)
    try reject { _ = try TransferInputs(urls: [url]) }
    try fm.removeItem(at: hard)

    let inputs = try TransferInputs(urls: [url])
    try expect(inputs.files[0].name == "chosen")
    let destination = try folder()
    let output = try TransferOutput(directory: destination)
    let target = destination.appendingPathComponent("chosen")
    let sentinel = Data([0xde, 0xad])
    try sentinel.write(to: target)
    try reject { _ = try output.targets(for: inputs.files) }
    try exchange(.importToGuest, inputs, output, fails: true)
    try exchange(.exportFromGuest, inputs, output, fails: true)
    try expect(Data(contentsOf: target) == sentinel)
    try fm.removeItem(at: target)
    try fm.createSymbolicLink(at: target, withDestinationURL: alias)
    try reject { _ = try output.targets(for: inputs.files) }
    try fm.removeItem(at: target)
    _ = try output.targets(for: inputs.files)

    // Replace a selected file with a same-size sibling, then mutate it in place.
    try fm.removeItem(at: url)
    try fm.moveItem(at: duplicate, to: url)
    try exchange(.importToGuest, inputs, output, fails: true)
    let again = try TransferInputs(urls: [url])
    let writer = try FileHandle(forWritingTo: url)
    try writer.write(contentsOf: Data(repeating: 1, count: 10))
    try writer.close()
    try fm.setAttributes([.modificationDate: Date(timeIntervalSince1970: 1)], ofItemAtPath: url.path)
    try exchange(.exportFromGuest, again, output, fails: true)
    let current = try TransferInputs(urls: [url])
    let old = try folder().appendingPathComponent("old")
    try fm.moveItem(at: destination, to: old)
    try fm.createDirectory(at: destination, withIntermediateDirectories: false)
    try reject { _ = try output.targets(for: current.files) }
    try exchange(.exportFromGuest, current, output, fails: true)
    try expect(contents(destination).isEmpty && contents(old).isEmpty)
}

private func revokeDuringBatch() throws {
    let one = try sample("one", count: 543), two = try sample("two", count: 500_000)
    let inputs = try TransferInputs(urls: [one, two])
    let dir = try folder(), target = dir.appendingPathComponent("one")
    let output = try TransferOutput(directory: dir)
    var stopped = false
    try exchange(.exportFromGuest, inputs, output, receiver: {
        if fm.fileExists(atPath: target.path) {
            stopped = true
            throw Failure.revoked
        }
    }, fails: true)
    try expect(stopped && contents(dir) == ["one"])
    try expect(Data(contentsOf: one) == Data(contentsOf: target))
}

private func cancelAndDisconnect() throws {
    let inputs = try TransferInputs(urls: [sample("wait", count: 42)])
    let hello = try TransferHello(direction: .exportFromGuest, files: inputs.files, destination: "")
    try sockets { a, b in
        let guest = try TransferWire(duplicating: a)
        let host = try TransferWire(duplicating: b)
        try guest.sendHello(hello)
        _ = try host.receiveHello()
        let entered = DispatchSemaphore(value: 0)
        let worker = Worker {
            try reject { try guest.send(inputs) { entered.signal() } }
        }
        try expect(entered.wait(timeout: .now() + 1) == .success)
        Thread.sleep(forTimeInterval: 0.05)
        DispatchQueue.concurrentPerform(iterations: 8) { _ in guest.close() }
        try worker.finish(timeout: 1)
        try expect(fcntl(a, F_GETFD) >= 0)
    }
    // A peer that only calls shutdown may still accept buffered bytes on
    // Darwin. Release both original descriptors to force a broken pipe.
    var pair = [Int32](repeating: -1, count: 2)
    try expect(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0)
    let broken = try TransferWire(duplicating: pair[0])
    try expect(Darwin.close(pair[0]) == 0 && Darwin.close(pair[1]) == 0)
    try reject { try broken.sendHello(hello) }
    try sockets { a, b in
        let guest = try TransferWire(duplicating: a), host = try TransferWire(duplicating: b)
        try guest.sendHello(hello)
        _ = try host.receiveHello()
        let output = try TransferOutput(directory: folder())
        try reject { _ = try host.receive(output, expected: nil, check: {}) }
        try reject { try guest.send(inputs, check: {}) }
    }
}

// An independent peer makes malformed messages and missing acknowledgements
// possible without exposing production internals or touching a real endpoint.
private func number<T: FixedWidthInteger>(_ value: T) -> Data {
    withUnsafeBytes(of: value.bigEndian) { Data($0) }
}

private func frame(_ kind: UInt8, _ sequence: UInt64, _ payload: Data = Data()) -> Data {
    Data("GAT2".utf8) + Data([kind]) + number(sequence) + number(UInt32(payload.count)) + payload
}

private func manifest(_ file: TransferFile) -> Data {
    let path = number(UInt16(file.path.utf8.count)) + Data(file.path.utf8)
    return Data([1]) + number(file.size) + file.digest + path
}

private func sendRaw(_ fd: Int32, _ data: Data) throws {
    var enabled: Int32 = 1
    try expect(setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, 4) == 0)
    let count = data.withUnsafeBytes { Darwin.send(fd, $0.baseAddress, $0.count, MSG_DONTWAIT) }
    try expect(count == data.count)
}

private func readRaw(_ fd: Int32, _ expected: Data) throws {
    var result = Data(count: expected.count)
    try result.withUnsafeMutableBytes { buffer in
        var offset = 0
        while offset < buffer.count {
            var event = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            try expect(poll(&event, 1, 2000) == 1)
            let count = Darwin.recv(fd, buffer.baseAddress! + offset, buffer.count - offset, MSG_DONTWAIT)
            try expect(count > 0)
            offset += count
        }
    }
    try expect(result == expected)
}

private func invalidHello() throws {
    let valid = Data([13, 0, 2, 47, 97])
    let duplicate = manifest(try TransferFile(path: "/a", size: 0, digest: emptyDigest)).dropFirst()
    let huge = frame(1, 0).dropLast(4) + number(UInt32.max)
    for bad in [frame(1, 1, valid), frame(2, 0, valid), frame(1, 0, valid + Data([0])),
                frame(1, 0, Data([13, 0, 2, 47, 255])), frame(1, 0, Data([14, 0])),
                frame(1, 0, Data([14, 2]) + duplicate + duplicate), huge] {
        try sockets { a, b in
            let host = try TransferWire(duplicating: a)
            try sendRaw(b, bad)
            try reject { _ = try host.receiveHello() }
        }
    }
}

private func importFrames() throws {
    func field(_ value: String) -> Data {
        number(UInt16(value.utf8.count)) + Data(value.utf8)
    }
    func tree(_ paths: [(String, String)]) -> Data {
        var body = Data([UInt8(paths.count)])
        for (path, relative) in paths {
            body += number(UInt64(3)) + testDigest + field(path) + field(relative)
        }
        return body
    }

    // Verify actual emitted bytes for both forms with an independent peer.
    let library = try folder(), root = try subfolder(folder(), "root")
    let source = root.appendingPathComponent("file")
    try Data([1, 2, 3]).write(to: source)
    let file = try TransferFile(path: source.path, size: 3, digest: testDigest)
    let record = (source.path, "root/file")
    for nested in [false, true] {
        let inputs = try TransferInputs(importing: [nested ? root : source], excluding: library, check: {})
        try expect((inputs.files == [file]) == !nested)
        try sockets { a, b in
            let host = try TransferWire(duplicating: a)
            try sendRaw(b, frame(1, 0, Data([13]) + field("/receive")))
            _ = try host.receiveHello()
            let worker = Worker { try reject { try host.send(inputs, check: {}) } }
            try sendRaw(b, frame(2, 1))
            try readRaw(b, nested ? frame(11, 2, tree([record])) : frame(3, 2, manifest(file)))
            try expect(shutdown(b, SHUT_WR) == 0)
            try worker.finish()
        }
    }

    // Even an otherwise matching guest export must never choose host subfolders.
    try sockets { a, b in
        let host = try TransferWire(duplicating: a), dir = try folder()
        try sendRaw(b, frame(1, 0, Data([14]) + manifest(file)))
        let hello = try host.receiveHello()
        try sendRaw(b, frame(11, 2, tree([record])))
        do {
            _ = try host.receive(TransferOutput(directory: dir), expected: hello.files, check: {})
            throw Failure.assertion(#line)
        } catch TransferFailure.protocolError {}
        try expect(contents(dir).isEmpty)
    }

    let invalid = ["", "/root/file", "../file", "root/../file", "root/./file", "root//file",
                   "root/file/", "oot/file", "Root/file", "root/other", "root\\file", "file"]
    var bodies = invalid.map { tree([(source.path, $0)]) }
    bodies += [
        tree([record, record]), tree([record]) + Data([0]), manifest(file), Data([0]), Data([65]),
        tree([record, (source.path, "file")]),
        tree([("/host/É/file", "E\u{301}/file")]),
        tree([("/host/root/\u{301}/../file", "root/\u{301}/../file")]),
        tree([("/host/root/file", "root/file"), ("/host/root", "root")]),
        tree([("/host/root", "root"), ("/host/root/file", "root/file")]),
        tree([("/host/Foo/a", "Foo/a"), ("/host/foo/b", "foo/b")]),
        tree([("/host/Foo/a", "Foo/a"), ("/other/Foo/b", "Foo/b")]),
        tree([("/host/Foo/É", "Foo/É"), ("/host/Foo/e\u{301}", "Foo/e\u{301}")])
    ]
    func receive(_ payload: Data, kind: UInt8 = 11, corrupt: Bool = false) throws {
        try sockets { a, b in
            let guest = try TransferWire(duplicating: a), dir = try folder()
            let output = try TransferOutput(directory: dir)
            try guest.sendHello(TransferHello(direction: .importToGuest, files: [], destination: output.path))
            try readRaw(b, frame(1, 0, Data([13]) + field(output.path)))
            let worker = Worker {
                do {
                    _ = try guest.receive(output, expected: nil, publish: { _ in
                        throw Failure.assertion(#line)
                    }, check: {})
                    throw Failure.assertion(#line)
                } catch TransferFailure.invalid where !corrupt {
                } catch TransferFailure.protocolError where !corrupt {
                } catch TransferFailure.integrity where corrupt {}
            }
            try readRaw(b, frame(2, 1))
            try sendRaw(b, frame(kind, 2, payload))
            if corrupt {
                try readRaw(b, frame(4, 3))
                try sendRaw(b, frame(5, 4, Data([1, 2, 4])) + frame(6, 5))
            }
            try worker.finish()
            try expect(contents(dir).isEmpty)
        }
    }
    for body in bodies { try receive(body) }
    try receive(tree([record]), kind: 3)
    try receive(tree([record]), corrupt: true)
}

private func malformedTransfer() throws {
    let file = try TransferFile(path: "/guest/é", size: 3, digest: testDigest)
    let chunk = frame(5, 4, Data([1, 2, 3]))
    let wrong = try [TransferFile(path: file.path, size: file.size, digest: emptyDigest),
                     TransferFile(path: "/guest/e\u{301}", size: 3, digest: testDigest),
                     TransferFile(path: "/guest/é", size: 4, digest: emptyDigest), TransferFile(path: "/other/é", size: 3, digest: testDigest)]
    for mismatch in wrong {
        try sockets { a, b in
            let dir = try folder()
            let host = try TransferWire(duplicating: a)
            try sendRaw(b, frame(1, 0, Data([14]) + manifest(file)))
            let hello = try host.receiveHello()
            try sendRaw(b, frame(3, 2, manifest(mismatch)))
            try reject { _ = try host.receive(TransferOutput(directory: dir), expected: hello.files, check: {}) }
            try expect(contents(dir).isEmpty)
        }
    }
    for bad in [Data(chunk.dropLast()), chunk, chunk + chunk, frame(6, 4),
                frame(5, 4, Data([1, 2, 3, 4])), chunk + frame(6, 4)] {
        try sockets { a, b in
            let dir = try folder()
            let host = try TransferWire(duplicating: a)
            try sendRaw(b, frame(1, 0, Data([14]) + manifest(file)))
            let hello = try host.receiveHello()
            let worker = Worker {
                try reject { _ = try host.receive(TransferOutput(directory: dir), expected: hello.files, check: {}) }
            }
            try readRaw(b, frame(2, 1))
            try sendRaw(b, frame(3, 2, manifest(file)))
            try readRaw(b, frame(4, 3))
            try sendRaw(b, bad)
            try expect(shutdown(b, SHUT_WR) == 0)
            try worker.finish()
            try expect(contents(dir).isEmpty)
        }
    }
}

private func cancelledBeforeApproval() throws {
    for direction in [TransferDirection.importToGuest, .exportFromGuest] {
        try sockets { a, b in
            let host = try TransferWire(duplicating: a)
            let guest = try TransferWire(duplicating: b)
            let inputs = try TransferInputs(urls: [sample("receiver", count: 1)])
            let importing = direction == .importToGuest
            try guest.sendHello(TransferHello(direction: direction, files: importing ? [] : inputs.files,
                                              destination: importing ? "/target" : ""))
            if importing { try sendRaw(b, frame(2, 1)) }
            _ = try host.receiveHello(confirmPeer: true)
            try host.checkRequester()
            guest.close()
            try reject { try host.checkRequester() }
        }
    }
    print("PASS cancellation before submitting a phone approval")
}

private func missingAcknowledgements() throws {
    let inputs = try TransferInputs(urls: [sample("ack", count: 3)])
    let metadata = manifest(inputs.files[0])
    for omitStored in [true, false] {
        try sockets { a, b in
            let guest = try TransferWire(duplicating: a)
            try guest.sendHello(TransferHello(direction: .exportFromGuest, files: inputs.files, destination: ""))
            try readRaw(b, frame(1, 0, Data([14]) + metadata))
            let worker = Worker { try reject { try guest.send(inputs, check: {}) } }
            try sendRaw(b, frame(2, 1))
            try readRaw(b, frame(3, 2, metadata))
            try sendRaw(b, frame(4, 3))
            try readRaw(b, frame(5, 4, Data([0, 1, 2])) + frame(6, 5))
            if !omitStored {
                try sendRaw(b, frame(7, 6))
                try readRaw(b, frame(8, 7))
            }
            try expect(shutdown(b, SHUT_WR) == 0)
            try worker.finish()
        }
    }
}

private func interruptPublication() throws {
    enum Interruption: CaseIterable { case revoke, cancel, conflict, move }
    for interruption in Interruption.allCases {
        try sockets { a, b in
            let dir = try folder(), moved = try folder().appendingPathComponent("moved")
            let output = try TransferOutput(directory: dir)
            let file = try TransferFile(path: "/guest/test", size: 3, digest: testDigest)
            let target = dir.appendingPathComponent(file.name)
            let sentinel = Data([42])
            let host = try TransferWire(duplicating: a)
            try sendRaw(b, frame(1, 0, Data([14]) + manifest(file)))
            let hello = try host.receiveHello()
            let end = frame(6, 5)
            let sender = Worker {
                try readRaw(b, frame(2, 1))
                try sendRaw(b, frame(3, 2, manifest(file)))
                try readRaw(b, frame(4, 3))
                try sendRaw(b, frame(5, 4, Data([1, 2, 3])) + end)
            }

            // Observe the boundary without consuming protocol bytes. Interfere
            // on the check after fsync, before the exclusive publication.
            var sawEnd = false, checks = 0
            try reject {
                _ = try host.receive(output, expected: hello.files) {
                    var peek = Data(count: end.count)
                    let n = peek.withUnsafeMutableBytes {
                        Darwin.recv(a, $0.baseAddress, $0.count, MSG_PEEK | MSG_DONTWAIT)
                    }
                    if n == end.count && peek == end { sawEnd = true }
                    guard sawEnd && n < 0 else { return }
                    checks += 1
                    guard checks == 2 else { return }
                    switch interruption {
                    case .revoke: throw Failure.revoked
                    case .cancel: host.close()
                    case .conflict: try sentinel.write(to: target, options: .withoutOverwriting)
                    case .move:
                        try fm.moveItem(at: dir, to: moved)
                        try fm.createDirectory(at: dir, withIntermediateDirectories: false)
                    }
                }
            }
            try sender.finish()
            try expect(checks == 2)
            if interruption == .conflict {
                try expect(contents(dir) == [file.name] && Data(contentsOf: target) == sentinel)
            } else {
                try expect(contents(dir).isEmpty)
            }
            if interruption == .move { try expect(contents(moved).isEmpty) }
        }
    }
}

private func cancelBlockedWrite() throws {
    let inputs = try TransferInputs(urls: [sample("blocked", count: 1_000_000)])
    let metadata = manifest(inputs.files[0])
    try sockets { a, b in
        var size: Int32 = 4096
        try expect(setsockopt(a, SOL_SOCKET, SO_SNDBUF, &size, 4) == 0)
        let guest = try TransferWire(duplicating: a)
        try guest.sendHello(TransferHello(direction: .exportFromGuest, files: inputs.files, destination: ""))
        try readRaw(b, frame(1, 0, Data([14]) + metadata))
        let worker = Worker { try reject { try guest.send(inputs, check: {}) } }
        try sendRaw(b, frame(2, 1))
        try readRaw(b, frame(3, 2, metadata))
        try sendRaw(b, frame(4, 3))
        var event = pollfd(fd: b, events: Int16(POLLIN), revents: 0)
        try expect(poll(&event, 1, 1000) == 1)
        Thread.sleep(forTimeInterval: 0.1)
        guest.close()
        try worker.finish(timeout: 1)
    }
}

private func hashAndPublish() throws {
    let source = try sample("chosen", count: 3 * 65_536 + 1)
    var ticks = 0
    try reject {
        _ = try TransferInputs(urls: [source]) {
            ticks += 1
            if ticks == 4 { throw Failure.revoked }
        }
    }
    try expect(ticks == 4)
    let inputs = try TransferInputs(urls: [source])
    let dir = try folder(), output = try TransferOutput(directory: dir)
    let target = dir.appendingPathComponent("chosen")
    var denied = false
    try exchange(.exportFromGuest, inputs, output, publish: { _ in
        denied = true
        throw Failure.revoked
    }, fails: true)
    try expect(denied && contents(dir).isEmpty)
    try exchange(.exportFromGuest, inputs, output, publish: { _ in }, fails: true)
    try expect(contents(dir).isEmpty)

    var commits = 0, locked = false
    try exchange(.exportFromGuest, inputs, output, publish: { commit in
        try expect(contents(dir).isEmpty)
        locked = true
        defer { locked = false }
        try commit()
        commits += 1
        #if TRANSFER_WIRE_TEST_COPY
        try expect(Data(contentsOf: target).isEmpty)
        #endif
    }, receiver: {
        try expect(!locked)
    })
    try expect(commits == 1 && Data(contentsOf: target) == Data(contentsOf: source))
    try Data(repeating: 8, count: 3 * 65_536 + 1).write(to: source, options: .atomic)
    try reject { try inputs.verify() }
}

private func corruptContent() throws {
    // Headers, size, paths, manifest and EOF are all valid. Only one data
    // byte differs from the approved SHA-256 fingerprint. Keep the peer live.
    try sockets { a, b in
        let dir = try folder(), output = try TransferOutput(directory: dir)
        let file = try TransferFile(path: "/guest/test", size: 3, digest: testDigest)
        let host = try TransferWire(duplicating: a)
        try sendRaw(b, frame(1, 0, Data([14]) + manifest(file)))
        let hello = try host.receiveHello()
        let sender = Worker {
            try readRaw(b, frame(2, 1))
            try sendRaw(b, frame(3, 2, manifest(file)))
            try readRaw(b, frame(4, 3))
            try sendRaw(b, frame(5, 4, Data([1, 2, 4])) + frame(6, 5))
        }
        do {
            _ = try host.receive(output, expected: hello.files, publish: { _ in
                throw Failure.assertion(#line)
            }, check: {})
            throw Failure.assertion(#line)
        } catch TransferFailure.integrity {}
        try sender.finish()
        try expect(contents(dir).isEmpty)
    }
}

#if TRANSFER_WIRE_TEST_COPY
private func copyInterruption() throws {
    let inputs = try TransferInputs(urls: [sample("selected", count: 300_000)])
    for replace in [false, true] {
        try sockets { a, b in
            let dir = try folder(), output = try TransferOutput(directory: dir)
            let target = dir.appendingPathComponent("selected")
            let moved = dir.appendingPathComponent("moved")
            let guest = try TransferWire(duplicating: a), host = try TransferWire(duplicating: b)
            try guest.sendHello(TransferHello(direction: .exportFromGuest, files: inputs.files, destination: ""))
            let hello = try host.receiveHello()
            let worker = Worker { try reject { try guest.send(inputs, check: {}) } }
            var stopped = false
            do {
                _ = try host.receive(output, expected: hello.files, check: {
                    let names = try contents(dir)
                    try expect(names.isEmpty || names == ["selected"])
                    var info = stat()
                    guard lstat(target.path, &info) == 0, info.st_size > 0 else { return }
                    try expect(info.st_size < inputs.files[0].size)
                    if replace {
                        try fm.moveItem(at: target, to: moved)
                        try Data([9]).write(to: target)
                    }
                    stopped = true
                    throw Failure.revoked
                })
                throw Failure.assertion(#line)
            } catch TransferFailure.cleanup where replace {
                try expect(Data(contentsOf: target) == Data([9]) && Data(contentsOf: moved).isEmpty)
            } catch Failure.revoked where !replace {
                try expect(contents(dir).isEmpty)
            }
            try expect(stopped)
            try worker.finish()
        }
    }
}
#endif

// Cancellation can win while the receiver is waiting for its permit lock.
private func closeBeforeCommit() throws {
    try sockets { a, b in
        let inputs = try TransferInputs(urls: [sample("never", count: 16)])
        let dir = try folder(), output = try TransferOutput(directory: dir)
        let guest = try TransferWire(duplicating: a), host = try TransferWire(duplicating: b)
        try guest.sendHello(TransferHello(direction: .exportFromGuest, files: inputs.files, destination: ""))
        let hello = try host.receiveHello()
        let worker = Worker { try reject { try guest.send(inputs, check: {}) } }
        var reached = false
        try reject {
            _ = try host.receive(output, expected: hello.files, publish: { commit in
                reached = true
                host.close()
                try commit()
            }, check: {})
        }
        try worker.finish()
        try expect(reached && contents(dir).isEmpty)
    }
}

// Change the source in place after the exact manifest has arrived and before
// the receiver allows content. Even a matching timestamp must not leak a frame.
private func changedBlock() throws {
    let url = try sample("block", count: 65_537)
    let inputs = try TransferInputs(urls: [url])
    let metadata = manifest(inputs.files[0])
    try sockets { a, b in
        let guest = try TransferWire(duplicating: a)
        try guest.sendHello(TransferHello(direction: .exportFromGuest, files: inputs.files, destination: ""))
        try readRaw(b, frame(1, 0, Data([14]) + metadata))
        let worker = Worker {
            do {
                try guest.send(inputs, check: {})
                throw Failure.assertion(#line)
            } catch TransferFailure.integrity {
                print("PASS changed block rejected by SHA-256 before emit")
            } catch TransferFailure.changed {
                print("PASS changed block rejected by metadata before emit")
            }
        }
        try sendRaw(b, frame(2, 1))
        try readRaw(b, frame(3, 2, metadata))
        let writer = try FileHandle(forWritingTo: url)
        try writer.write(contentsOf: Data([255]))
        try writer.close()
        try sendRaw(b, frame(4, 3))
        try worker.finish()
        var byte: UInt8 = 0
        try expect(Darwin.recv(b, &byte, 1, MSG_DONTWAIT) == 0)
    }
}

private func overflowIndex() throws {
    let url = try sample("sparse", count: 0)
    let writer = try FileHandle(forWritingTo: url)
    try writer.truncate(atOffset: 128 * 1024 * 1024 + 1)
    try writer.close()
    let inputs = try TransferInputs(urls: [url])
    try inputs.verify()
    print("PASS local block index across memory limit")
}

#if TRANSFER_WIRE_TEST_COPY
private func changedDestination() throws {
    let inputs = try TransferInputs(urls: [sample("written", count: 15_000)])
    let dir = try folder(), output = try TransferOutput(directory: dir)
    let target = dir.appendingPathComponent("written")
    var tampered = false
    try exchange(.exportFromGuest, inputs, output, receiver: {
        var state = stat()
        guard !tampered, lstat(target.path, &state) == 0, state.st_size == 15_000 else { return }
        let writer = try FileHandle(forWritingTo: target)
        try writer.write(contentsOf: Data([255]))
        try writer.close()
        tampered = true
    }, fails: true)
    try expect(tampered && contents(dir).isEmpty)
    print("PASS changed destination detected and removed before storage ACK")
}
#endif

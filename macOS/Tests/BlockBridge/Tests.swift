import Darwin
import Foundation

private func require(_ valid: Bool, _ message: String = "unexpected bridge result", line: Int = #line) throws {
    guard valid else { throw LabError("Line \(line) — \(message)") }
}

private func bytes<T: FixedWidthInteger>(_ value: T) -> Data {
    withUnsafeBytes(of: value.bigEndian) { Data($0) }
}

private func packet(_ handle: UInt64, offset: UInt64, flags: UInt16 = 0, command: UInt16 = 1,
                    data: Data = Data(count: 4096)) -> Data {
    var frame = bytes(UInt32(0x25609513))
    frame.append(bytes(flags))
    frame.append(bytes(command))
    frame.append(bytes(handle))
    frame.append(bytes(offset))
    frame.append(bytes(UInt32(data.count)))
    if command == 1 { frame.append(data) }
    return frame
}

private func readPacket(_ handle: UInt64, offset: UInt64, length: Int = 4096, flags: UInt16 = 0) -> Data {
    packet(handle, offset: offset, flags: flags, command: 0, data: Data(count: length))
}

private final class Connection {
    let session: BlockSession
    let peer: Int32
    var failures = 0

    init() throws {
        var pair: [Int32] = [-1, -1]
        try require(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0)
        session = try BlockSession(client: pair[0])
        peer = pair[1]
        var buffer: Int32 = 512 * 1024
        for socket in [peer, session.client] {
            try require(setsockopt(socket, SOL_SOCKET, SO_SNDBUF, &buffer, socklen_t(MemoryLayout.size(ofValue: buffer))) == 0)
        }
    }

    deinit {
        close(session.client)
        close(peer)
    }

    func enqueue(_ frame: Data) throws {
        try require(frame.withUnsafeBytes { send(peer, $0.baseAddress, $0.count, MSG_DONTWAIT) } == frame.count)
    }

    func step(_ disk: BlockStorage) throws {
        var p = pollfd(fd: session.client, events: Int16(POLLIN), revents: 0)
        try require(poll(&p, 1, 0) == 1, "no request to process")
        try require(try session.request(storage: disk) { failures += 1 })
    }

    func expectFatal(_ disk: BlockStorage) throws {
        do {
            try step(disk)
            throw LabError("continued after an interrupted frame")
        } catch BlockSession.Fault.storage {}
        try require(failures == 1)
    }

    func reply(_ handle: UInt64, status: UInt32 = 0) throws {
        let expected = bytes(UInt32(0x67446698)) + bytes(status) + bytes(handle)
        var data = Data(count: 16)
        try require(data.withUnsafeMutableBytes { recv(peer, $0.baseAddress, $0.count, MSG_DONTWAIT) } == 16)
        try require(data == expected, "wrong response or cookie")
    }

    func payload(_ expected: Data) throws {
        var data = Data(count: expected.count)
        try data.withUnsafeMutableBytes { bytes in
            var position = 0
            while position < bytes.count {
                let amount = recv(peer, bytes.baseAddress! + position, bytes.count - position, MSG_DONTWAIT)
                try require(amount > 0, "short read response")
                position += amount
            }
        }
        try require(data == expected, "wrong read payload")
    }

    func readReply(_ handle: UInt64, length: Int = 4096) throws {
        try reply(handle)
        try payload(Data(count: length))
    }

    func checkNoReply() throws {
        var byte: UInt8 = 0
        try require(recv(peer, &byte, 1, MSG_PEEK | MSG_DONTWAIT) < 0 && errno == EAGAIN,
                    "unexpected or premature response")
    }
}

func exerciseBurst(storage: BlockStorage, writes: [(UInt64, Data)]) throws {
    let connection = try Connection()
    for (index, (offset, data)) in writes.enumerated() {
        try connection.enqueue(packet(UInt64(index), offset: offset, data: data))
    }
    while !connection.session.whenIdle({}) { try connection.step(storage) }
    for index in writes.indices { try connection.reply(UInt64(index)) }
    try require(connection.failures == 0)
}

private func exerciseBurst(storage: BlockStorage, offsets: [UInt64], data: Data) throws {
    try exerciseBurst(storage: storage, writes: offsets.map { ($0, data) })
}

func exerciseReadBurst(storage: BlockStorage, offset: UInt64, lengths: [Int], expected: Data) throws {
    try require(expected.count == lengths.reduce(0, +))
    let c = try Connection()
    var position = offset
    for (index, length) in lengths.enumerated() {
        try c.enqueue(readPacket(UInt64(index), offset: position, length: length))
        position += UInt64(length)
    }
    while !c.session.whenIdle({}) { try c.step(storage) }
    var remaining = expected
    for (index, length) in lengths.enumerated() {
        try c.reply(UInt64(index))
        try c.payload(remaining.prefix(length))
        remaining = remaining.dropFirst(length)
    }
    try c.checkNoReply()
    try require(remaining.isEmpty && c.failures == 0)
}

private final class Recorder: GroupedBlockStorage, BlockDelivery {
    var supportsRequestGrouping = true
    var commits = [Int]()
    var reads = [Range<UInt64>]()
    var delivered = 0
    var flushes = 0
    var failAppend: Int?
    var failCommit = false
    var shortRead = false
    var revokeAfter: Int?
    var revokeWhenBlocked = false
    var afterDelivery: ((Int) -> Void)?
    var beforeCommit: (() throws -> Void)?

    func delivery() throws -> BlockDelivery { self }
    func deliver(_ operation: () -> Int) throws -> Int {
        if revokeAfter == delivered { throw PhoneError.order }
        delivered += 1
        let amount = operation()
        if revokeWhenBlocked && amount < 0 && errno == EAGAIN { revokeAfter = delivered }
        afterDelivery?(delivered)
        return amount
    }
    func read(offset: UInt64, length: Int) throws -> Data {
        reads.append(offset..<(offset + UInt64(length)))
        return Data(count: shortRead ? length - 1 : length)
    }
    func flush() throws { flushes += 1 }
    func write(offset: UInt64, data: Data) throws { commits.append(1) }
    func writeGroup(_ body: (_ append: (UInt64, Data) throws -> Void) throws -> Void) throws {
        var count = 0
        try body { _, _ in
            count += 1
            if count == failAppend { throw PhoneError.order }
        }
        try beforeCommit?()
        if failCommit { throw PhoneError.order }
        commits.append(count)
    }
}

private func groupedReads() throws {
    let disk = Recorder()
    let lengths = [1, 4096, 16385, 17]
    let count = lengths.reduce(0, +)
    try exerciseReadBurst(storage: disk, offset: 7, lengths: lengths, expected: Data(count: count))
    try require(disk.reads == [7..<(7 + UInt64(count))], "expected one exact read, observed \(disk.reads)")
    try require(disk.delivered == 9, "expected four headers and five payload segments")

    func check(_ lengths: [Int], _ ranges: [Range<UInt64>], grouped: Bool = true) throws {
        let disk = Recorder()
        disk.supportsRequestGrouping = grouped
        try exerciseReadBurst(storage: disk, offset: 0, lengths: lengths, expected: Data(count: lengths.reduce(0, +)))
        try require(disk.reads == ranges, "unexpected read ranges \(disk.reads)")
    }
    try check(Array(repeating: 1, count: 33), [0..<32, 32..<33])
    try check([65536, 65536, 1], [0..<131072, 131072..<131073])
    try check([65536, 65537], [0..<65536, 65536..<131073])
    try check([3, 5, 7], [0..<3, 3..<8, 8..<15], grouped: false)
}

private func readBoundaries() throws {
    let c = try Connection()
    let disk = Recorder()
    // Gap, overlap, reverse order, duplicate handle, and a flagged read on either side.
    let requests: [(UInt64, UInt64, UInt16)] = [
        (1, 4, 0), (2, 9, 0), (3, 12, 0), (4, 1, 0), (4, 5, 0), (5, 9, 1), (6, 13, 0)
    ]
    for (handle, offset, flags) in requests {
        try c.enqueue(readPacket(handle, offset: offset, length: 4, flags: flags))
    }
    for (handle, _, _) in requests {
        try c.step(disk)
        try c.readReply(handle, length: 4)
        try c.checkNoReply()
    }
    try require(disk.reads == requests.map { $0.1..<($0.1 + 4) })

    for barrier in [packet(2, offset: 4096), packet(2, offset: 4096, flags: 1),
                    packet(2, offset: 0, command: 3, data: Data())] {
        try c.enqueue(readPacket(1, offset: 0) + barrier + readPacket(3, offset: 4096))
        try c.step(disk)
        try c.readReply(1)
        try c.checkNoReply()
        try c.step(disk)
        try c.reply(2)
        try c.checkNoReply()
        try c.step(disk)
        try c.readReply(3)
    }
    try require(disk.commits == [1, 1] && disk.flushes == 2 && c.failures == 0)
}

private func partialAndInvalidReads() throws {
    let c = try Connection()
    let disk = Recorder()
    let end = UInt64(PhoneStorage.capacity)
    try c.enqueue(readPacket(1, offset: end - 8, length: 4))
    try c.enqueue(readPacket(2, offset: end - 4, length: 5))
    try c.enqueue(readPacket(3, offset: UInt64.max, length: 1))
    try c.enqueue(readPacket(4, offset: end - 4, length: 0))
    try c.enqueue(readPacket(5, offset: end - 4, length: 4, flags: 2))
    try c.enqueue(readPacket(6, offset: end - 4, length: 4))
    try c.step(disk)
    try c.readReply(1, length: 4)
    for handle in 2...5 {
        try c.step(disk)
        try c.reply(UInt64(handle), status: 22)
    }
    try c.step(disk)
    try c.readReply(6, length: 4)
    try require(disk.reads == [(end - 8)..<(end - 4), (end - 4)..<end] && c.failures == 0)

    for cut in [1, 27] {
        let c = try Connection()
        let disk = Recorder()
        let next = readPacket(3, offset: 8192)
        try c.enqueue(readPacket(1, offset: 0) + readPacket(2, offset: 4096) + next.prefix(cut))
        let start = ContinuousClock.now
        try c.step(disk)
        try c.readReply(1)
        try c.readReply(2)
        try require(ContinuousClock.now - start < .seconds(1), "waited for a partial read header")
        try require(disk.reads == [0..<8192] && !c.session.whenIdle({}))
        if cut == 1 {
            try c.enqueue(next.dropFirst(cut))
            try c.step(disk)
            try c.readReply(3)
            try require(disk.reads == [0..<8192, 8192..<12288] && c.session.whenIdle({}))
        } else {
            try require(shutdown(c.peer, SHUT_WR) == 0)
            try c.expectFatal(disk)
            try require(disk.reads == [0..<8192])
            try c.checkNoReply()
        }
    }
}

private func readFailures() throws {
    let frames = readPacket(1, offset: 0) + readPacket(2, offset: 4096, length: 16385) +
                 readPacket(3, offset: 20481)
    do {
        let c = try Connection()
        let disk = Recorder()
        disk.shortRead = true
        try c.enqueue(frames)
        try c.step(disk)
        for handle in 1...3 { try c.reply(UInt64(handle), status: 5) }
        try c.checkNoReply()
        try require(c.failures == 1 && disk.delivered == 0 && disk.reads == [0..<24577])
    }
    // Before any reply or between two complete replies, only pending handles get EIO.
    for stop in [0, 2] {
        let c = try Connection()
        let disk = Recorder()
        disk.revokeAfter = stop
        try c.enqueue(frames)
        try c.step(disk)
        if stop == 0 { try c.reply(1, status: 5) } else { try c.readReply(1) }
        try c.reply(2, status: 5)
        try c.reply(3, status: 5)
        try c.checkNoReply()
        try require(c.failures == 1 && disk.delivered == stop && disk.reads == [0..<24577])
    }
    // After a success header, even an EIO would be interpreted as read payload.
    for (stop, disconnect) in [(3, false), (4, false), (2, true), (3, true)] {
        let c = try Connection()
        let disk = Recorder()
        var idle = false
        disk.afterDelivery = { count in
            if c.session.whenIdle({}) { idle = true }
            if disconnect && count == stop { shutdown(c.session.client, SHUT_WR) }
        }
        if !disconnect { disk.revokeAfter = stop }
        try c.enqueue(frames)
        try c.expectFatal(disk)
        try c.readReply(1)
        if stop >= 3 { try c.reply(2) }
        if stop == 4 { try c.payload(Data(count: 16384)) }
        if disconnect {
            var byte: UInt8 = 0
            try require(recv(c.peer, &byte, 1, MSG_DONTWAIT) == 0)
        } else {
            try c.checkNoReply()
        }
        try require(!idle && disk.reads == [0..<24577])
    }
}

private func checkTiming() throws {
    let start = ContinuousClock.now
    var timing = BlockRequestTiming(start: start)
    try require(timing.slowSample(at: start + .milliseconds(99)) == nil)
    let partial = timing.slowSample(at: start + .milliseconds(100))
    try require(partial?.receiveMS == 100 && partial?.serviceMS == 0 && partial?.replyMS == 0)
    timing.serviceStart = start + .milliseconds(10)
    let interrupted = timing.slowSample(at: start + .milliseconds(180))
    try require(interrupted?.serviceMS == 170 && interrupted?.replyMS == 0)
    timing.replyStart = start + .milliseconds(210)
    let sample = timing.slowSample(at: start + .milliseconds(350))
    try require(sample?.receiveMS == 10 && sample?.serviceMS == 200 && sample?.replyMS == 140)
}

private func slowReadConsumer() throws {
    let c = try Connection()
    let disk = Recorder()
    var buffer: Int32 = 8192
    try require(setsockopt(c.session.client, SOL_SOCKET, SO_SNDBUF, &buffer,
                          socklen_t(MemoryLayout.size(ofValue: buffer))) == 0)
    disk.revokeWhenBlocked = true
    try c.enqueue(readPacket(1, offset: 0, length: 65536) + readPacket(2, offset: 65536))
    try c.expectFatal(disk)
    try require(disk.revokeAfter != nil && disk.reads == [0..<69632])
    try c.reply(1)
    var received = Data(count: 65536)
    let count = received.withUnsafeMutableBytes { recv(c.peer, $0.baseAddress, $0.count, MSG_DONTWAIT) }
    try require(count < received.count && received.allSatisfy { $0 == 0 })
    try c.checkNoReply()

    // One slow group cannot restart the deadline at each new cookie.
    let delayed = try Connection()
    let slow = Recorder()
    slow.afterDelivery = { if $0 == 2 { Thread.sleep(forTimeInterval: 5.05) } }
    try delayed.enqueue(readPacket(1, offset: 0) + readPacket(2, offset: 4096))
    try delayed.expectFatal(slow)
    try delayed.readReply(1)
    try delayed.checkNoReply()
}

private func boundaries() throws {
    let disk = Recorder()
    let c = try Connection()
    try c.enqueue(packet(1, offset: 0))
    try c.enqueue(packet(2, offset: 4096))
    try c.enqueue(packet(3, offset: 8192, flags: 1))
    try c.enqueue(packet(4, offset: 16384))
    try c.enqueue(packet(5, offset: 0, command: 3, data: Data()))
    try c.enqueue(packet(6, offset: 32768))
    try c.enqueue(packet(7, offset: 0, command: 0, data: Data(count: 1)))
    try c.enqueue(packet(8, offset: 49152))
    try c.enqueue(packet(9, offset: 49153))
    try c.enqueue(packet(10, offset: 65536))
    for end in [2, 3, 4, 5, 6, 7, 8, 10] {
        try c.step(disk)
        if end == 2 || end == 10 { try c.reply(UInt64(end - 1)) }
        try c.reply(UInt64(end))
        if end == 7 {
            var byte: UInt8 = 1
            try require(recv(c.peer, &byte, 1, MSG_DONTWAIT) == 1 && byte == 0)
        }
        try c.checkNoReply()
    }
    try require(disk.commits == [2, 1, 1, 1, 1, 2] && disk.flushes == 2)
    try require(c.session.whenIdle({}) && c.failures == 0)

    let limit = Recorder()
    let offsets = (0...32).map { UInt64($0 * 4096) }
    try exerciseBurst(storage: limit, offsets: offsets, data: Data(count: 2048))
    try require(limit.commits == [32, 1], "small-write limit \(limit.commits)")
    let full = Recorder()
    try exerciseBurst(storage: full, offsets: offsets, data: Data(count: 4096))
    try require(full.commits == [32, 1], "128 KiB group \(full.commits)")
    let size = Recorder()
    let half = Data(count: 65536)
    try exerciseBurst(storage: size, writes: [(0, half), (131072, half)])
    try exerciseBurst(storage: size, writes: [(0, half), (131072, Data(count: 65537))])
    try require(size.commits == [2, 1, 1])
    let overlap = Recorder()
    try exerciseBurst(storage: overlap, offsets: [4096, 16384, 4097], data: Data(count: 4096))
    try require(overlap.commits == [2, 1])
    let duplicates = Recorder()
    try c.enqueue(packet(11, offset: 0))
    try c.enqueue(packet(11, offset: 4096))
    for _ in 0..<2 {
        try c.step(duplicates)
        try c.reply(11)
    }
    try require(duplicates.commits == [1, 1])
    let legacy = Recorder()
    legacy.supportsRequestGrouping = false
    try exerciseBurst(storage: legacy, offsets: [0, 4096, 8192], data: Data(count: 4096))
    try require(legacy.commits == [1, 1, 1])
}

private func partialAndInvalidFrames() throws {
    for cut in [1, 27, 28, 29, 4123] {
        let disk = Recorder()
        let c = try Connection()
        let next = packet(2, offset: 4096)
        try c.enqueue(packet(1, offset: 0) + next.prefix(cut))
        let start = ContinuousClock.now
        try c.step(disk)
        try c.reply(1)
        try require(ContinuousClock.now - start < .seconds(1), "waited for a partial frame")
        try require(!c.session.whenIdle({}))
        try c.enqueue(next.dropFirst(cut))
        try c.step(disk)
        try c.reply(2)
        try require(c.session.whenIdle({}) && disk.commits == [1, 1])
    }
    let c = try Connection()
    let disk = Recorder()
    try c.enqueue(packet(1, offset: 0))
    try c.enqueue(packet(2, offset: 4096, flags: 2))
    try c.enqueue(packet(3, offset: 8192))
    try c.enqueue(packet(4, offset: UInt64.max))
    try c.enqueue(packet(5, offset: 12288))
    try c.enqueue(packet(6, offset: 16384, data: Data()))
    for (index, status) in [0, 22, 0, 28, 0, 22].enumerated() {
        try c.step(disk)
        try c.reply(UInt64(index + 1), status: UInt32(status))
    }
    try require(disk.commits == [1, 1, 1] && c.failures == 0)
}

private func failures() throws {
    for fault in 0...3 {
        let c = try Connection()
        let disk = Recorder()
        disk.beforeCommit = {
            try c.checkNoReply()
            try require(!c.session.whenIdle({}), "snapshot allowed before commit")
        }
        switch fault {
        case 0: disk.failAppend = 2
        case 1: disk.failCommit = true
        case 2: disk.revokeAfter = 0
        default: disk.revokeAfter = 1
        }
        try c.enqueue(packet(1, offset: 0))
        try c.enqueue(packet(2, offset: 4096))
        try c.step(disk)
        try require(c.failures == 1 && disk.delivered == (fault == 3 ? 1 : 0))
        try require(disk.commits == (fault < 2 ? [] : [2]))
        try c.reply(1, status: fault == 3 ? 0 : 5)
        try c.reply(2, status: 5)
        try c.checkNoReply()
    }
}

@main
private enum Tests {
    static func main() {
        do { try run() } catch {
            fputs("BlockBridge test failed — \(error.localizedDescription)\n", stderr)
            exit(1)
        }
    }

    private static func run() throws {
        try PhoneMemory.prepare()
        let disk = Recorder()
        let offsets: [UInt64] = [0, 4096, 8192, 12288]
        try exerciseBurst(storage: disk, offsets: offsets, data: Data(count: 4096))
        try require(disk.commits == [4], "expected one group of four, observed \(disk.commits)")
        try require(disk.delivered == 4)
        try groupedReads()
        try readBoundaries()
        try partialAndInvalidReads()
        try readFailures()
        try checkTiming()
        try checkReadBuffers()
        try slowReadConsumer()
        try boundaries()
        try partialAndInvalidFrames()
        try failures()
        try BlockBridge.checkInterruptedWrite()
        try checkGroupedDisk(CommandLine.arguments[1])
        print("GA05 BlockBridge tests passed")
    }
}

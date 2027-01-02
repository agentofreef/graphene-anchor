import Darwin
import Foundation
import OSLog
import Virtualization

protocol BlockDelivery: AnyObject {
    func deliver(_ operation: () -> Int) throws -> Int
}

protocol BlockStorage: AnyObject {
    func delivery() throws -> BlockDelivery
    func read(offset: UInt64, length: Int) throws -> Data
    func write(offset: UInt64, data: Data) throws
    func flush() throws
}

protocol GroupedBlockStorage: BlockStorage {
    var supportsRequestGrouping: Bool { get }
    // The body streams one locked buffer at a time. Return only after durable commit.
    func writeGroup(_ body: (_ append: (UInt64, Data) throws -> Void) throws -> Void) throws
}

final class BlockBridge {
    enum Connection { case any, ready, disconnected }

    let attachment: VZNetworkBlockDeviceStorageDeviceAttachment
    private let listener: BlockListener

    init(storage: BlockStorage, platform: VolatilePlatform, sessionRuntime: Bool = false,
         failure: @escaping (String) -> Void) throws {
        let path = try platform.socketPath()
        var random = try PhoneMemory.buffer(count: 32)
        defer { random.wipeBlock() }
        random.withUnsafeMutableBytes { arc4random_buf($0.baseAddress, $0.count) }
        let name = random.map { String(format: "%02x", $0) }.joined()
        guard let url = URL(string: "nbd+unix:///\(name)?socket=\(path)") else {
            throw URLError(.badURL)
        }
        do {
            attachment = try VZNetworkBlockDeviceStorageDeviceAttachment(url: url, timeout: sessionRuntime ? 1 : 4,
                isForcedReadOnly: false, synchronizationMode: .full)
        } catch {
            throw LabError("无法创建本地系统盘连接。")
        }
        var token = try PhoneMemory.buffer(count: name.utf8.count)
        token.withUnsafeMutableBytes { $0.copyBytes(from: name.utf8) }
        listener = try BlockListener(path: path, platform: platform, export: token, storage: storage, failure: failure)
    }

    func whenIdle(requiring connection: Connection = .any, _ operation: () throws -> Void) throws -> Bool {
        try listener.whenIdle(requiring: connection, operation)
    }

    func stop() { listener.stop() }

    deinit { stop() }

    static func checkInterruptedWrite() throws {
        var pair: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { throw BlockSession.Fault.connection }
        defer { close(pair[0]); close(pair[1]) }
        let session = try BlockSession(client: pair[0])
        func send(_ bytes: Data) throws {
            guard bytes.withUnsafeBytes({ Darwin.send(pair[1], $0.baseAddress, $0.count, 0) }) == bytes.count else {
                throw BlockSession.Fault.connection
            }
        }
        func checkInFlight(_ phase: String) throws {
            var descriptor = pollfd(fd: pair[0], events: Int16(POLLIN), revents: 0)
            let deadline = DispatchTime.now() + .seconds(1)
            while poll(&descriptor, 1, 0) != 0 {
                guard DispatchTime.now() < deadline else { throw LabError("等待消费\(phase)超时。") }
                usleep(1000)
            }
            guard !session.whenIdle({}) else { throw LabError("接收\(phase)时未阻止恢复。") }
        }
        var request = Data()
        request.put(UInt32(0x25609513))
        request.put(UInt16(0))
        request.put(UInt16(1))
        request.put(UInt64(1))
        request.put(UInt64(0))
        request.put(UInt32(4096))
        request.append(0)
        guard session.whenIdle({}) else { throw LabError("空闲连接阻止了恢复。") }
        try send(request.prefix(1))
        guard !session.whenIdle({}) else { throw LabError("排队的磁盘请求未阻止恢复。") }
        let interrupted = DispatchSemaphore(value: 0)
        let reader = DispatchWorkItem {
            var failed = false
            do { _ = try session.request(storage: nil) { failed = true } }
            catch BlockSession.Fault.storage where failed { interrupted.signal() }
            catch {}
        }
        do {
            DispatchQueue.global().async(execute: reader)
            defer { shutdown(pair[1], SHUT_WR); reader.wait() }
            try checkInFlight("请求头")
            try send(request.dropFirst())
            try checkInFlight("写入负载")
        }
        guard interrupted.wait(timeout: .now()) == .success else { throw LabError("未阻断中断的磁盘写请求。") }
    }
}

private final class BlockListener {
    private let source: DispatchSourceRead
    private let lock = NSLock()
    private let worker = DispatchQueue(label: "lab.block-bridge", qos: .userInitiated)
    private let workerKey = DispatchSpecificKey<Bool>()
    private let finished = DispatchGroup()
    private var active: BlockSession?
    private var negotiated = false
    private var failed = false

    init(path: String, platform: VolatilePlatform, export: Data, storage: BlockStorage, failure: @escaping (String) -> Void) throws {
        let descriptor = try Self.listen(platform: platform, path: path)
        worker.setSpecific(key: workerKey, value: true)
        source = DispatchSource.makeReadSource(fileDescriptor: descriptor, queue: worker)
        finished.enter()
        source.setCancelHandler { [finished] in
            close(descriptor)
            finished.leave()
        }
        source.setEventHandler { [weak self] in
            self?.serve(descriptor, export: export, storage: storage, failure: failure)
        }
        source.activate()
    }

    private static func listen(platform: VolatilePlatform, path: String) throws -> Int32 {
        var address = sockaddr_un()
        guard path.utf8.count < MemoryLayout.size(ofValue: address.sun_path) else { throw POSIXError(.ENAMETOOLONG) }
        address.sun_family = sa_family_t(AF_UNIX)
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: path.utf8) }
        let descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
        guard descriptor >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        let bound = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { socketAddress in
                fcntl(descriptor, F_SETFD, FD_CLOEXEC) == 0 &&
                    fcntl(descriptor, F_SETFL, O_NONBLOCK) == 0 &&
                    bind(descriptor, socketAddress, socklen_t(MemoryLayout<sockaddr_un>.size)) == 0
            }
        }
        do {
            guard bound else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
            try platform.secureSocket()
            guard Darwin.listen(descriptor, 4) == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        } catch {
            close(descriptor)
            throw error
        }
        return descriptor
    }

    func whenIdle(requiring connection: BlockBridge.Connection, _ operation: () throws -> Void) throws -> Bool {
        guard lock.try() else { return false }
        defer { lock.unlock() }
        guard !source.isCancelled else { throw LabError("系统盘连接已停止，无法恢复。") }
        if connection == .ready && !negotiated { return false }
        if connection == .disconnected && active != nil { return false }
        if let active { return try active.whenIdle(operation) }
        try operation()
        return true
    }

    func stop() {
        lock.withLock {
            guard !source.isCancelled else { return }
            source.cancel()
            if let active { shutdown(active.client, SHUT_RDWR) }
        }
        if DispatchQueue.getSpecific(key: workerKey) == nil { finished.wait() }
    }

    private func fail(_ reason: String, notify: (String) -> Void) {
        dispatchPrecondition(condition: .onQueue(worker))
        guard !failed else { return }
        failed = true
        notify(reason)
    }

    private func serve(_ descriptor: Int32, export: Data, storage: BlockStorage, failure: @escaping (String) -> Void) {
        let client = accept(descriptor, nil, nil)
        guard client >= 0 else {
            if errno != EAGAIN && errno != EINTR && errno != ECONNABORTED && !source.isCancelled {
                stop()
                fail("系统盘连接失败，已停止访问。", notify: failure)
            }
            return
        }
        defer {
            lock.withLock {
                negotiated = false
                active = nil
            }
            close(client)
        }
        func failStorage() { fail("系统盘读写失败，已停止访问。", notify: failure) }
        do {
            let session = try BlockSession(client: client)
            lock.withLock { active = session }
            guard !source.isCancelled, try session.negotiate(export: export) else { return }
            lock.withLock { negotiated = true }
            while !source.isCancelled {
                guard try autoreleasepool(invoking: {
                    try session.request(storage: failed ? nil : storage, onFailure: failStorage)
                }) else { return }
            }
        } catch {
            return
        }
    }
}

// Only monotonic durations may reach diagnostics. No request headers,
// addresses, byte counts, identifiers, errors or payloads are retained.
struct BlockRequestTiming {
    private static let log = Logger(subsystem: "local.grapheneanchor.GrapheneAnchorLab", category: "disk-latency")
    let start: ContinuousClock.Instant
    var serviceStart: ContinuousClock.Instant?
    var replyStart: ContinuousClock.Instant?

    func slowSample(at end: ContinuousClock.Instant) -> (receiveMS: Int, serviceMS: Int, replyMS: Int)? {
        guard end - start >= .milliseconds(100) else { return nil }
        let service = serviceStart ?? end
        let reply = replyStart ?? end
        return (Int((service - start) / .milliseconds(1)), Int((reply - service) / .milliseconds(1)),
                Int((end - reply) / .milliseconds(1)))
    }

    func report() {
        guard let sample = slowSample(at: .now) else { return }
        Self.log.info("NBD receiveMs=\(sample.receiveMS, privacy: .public) serviceMs=\(sample.serviceMS, privacy: .public) replyMs=\(sample.replyMS, privacy: .public)")
    }

    static func reportCommit(since start: ContinuousClock.Instant) {
        let elapsed = ContinuousClock.now - start
        guard elapsed >= .milliseconds(100) else { return }
        Self.log.info("XPC commitMs=\(Int(elapsed / .milliseconds(1)), privacy: .public)")
    }
}

final class BlockSession {
    enum Fault: Error { case connection, storage, withheld }
    private enum Option: UInt32 { case exportName = 1, abort = 2, info = 6, go = 7 }
    private enum Reply: UInt32 { case ack = 1, info = 3, unsupported = 0x80000001, invalid = 0x80000003, unknown = 0x80000006 }
    private enum Command: UInt16 { case read = 0, write = 1, disconnect = 2, flush = 3 }
    private typealias Request = (handle: UInt64, range: Range<UInt64>)
    private enum Status: UInt32 { case success = 0, ioError = 5, invalid = 22, noSpace = 28 }
    private static let capacity: UInt64 = 64 * 1024 * 1024 * 1024
    private static let maxRequest = 32 * 1024 * 1024
    // Fill one 128 KiB group with the 4 KiB requests preferred by the NBD client.
    private static let maxGroupedRequests = 32
    static let maxGroupedWrites = maxGroupedRequests
    static let maxGroupedBytes = 128 * 1024
    private static let headerSize = 28
    private static let requestMagic: UInt32 = 0x25609513
    private static let optionMagic: UInt64 = 0x49484156454f5054
    private static let transmissionFlags: UInt16 = 1 | 4 | 8
    let client: Int32
    private let requestLock = NSLock()

    init(client: Int32) throws {
        self.client = client
        var user = uid_t()
        var group = gid_t()
        var enabled: Int32 = 1
        var timeout = timeval(tv_sec: 2, tv_usec: 0)
        guard getpeereid(client, &user, &group) == 0, user == geteuid(),
              fcntl(client, F_SETFD, FD_CLOEXEC) == 0, fcntl(client, F_SETFL, 0) == 0,
              setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size)) == 0,
              setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size)) == 0,
              setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size)) == 0
        else { throw Fault.connection }
    }

    private func receive(_ count: Int, deadline: DispatchTime, sensitive: Bool = false, queued: Bool = false) throws -> Data {
        var data = try sensitive ? PhoneMemory.buffer(count: count) : Data(count: count)
        var limit = deadline
        do {
            try data.withUnsafeMutableBytes { bytes in
                var position = 0
                while position < count {
                    guard DispatchTime.now() < limit else { throw Fault.connection }
                    let amount = recv(client, bytes.baseAddress!.advanced(by: position), count - position, queued ? MSG_DONTWAIT : 0)
                    if amount < 0 && (errno == EINTR || (errno == EAGAIN && limit == .distantFuture)) { continue }
                    guard amount > 0 else { throw Fault.connection }
                    if limit == .distantFuture { limit = .now() + .seconds(5) }
                    position += amount
                }
            }
            return data
        } catch {
            data.wipeBlock()
            if deadline == .distantFuture && limit != .distantFuture { throw Fault.storage }
            throw error
        }
    }

    private func send(_ data: Data, range: Range<Int>? = nil, flags: Int32 = 0,
                      delivery: BlockDelivery? = nil, deadline: DispatchTime = .now() + .seconds(5)) throws {
        try data.withUnsafeBytes { raw in
            let bytes = UnsafeRawBufferPointer(rebasing: raw[range ?? raw.indices])
            var position = 0
            while position < bytes.count {
                guard DispatchTime.now() < deadline else { throw Fault.connection }
                let address = bytes.baseAddress!.advanced(by: position)
                let remaining = bytes.count - position
                let amount: Int
                if let delivery {
                    do {
                        amount = try delivery.deliver { Darwin.send(client, address, min(16384, remaining), MSG_DONTWAIT) }
                    } catch {
                        throw position == 0 ? Fault.withheld : Fault.storage
                    }
                    if amount < 0 && errno == EAGAIN {
                        var descriptor = pollfd(fd: client, events: Int16(POLLOUT), revents: 0)
                        if poll(&descriptor, 1, 50) < 0 && errno != EINTR { throw Fault.connection }
                        continue
                    }
                } else {
                    amount = Darwin.send(client, address, remaining, flags)
                }
                if amount < 0 && errno == EINTR { continue }
                guard amount > 0 else { throw Fault.connection }
                position += amount
            }
        }
    }

    private func reply(_ option: UInt32, _ type: Reply, _ payload: Data = Data()) throws {
        var packet = Data()
        packet.put(UInt64(0x3e889045565a9))
        packet.put(option)
        packet.put(type.rawValue)
        packet.put(UInt32(payload.count))
        packet.append(payload)
        try send(packet)
    }

    func negotiate(export: Data) throws -> Bool {
        let deadline = DispatchTime.now() + .seconds(5)
        var hello = Data("NBDMAGIC".utf8)
        hello.put(Self.optionMagic)
        hello.put(UInt16(3))
        try send(hello)
        let flags: UInt32 = try receive(4, deadline: deadline).number(at: 0)
        guard flags & ~3 == 0 else { throw Fault.connection }
        var geometry = Data()
        geometry.put(Self.capacity)
        geometry.put(Self.transmissionFlags)
        for _ in 0..<16 {
            let header = try receive(16, deadline: deadline)
            let option: UInt32 = header.number(at: 8)
            let size: UInt32 = header.number(at: 12)
            guard header.number(at: 0) == Self.optionMagic, size <= 4096 else { throw Fault.connection }
            var body = try receive(Int(size), deadline: deadline, sensitive: true)
            defer { body.wipeBlock() }
            switch Option(rawValue: option) {
            case .exportName:
                guard body.count == export.count, body.matches(export, at: 0) else { return false }
                if flags & 2 == 0 { geometry.append(Data(count: 124)) }
                try send(geometry)
            case .abort:
                try reply(option, body.isEmpty ? .ack : .invalid)
                return false
            case .info, .go:
                guard body.count >= 6 else { try reply(option, .invalid); continue }
                let length = Int(body.number(at: 0) as UInt32)
                guard length <= body.count - 6 else { try reply(option, .invalid); continue }
                let count = Int(body.number(at: length + 4) as UInt16)
                guard body.count == length + 6 + count * 2 else { try reply(option, .invalid); continue }
                guard length == export.count, body.matches(export, at: 4) else {
                    try reply(option, .unknown)
                    return false
                }
                try reply(option, .info, Data([0, 0]) + geometry)
                if (0..<count).contains(where: { body.number(at: length + 6 + 2 * $0) == UInt16(3) }) {
                    var sizes = Data()
                    sizes.put(UInt16(3))
                    sizes.put(UInt32(1))
                    sizes.put(UInt32(4096))
                    sizes.put(UInt32(Self.maxRequest))
                    try reply(option, .info, sizes)
                }
                try reply(option, .ack)
                if option == Option.info.rawValue { continue }
            case nil:
                try reply(option, .unsupported)
                continue
            }
            return true
        }
        return false
    }

    private func respond(_ handle: UInt64, _ status: Status = .success, delivery: BlockDelivery? = nil,
                         deadline: DispatchTime = .now() + .seconds(5)) throws {
        var packet = Data()
        packet.put(UInt32(0x67446698))
        packet.put(status.rawValue)
        packet.put(handle)
        try send(packet, flags: status == .ioError ? MSG_DONTWAIT : 0, delivery: delivery, deadline: deadline)
    }

    func whenIdle(_ operation: () throws -> Void) rethrows -> Bool {
        guard requestLock.try() else { return false }
        defer { requestLock.unlock() }
        var byte: UInt8 = 0
        guard recv(client, &byte, 1, MSG_PEEK | MSG_DONTWAIT) < 0, errno == EAGAIN else { return false }
        try operation()
        return true
    }

    func request(storage: BlockStorage?, onFailure: () -> Void) throws -> Bool {
        var descriptor = pollfd(fd: client, events: Int16(POLLIN), revents: 0)
        while poll(&descriptor, 1, -1) < 0 {
            if errno != EINTR { throw Fault.connection }
        }
        // Exclude idle polling. Report only after releasing the request lock.
        var timing = BlockRequestTiming(start: .now)
        defer { timing.report() }
        return try requestLock.withLock {
            do { return try processRequest(storage: storage, timing: &timing, onFailure: onFailure) }
            catch Fault.storage {
                onFailure()
                throw Fault.storage
            }
        }
    }

    // Only the requestLock owner reads this stream. A queued read is complete
    // at the end of its header. A write must also have its entire payload.
    private func queuedRequest(_ command: Command, after group: [Request], remaining: Int) throws -> Request? {
        guard group.count < Self.maxGroupedRequests, remaining > 0 else { return nil }
        var available: Int32 = 0
        var size = socklen_t(MemoryLayout.size(ofValue: available))
        guard getsockopt(client, SOL_SOCKET, SO_NREAD, &available, &size) == 0,
              available >= Self.headerSize else { return nil }
        var header = Data(count: Self.headerSize)
        let peeked = header.withUnsafeMutableBytes {
            recv(client, $0.baseAddress, $0.count, MSG_PEEK | MSG_DONTWAIT)
        }
        guard peeked == Self.headerSize, header.number(at: 0) == Self.requestMagic,
              header.number(at: 4) == UInt16(0), header.number(at: 6) == command.rawValue else { return nil }
        let handle: UInt64 = header.number(at: 8)
        let offset: UInt64 = header.number(at: 16)
        let length = Int(header.number(at: 24) as UInt32)
        guard length > 0, length <= remaining, offset <= Self.capacity - UInt64(length),
              !group.contains(where: { $0.handle == handle }) else { return nil }
        let range = offset..<(offset + UInt64(length))
        switch command {
        case .read:
            guard offset == group.last?.range.upperBound else { return nil }
        case .write:
            guard Self.headerSize + length <= Int(available),
                  !group.contains(where: { $0.range.overlaps(range) }) else { return nil }
        default:
            return nil
        }
        // A failed consume may leave the stream in the middle of a header.
        guard (try? receive(Self.headerSize, deadline: .now() + .seconds(5), queued: true)) == header else {
            throw Fault.storage
        }
        return (handle, range)
    }

    private func writeGroup(storage: GroupedBlockStorage, payload: inout Data, group: inout [Request]) throws {
        var remaining = Self.maxGroupedBytes
        try storage.writeGroup { append in
            while let current = group.last {
                try append(current.range.lowerBound, payload)
                remaining -= payload.count
                payload.wipeBlock()
                payload = Data()
                guard let next = try queuedRequest(.write, after: group, remaining: remaining) else { break }
                do {
                    payload = try receive(next.range.count, deadline: .now() + .seconds(5), sensitive: true, queued: true)
                } catch { throw Fault.storage }
                group.append(next)
            }
        }
    }

    private func processRequest(storage: BlockStorage?, timing: inout BlockRequestTiming,
                                onFailure: () -> Void) throws -> Bool {
        let header = try receive(Self.headerSize, deadline: .distantFuture)
        guard header.number(at: 0) == Self.requestMagic else { throw Fault.connection }
        let flags: UInt16 = header.number(at: 4)
        let command = Command(rawValue: header.number(at: 6))
        let handle: UInt64 = header.number(at: 8)
        let offset: UInt64 = header.number(at: 16)
        let length = Int(header.number(at: 24) as UInt32)
        if command == .disconnect { return false }
        guard length <= Self.maxRequest else {
            if command == .write { onFailure() }
            try respond(handle, .invalid)
            return command != .write
        }
        var payload = Data()
        defer { payload.wipeBlock() }
        if command == .write {
            do { payload = try receive(length, deadline: .now() + .seconds(5), sensitive: true) }
            catch { throw Fault.storage }
        }
        guard let storage else {
            try respond(handle, .ioError)
            return true
        }
        guard let command, flags & ~1 == 0, command == .flush ? (offset == 0 && length == 0) : length > 0 else {
            try respond(handle, .invalid)
            return true
        }
        guard offset <= Self.capacity - UInt64(length) else {
            try respond(handle, command == .write ? .noSpace : .invalid)
            return true
        }
        var group: [Request] = [(handle, offset..<(offset + UInt64(length)))]
        let grouped = flags == 0 && length < Self.maxGroupedBytes ? storage as? GroupedBlockStorage : nil
        var readLength = length
        if command == .read, grouped?.supportsRequestGrouping == true {
            while let next = try queuedRequest(.read, after: group, remaining: Self.maxGroupedBytes - readLength) {
                group.append(next)
                readLength += next.range.count
            }
        }
        timing.serviceStart = .now
        let delivery: BlockDelivery
        do {
            delivery = try storage.delivery()
            switch command {
            case .read:
                payload = try storage.read(offset: offset, length: readLength)
                guard payload.count == readLength else { throw Fault.storage }
            case .write:
                if let grouped, grouped.supportsRequestGrouping {
                    try writeGroup(storage: grouped, payload: &payload, group: &group)
                } else {
                    try storage.write(offset: offset, data: payload)
                    if flags & 1 != 0 { try storage.flush() }
                }
            case .flush:
                try storage.flush()
            case .disconnect:
                return false
            }
        } catch Fault.storage where command == .write {
            throw Fault.storage
        } catch {
            timing.replyStart = .now
            onFailure()
            for request in group { try respond(request.handle, .ioError) }
            return true
        }
        timing.replyStart = .now
        // A slow consumer gets a single reply budget for the entire locked buffer.
        let deadline = DispatchTime.now() + .seconds(5)
        var position = 0
        for (index, request) in group.enumerated() {
            var headerSent = false
            do {
                try respond(request.handle, delivery: delivery, deadline: deadline)
                headerSent = true
                if command == .read {
                    let end = position + request.range.count
                    try send(payload, range: position..<end, delivery: delivery, deadline: deadline)
                    position = end
                }
            } catch Fault.withheld where !headerSent {
                onFailure()
                for pending in group[index...] { try respond(pending.handle, .ioError) }
                return true
            } catch {
                throw Fault.storage
            }
        }
        return true
    }
}

private extension Data {
    mutating func put<Value: FixedWidthInteger>(_ value: Value) {
        Swift.withUnsafeBytes(of: value.bigEndian) { append(contentsOf: $0) }
    }

    func number<Value: FixedWidthInteger>(at offset: Int) -> Value {
        withUnsafeBytes { Value(bigEndian: $0.loadUnaligned(fromByteOffset: offset, as: Value.self)) }
    }

    func matches(_ expected: Data, at offset: Int) -> Bool {
        withUnsafeBytes { bytes in
            expected.withUnsafeBytes { token in
                timingsafe_bcmp(bytes.baseAddress!.advanced(by: offset), token.baseAddress, token.count) == 0
            }
        }
    }
}

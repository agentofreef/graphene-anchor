import Foundation
import Network

// No radio or sockets. Deliver TCP completions and stream events in a chosen order.
@MainActor
enum PipeTests {
    private static let prefix = Data("GBL1".utf8) + Data([3])
    private static let fullPayload = Data((0..<1024).map { UInt8(truncatingIfNeeded: $0) })
    private enum Kind: UInt8 { case openControl = 1, openData = 2, bytes = 3, close = 4 }

    private static func frame(_ id: UInt16, _ kind: Kind, _ payload: Data = Data()) -> Data {
        var wire = withUnsafeBytes(of: id.bigEndian) { Data($0) }
        wire.append(kind.rawValue)
        withUnsafeBytes(of: UInt16(payload.count).bigEndian) { wire.append(contentsOf: $0) }
        wire.append(payload)
        return wire
    }

    private final class TCP: PhoneBLELocalConnection {
        var stateUpdateHandler: (@Sendable (NWConnection.State) -> Void)?
        var viabilityUpdateHandler: (@Sendable (Bool) -> Void)?
        var started = false
        var cancellations = 0
        var graceful = false
        var receiveNext: (@Sendable (Data?, NWConnection.ContentContext?, Bool, NWError?) -> Void)?
        var sent = Data()
        var processed: (@Sendable (NWError?) -> Void)?

        func start(queue: DispatchQueue) {
            precondition(!started && queue === DispatchQueue.main)
            started = true
        }

        func cancel() { graceful = true; cancellations += 1 }
        func forceCancel() { cancellations += 1 }

        func receive(minimumIncompleteLength: Int, maximumLength: Int,
                     completion: @escaping @Sendable (Data?, NWConnection.ContentContext?, Bool, NWError?) -> Void) {
            precondition(started && cancellations == 0 && receiveNext == nil)
            precondition(minimumIncompleteLength == 1 && maximumLength == 1024)
            receiveNext = completion
        }

        func deliver(_ bytes: Data?, eof: Bool = false, error: NWError? = nil) {
            let callback = receiveNext!
            receiveNext = nil
            callback(bytes, nil, eof, error)
        }

        func send(content: Data?, contentContext: NWConnection.ContentContext, isComplete: Bool,
                  completion: NWConnection.SendCompletion) {
            guard case .contentProcessed(let done) = completion, let content else { preconditionFailure() }
            precondition(started && cancellations == 0 && processed == nil)
            precondition(isComplete && (1...1024).contains(content.count))
            sent.append(content)
            processed = done
        }

        func finishSend(_ error: NWError? = nil) {
            let done = processed!
            processed = nil
            done(error)
        }
    }

    // Keep the stream open between fragments until the test signals EOF.
    private final class Input: InputStream {
        private weak var target: StreamDelegate?
        override var delegate: StreamDelegate? {
            get { target }
            set { target = newValue }
        }
        private var status = Stream.Status.notOpen
        override var streamStatus: Stream.Status { status }
        override func open() { status = .open }
        override func close() { status = .closed }
        var scheduled = false
        override func schedule(in runLoop: RunLoop, forMode mode: RunLoop.Mode) {
            precondition(runLoop === RunLoop.main && mode == .common && !scheduled)
            scheduled = true
        }
        override func remove(from runLoop: RunLoop, forMode mode: RunLoop.Mode) {
            precondition(runLoop === RunLoop.main && mode == .common)
            scheduled = false
        }

        var pending = Data()
        var nextResult: Int?
        override var hasBytesAvailable: Bool { status == .open && !pending.isEmpty }
        override func read(_ buffer: UnsafeMutablePointer<UInt8>, maxLength len: Int) -> Int {
            precondition(hasBytesAvailable && len > 0)
            if let nextResult {
                self.nextResult = nil
                return nextResult
            }
            let count = min(pending.count, len)
            pending.copyBytes(to: buffer, count: count)
            pending.removeFirst(count)
            return count
        }
    }

    private final class Output: OutputStream {
        private weak var target: StreamDelegate?
        override var delegate: StreamDelegate? {
            get { target }
            set { target = newValue }
        }
        private var status = Stream.Status.notOpen
        override var streamStatus: Stream.Status { status }
        override func open() { status = .open }
        override func close() { status = .closed }
        var scheduled = false
        override func schedule(in runLoop: RunLoop, forMode mode: RunLoop.Mode) {
            precondition(runLoop === RunLoop.main && mode == .common && !scheduled)
            scheduled = true
        }
        override func remove(from runLoop: RunLoop, forMode mode: RunLoop.Mode) {
            precondition(runLoop === RunLoop.main && mode == .common)
            scheduled = false
        }

        var bytes = Data()
        var space = 0
        var maxWrite = Int.max
        var nextResult: Int?
        override var hasSpaceAvailable: Bool { status == .open && space > 0 }
        override func write(_ buffer: UnsafePointer<UInt8>, maxLength len: Int) -> Int {
            precondition(hasSpaceAvailable && len > 0)
            if let nextResult {
                self.nextResult = nil
                return nextResult
            }
            let count = min(maxWrite, space, len)
            bytes.append(buffer, count: count)
            space -= count
            return count
        }

        func allow(_ count: Int) {
            space = count
            delegate?.stream?(self, handle: .hasSpaceAvailable)
        }
    }

    private static func runUntil(_ ready: () -> Bool, line: UInt = #line) {
        let deadline = ContinuousClock.now + .seconds(2)
        while !ready() {
            precondition(ContinuousClock.now < deadline, "Stream event timed out", line: line)
            _ = RunLoop.main.run(mode: .default, before: Date(timeIntervalSinceNow: 0.001))
        }
    }

    @MainActor
    private final class Fixture {
        let input = Input(data: Data())
        let output = Output(toMemory: ())
        var closed = 0
        var onClose: (() -> Void)?
        lazy var pipe = PhoneBLEStreamRelay(input: input, output: output) { [unowned self] in
            precondition(!input.scheduled && !output.scheduled)
            precondition(input.delegate == nil && output.delegate == nil)
            precondition(input.streamStatus == .closed && output.streamStatus == .closed)
            closed += 1
            onClose?()
        }

        init(space: Int = .max) {
            output.space = space
            pipe.start()
            precondition(input.scheduled && output.scheduled)
        }

        func attach(dataChannel: Bool = false) -> TCP {
            let tcp = TCP()
            pipe.attach(tcp, dataChannel: dataChannel)
            return tcp
        }

        func feed(_ fragment: Data, line: UInt = #line) {
            precondition(input.pending.isEmpty && closed == 0, line: line)
            input.pending = fragment
            input.delegate?.stream?(input, handle: .hasBytesAvailable)
            // After each read the relay yields once to the main queue.
            runUntil({ self.input.pending.isEmpty || self.closed != 0 }, line: line)
        }

        func checkClosed(_ locals: TCP..., line: UInt = #line) {
            precondition(closed == 1 && locals.allSatisfy { $0.cancellations == 1 }, line: line)
        }
    }

    // Use Foundation's own run-loop notifications in both directions.
    private static func scheduledStreams() {
        func pair() -> (InputStream, OutputStream) {
            var input: InputStream?
            var output: OutputStream?
            Stream.getBoundStreams(withBufferSize: 64, inputStream: &input, outputStream: &output)
            return (input!, output!)
        }
        let (input, source) = pair()
        let (sink, output) = pair()
        for stream: Stream in [source, sink] {
            stream.schedule(in: .main, forMode: .common)
            stream.open()
        }
        let tcp = TCP()
        var closed = 0
        let pipe = PhoneBLEStreamRelay(input: input, output: output) { closed += 1 }
        pipe.start()
        pipe.attach(tcp, dataChannel: true)
        tcp.stateUpdateHandler?(.ready)
        runUntil { tcp.receiveNext != nil }
        let expected = prefix + frame(1, .openData) + frame(1, .bytes, fullPayload)
        tcp.deliver(fullPayload)
        runUntil { source.hasSpaceAvailable }
        let written = source.write([0, 1, 3, 0, 1, 0xff], maxLength: 6)
        precondition(written == 6)
        runUntil { tcp.sent == Data([0xff]) }
        tcp.finishSend()

        var received = Data()
        var buffer = [UInt8](repeating: 0, count: 64)
        runUntil {
            if sink.hasBytesAvailable {
                let count = sink.read(&buffer, maxLength: 64)
                precondition(count > 0)
                received.append(contentsOf: buffer.prefix(count))
            }
            return received.count >= expected.count && tcp.receiveNext != nil
        }
        precondition(received == expected && closed == 0)
        source.close()
        runUntil { closed == 1 }
        sink.close()
        source.remove(from: .main, forMode: .common)
        sink.remove(from: .main, forMode: .common)
        precondition(tcp.cancellations == 1)
    }

    private static func multiplex() {
        let f = Fixture(space: 0)
        f.pipe.start()
        let login = f.attach()
        let launch = f.attach()
        let disk = f.attach(dataChannel: true)
        for tcp in [disk, launch, login] { tcp.stateUpdateHandler?(.ready) }

        // OPEN order follows attachment, even if readiness arrives in reverse.
        var wire = prefix + frame(1, .openControl) + frame(2, .openControl) + frame(3, .openData)
        f.output.allow(3)
        precondition(f.output.bytes == prefix.prefix(3) && login.receiveNext == nil)
        f.output.allow(6)
        precondition(f.output.bytes == wire.prefix(9) && login.receiveNext == nil)
        f.output.allow(1)
        precondition(login.receiveNext != nil && launch.receiveNext == nil && disk.receiveNext == nil)
        f.output.allow(.max)
        precondition(f.output.bytes == wire && launch.receiveNext != nil && disk.receiveNext != nil)

        let a = Data([0, 255, 0])
        let b = Data([1, 2])
        let c = fullPayload
        disk.deliver(c)
        login.deliver(a)
        launch.deliver(b)
        wire += frame(3, .bytes, c) + frame(1, .bytes, a) + frame(2, .bytes, b)
        precondition(f.output.bytes == wire)

        // Split both the header and the body. Coalesce the tail with other IDs.
        let incoming = frame(3, .bytes, c)
        for byte in incoming.prefix(5) { f.feed(Data([byte])) }
        f.feed(incoming.dropFirst(5).dropLast())
        precondition([login, launch, disk].allSatisfy { $0.sent.isEmpty })
        f.feed(incoming.suffix(1) + frame(2, .bytes, b) + frame(1, .bytes, a))
        precondition(login.sent == a && launch.sent == b && disk.sent == c)

        // Remote CLOSE must drain prior sends, discard late data and never echo.
        f.feed(frame(2, .bytes, a) + frame(2, .close) + frame(2, .bytes, c) + frame(2, .close))
        precondition(launch.sent == b && launch.cancellations == 0)
        launch.deliver(c)
        launch.finishSend()
        precondition(launch.sent == b + a && launch.cancellations == 0)
        launch.finishSend()
        precondition(launch.cancellations == 1 && f.output.bytes == wire)
        precondition(login.cancellations == 0 && disk.cancellations == 0 && f.closed == 0)
        login.finishSend()
        disk.finishSend()

        // The final local bytes must survive EOF, including a blocked write.
        f.output.allow(0)
        disk.deliver(b, eof: true)
        precondition(disk.cancellations == 1 && disk.receiveNext == nil)
        f.output.allow(6)
        precondition(f.output.bytes == wire + frame(3, .bytes, b).prefix(6))
        f.output.allow(.max)
        wire += frame(3, .bytes, b) + frame(3, .close)
        precondition(f.output.bytes == wire && f.closed == 0)

        let replacement = f.attach(dataChannel: true)
        wire += frame(4, .openData)
        let stale = frame(3, .bytes, c) + frame(2, .close) + frame(3, .close)
        f.feed(stale + frame(4, .bytes, a) + frame(2, .bytes, b) + frame(1, .bytes, b))
        precondition(login.sent == a + b && replacement.sent == a)
        precondition(launch.sent == b + a && disk.sent == c)
        login.finishSend()
        replacement.finishSend()
        precondition(login.processed == nil && replacement.processed == nil)
        f.feed(frame(4, .close))
        precondition(replacement.cancellations == 1 && f.output.bytes == wire)
        login.deliver(b)
        precondition(f.output.bytes == wire + frame(1, .bytes, b) && f.closed == 0)
        f.pipe.close()
        f.checkClosed(login, launch, disk, replacement)
    }

    private static func concurrentWorkspaces() {
        let f = Fixture()
        // One presence followed by independently approved control/data pairs.
        let links = [f.attach(), f.attach(), f.attach(dataChannel: true), f.attach(), f.attach(dataChannel: true)]
        for link in links.reversed() { link.stateUpdateHandler?(.ready) }
        var reply = Data()
        for i in links.indices.reversed() {
            let id = UInt16(i + 1)
            reply += frame(id, .bytes, Data([UInt8(id)]))
        }
        f.feed(reply)
        for i in links.indices {
            precondition(links[i].sent == Data([UInt8(i + 1)]))
            links[i].finishSend()
        }
        f.feed(frame(2, .close) + frame(3, .close) + frame(2, .bytes, Data([99])))
        f.feed(frame(1, .bytes, Data([6])) + frame(4, .bytes, Data([7])) + frame(5, .bytes, Data([8])))
        precondition(links.map(\.sent) == [Data([1, 6]), Data([2]), Data([3]), Data([4, 7]), Data([5, 8])])
        precondition(f.closed == 0 && links.map(\.cancellations) == [0, 1, 1, 0, 0])
        f.pipe.close()
        precondition(f.closed == 1 && links.allSatisfy { $0.cancellations == 1 })
    }

    private static func shortWrites() {
        let f = Fixture()
        let bulk = f.attach(dataChannel: true)
        let login = f.attach()
        let output = f.output
        let opens = prefix + frame(1, .openData) + frame(2, .openControl)
        let first = frame(1, .bytes, fullPayload)
        let second = frame(2, .bytes, Data([7]))
        output.maxWrite = 2
        output.allow(0)
        bulk.deliver(fullPayload)
        login.deliver(Data([7]))
        output.nextResult = 0
        output.allow(7)
        precondition(output.bytes == opens && bulk.receiveNext == nil && login.receiveNext == nil)
        output.allow(3)
        precondition(output.bytes == opens + first.prefix(3) && bulk.receiveNext == nil)
        output.allow(first.count - 3)
        // Two-byte writes must yield before one large frame can finish.
        precondition(output.bytes.count < opens.count + first.count && bulk.receiveNext == nil)
        runUntil { bulk.receiveNext != nil }
        precondition(output.bytes == opens + first && login.receiveNext == nil)
        bulk.deliver(fullPayload)
        output.allow(second.count)
        precondition(output.bytes == opens + first + second)
        precondition(login.receiveNext != nil && bulk.receiveNext == nil)

        output.allow(first.count)
        let written = output.bytes.count
        precondition(bulk.receiveNext == nil)
        f.pipe.close()
        var resumed = false
        DispatchQueue.main.async { resumed = true }
        runUntil { resumed }
        precondition(output.bytes.count == written)
        f.checkClosed(bulk, login)
    }

    private static func inboundBackpressure() {
        let f = Fixture()
        let slow = f.attach(dataChannel: true)
        let fast = f.attach()
        var batch = Data()
        for byte in UInt8(0)..<32 { batch += frame(1, .bytes, Data([byte])) }
        f.feed(batch + frame(2, .bytes, Data([99])))
        precondition(slow.sent == Data([0]) && fast.sent == Data([99]) && f.closed == 0)
        fast.finishSend()
        slow.finishSend()
        precondition(slow.sent == Data([0, 1]))
        f.feed(frame(1, .bytes, Data([32])) + frame(2, .bytes, Data([100])))
        precondition(fast.sent == Data([99, 100]) && f.closed == 0)
        // A 33rd outstanding send should retire only the blocked TLS stream.
        f.feed(frame(1, .bytes, Data([33])))
        precondition(slow.cancellations == 1 && !slow.graceful && fast.cancellations == 0 && f.closed == 0)
        fast.finishSend()
        f.feed(frame(2, .bytes, Data([101])))
        precondition(fast.sent == Data([99, 100, 101]))
        f.feed(frame(2, .close))
        precondition(!fast.graceful)
        fast.finishSend()
        precondition(fast.graceful && fast.cancellations == 1 && f.closed == 0)
        f.pipe.close()
        f.checkClosed(slow, fast)
    }

    private static func limits() {
        let f = Fixture()
        let bulk = (1...6).map { _ in f.attach(dataChannel: true) }
        let excess = f.attach(dataChannel: true)
        precondition(!excess.started && excess.cancellations == 1)
        let login = f.attach()
        let launch = f.attach()
        let active = bulk + [login, launch]
        precondition(active.allSatisfy { $0.started && $0.receiveNext != nil })
        let ninth = f.attach()
        precondition(!ninth.started && ninth.cancellations == 1 && f.closed == 0)
        var wire = prefix
        for id in UInt16(1)...6 { wire += frame(id, .openData) }
        wire += frame(7, .openControl) + frame(8, .openControl)
        precondition(f.output.bytes == wire)
        bulk[1].deliver(nil, eof: true)
        let next = f.attach(dataChannel: true)
        precondition(next.started && f.output.bytes == wire + frame(2, .close) + frame(9, .openData))
        f.pipe.close()
        precondition(active.allSatisfy { $0.cancellations == 1 })
        f.checkClosed(next, excess, ninth)
    }

    private static func idExhaustion() {
        let f = Fixture()
        for id in UInt16(1)..<UInt16.max {
            let tcp = f.attach()
            tcp.deliver(nil, eof: true)
            precondition(f.output.bytes.suffix(10) == frame(id, .openControl) + frame(id, .close))
        }
        let last = f.attach()
        precondition(f.output.bytes.suffix(5) == Data([255, 255, 1, 0, 0]))
        f.feed(frame(1, .bytes, Data([0])) + frame(.max, .bytes, Data([1])))
        precondition(last.sent == Data([1]))
        last.finishSend()
        last.deliver(nil, eof: true)
        let wire = f.output.bytes
        let overflow = f.attach()
        precondition(!overflow.started && overflow.cancellations == 1 && f.output.bytes == wire)
        f.pipe.close()
        f.checkClosed(last, overflow)
    }

    private static func malformedFrames() {
        let beforeOpen = Fixture()
        beforeOpen.feed(frame(1, .bytes, Data([42])))
        beforeOpen.checkClosed()

        // An allocated number is still a future ID until the last OPEN byte
        // has made it onto the physical channel.
        for early in [frame(2, .bytes, Data([42])), frame(2, .close)] {
            let f = Fixture(space: 5 + 5 + 4)
            let login = f.attach()
            let disk = f.attach(dataChannel: true)
            precondition(disk.receiveNext == nil && f.output.bytes.count == 14)
            f.feed(early)
            f.checkClosed(login, disk)
            precondition(disk.sent.isEmpty)
        }

        // A bad header alone must fail immediately, without waiting for a body.
        let invalid: [[UInt8]] = [
            [0, 0, 4, 0, 0],       // zero id
            [0, 3, 3, 0, 1],       // future BYTES
            [0, 3, 4, 0, 0],       // future CLOSE
            [1, 1, 4, 0, 0],       // high byte must not alias id 1
            [0, 1, 1, 0, 0],       // duplicate OPEN_CONTROL
            [0, 2, 2, 0, 0],       // duplicate OPEN_DATA
            [0, 3, 1, 0, 0],       // peer cannot initiate a new stream
            [0, 1, 2, 0, 1],       // nonempty OPEN
            [0, 1, 0, 0, 0],       // unknown kind
            [0, 1, 5, 0, 0],
            [0, 1, 3, 0, 0],       // empty BYTES
            [0, 2, 3, 4, 1],       // 1025 bytes
            [0, 1, 4, 0, 1]        // nonempty CLOSE
        ]
        for header in invalid {
            let f = Fixture()
            let login = f.attach()
            let disk = f.attach(dataChannel: true)
            let wire = f.output.bytes
            f.feed(Data(header))
            precondition(f.closed == 1, "Accepted header \(header)")
            f.checkClosed(login, disk)
            precondition(login.sent.isEmpty && disk.sent.isEmpty && f.output.bytes == wire)
        }

        // Only well-formed BYTES/CLOSE can be ignored for a retired ID.
        for bad in [frame(1, .openControl), frame(1, .bytes), frame(1, .close, Data([0]))] {
            let f = Fixture()
            let old = f.attach()
            let live = f.attach()
            old.deliver(nil, eof: true)
            f.feed(bad + frame(2, .bytes, Data([7])))
            f.checkClosed(old, live)
            precondition(live.sent.isEmpty)
        }
    }

    private enum LocalStop: CaseIterable {
        case eof, receiveError, sendError, waiting, failed, unviable, cancelled
    }

    private static func localStops() {
        let failure = NWError.posix(.ECONNRESET)
        let payload = Data([1, 255])
        for stop in LocalStop.allCases {
            let f = Fixture()
            let tcp = f.attach()
            let other = f.attach(dataChannel: true)
            let wire = f.output.bytes + frame(1, .close)
            f.feed(frame(1, .bytes, payload))
            let state = tcp.stateUpdateHandler
            switch stop {
            case .eof: tcp.deliver(nil, eof: true)
            case .receiveError: tcp.deliver(payload, error: failure)
            case .sendError: tcp.finishSend(failure)
            case .waiting: state?(.waiting(failure))
            case .failed: state?(.failed(failure))
            case .unviable: tcp.viabilityUpdateHandler?(false)
            case .cancelled: state?(.cancelled)
            }
            precondition(tcp.cancellations == 1 && f.closed == 0 && f.output.bytes == wire, "\(stop)")
            precondition(tcp.graceful == (stop == .eof))
            state?(.cancelled)
            if tcp.receiveNext != nil { tcp.deliver(payload) }
            if tcp.processed != nil { tcp.finishSend() }
            f.feed(frame(1, .close) + frame(2, .bytes, payload))
            other.deliver(payload)
            precondition(tcp.sent == payload && other.sent == payload && other.cancellations == 0)
            precondition(f.output.bytes == wire + frame(2, .bytes, payload))
            f.pipe.close()
            f.checkClosed(tcp, other)
        }
    }

    private enum Disconnect: CaseIterable {
        case streamEnd, streamError, readError, readEOF, writeError, explicit
    }

    private static func disconnects() {
        for stop in Disconnect.allCases {
            let f = Fixture()
            let login = f.attach()
            let launch = f.attach()
            let disk = f.attach(dataChannel: true)
            f.onClose = {
                precondition([login, launch, disk].allSatisfy { $0.cancellations == 1 })
            }
            let wire = f.output.bytes
            let payload = Data([1, 2])
            f.output.allow(0)
            disk.deliver(payload)
            let incoming = frame(1, .bytes, payload)
            if stop == .readError || stop == .readEOF {
                f.input.nextResult = stop == .readError ? -1 : 0
            }
            // Leave a pending send, a queued send and a truncated frame at loss.
            f.feed(incoming + incoming + frame(2, .bytes, payload).dropLast())
            switch stop {
            case .streamEnd: f.input.delegate?.stream?(f.input, handle: .endEncountered)
            case .streamError: f.output.delegate?.stream?(f.output, handle: [.errorOccurred, .hasSpaceAvailable])
            case .readError, .readEOF: break
            case .writeError:
                f.output.nextResult = -1
                f.output.allow(1)
            case .explicit: f.pipe.close()
            }
            f.checkClosed(login, launch, disk)
            f.pipe.close()
            f.pipe.start()
            let rejected = f.attach()
            precondition(!rejected.started)
            for tcp in [login, launch, disk] {
                tcp.stateUpdateHandler?(.ready)
                tcp.stateUpdateHandler?(.cancelled)
                if tcp.receiveNext != nil { tcp.deliver(payload) }
                if tcp.processed != nil { tcp.finishSend() }
            }
            f.output.allow(100)
            f.checkClosed(login, launch, disk, rejected)
            precondition(login.sent == (stop == .readError || stop == .readEOF ? Data() : payload))
            precondition(launch.sent.isEmpty && disk.sent.isEmpty && f.output.bytes == wire)
        }
    }

    static func run() {
        scheduledStreams()
        multiplex()
        concurrentWorkspaces()
        shortWrites()
        inboundBackpressure()
        limits()
        idExhaustion()
        malformedFrames()
        localStops()
        disconnects()
    }
}

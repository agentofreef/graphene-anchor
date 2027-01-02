import CoreBluetooth
import Foundation
import Network

@MainActor
final class PhoneBLEPipe {
    // Keep the sole physical channel alive across logical opens and closes.
    private let channel: CBL2CAPChannel
    private let relay: PhoneBLEStreamRelay

    init(channel: CBL2CAPChannel, closed: @escaping () -> Void) {
        self.channel = channel
        relay = PhoneBLEStreamRelay(input: channel.inputStream, output: channel.outputStream, closed: closed)
    }

    func start() { relay.start() }
    func attach(_ local: NWConnection, dataChannel: Bool) { relay.attach(local, dataChannel: dataChannel) }
    func close() { relay.close() }
    isolated deinit { relay.close() }
}

// The tests drive the same callbacks without opening a socket or a radio.
@MainActor
protocol PhoneBLELocalConnection: AnyObject {
    var stateUpdateHandler: (@Sendable (NWConnection.State) -> Void)? { get set }
    var viabilityUpdateHandler: (@Sendable (Bool) -> Void)? { get set }
    func start(queue: DispatchQueue)
    func cancel()
    func forceCancel()
    func receive(minimumIncompleteLength: Int, maximumLength: Int,
                 completion: @escaping @Sendable (Data?, NWConnection.ContentContext?, Bool, NWError?) -> Void)
    func send(content: Data?, contentContext: NWConnection.ContentContext, isComplete: Bool,
              completion: NWConnection.SendCompletion)
}

extension NWConnection: PhoneBLELocalConnection {}

// macOS can refuse a second CoC for the same peripheral. Keep the existing
// end-to-end TLS connections separate; this layer only frames opaque bytes.
// A frame starts with id:u16, kind:u8, length:u16 (big endian).
@MainActor
final class PhoneBLEStreamRelay: NSObject, @preconcurrency StreamDelegate {
    private static let maxPayload = 1024
    private static let limit = 8
    private enum Kind: UInt8 { case control = 1, data, bytes, close }
    private final class Link {
        let local: any PhoneBLELocalConnection
        let dataChannel: Bool
        var inbound: [Data] = []
        var remoteEnded = false
        init(_ local: any PhoneBLELocalConnection, _ dataChannel: Bool) {
            self.local = local
            self.dataChannel = dataChannel
        }
    }
    private struct Write {
        var bytes: Data
        let receiveAfterWrite: Int?
    }

    private let input: InputStream?
    private let output: OutputStream?
    private var closed: (() -> Void)?
    private var started = false
    private var links: [Int: Link] = [:]
    private var lastID = 0
    private var announcedID = 0
    private var incoming = Data()
    private var outgoing = [Write(bytes: Data([71, 66, 76, 49, 3]), receiveAfterWrite: nil)]
    private var writing = false
    private var reading = false

    init(input: InputStream?, output: OutputStream?, closed: @escaping () -> Void) {
        self.input = input
        self.output = output
        self.closed = closed
    }

    func start() {
        guard !started, closed != nil else { return }
        started = true
        guard let input, let output else { return close() }
        for stream: Stream in [input, output] {
            stream.delegate = self
            stream.schedule(in: .main, forMode: .common)
            if stream.streamStatus == .notOpen { stream.open() }
            guard closed != nil, !ended(stream) else { return close() }
        }
        writeToChannel()
    }

    func attach(_ local: any PhoneBLELocalConnection, dataChannel: Bool) {
        let active = links.values.filter { !$0.remoteEnded }
        guard started, closed != nil, links.count < Self.limit + 4, active.count < Self.limit, lastID < 65535,
              active.filter({ $0.dataChannel == dataChannel }).count < 6,
              outgoing.count < 2 * Self.limit else { return local.forceCancel() }
        lastID += 1
        let id = lastID
        links[id] = Link(local, dataChannel)
        local.stateUpdateHandler = { [weak self] state in
            MainActor.assumeIsolated {
                switch state {
                case .setup, .preparing, .ready: break
                default: self?.retire(id)
                }
            }
        }
        local.viabilityUpdateHandler = { [weak self] viable in
            if !viable { MainActor.assumeIsolated { self?.retire(id) } }
        }
        // Queue OPEN in allocation order, even when TCP readiness is reordered.
        local.start(queue: .main)
        enqueue(id, dataChannel ? .data : .control, receive: true)
    }

    func close() {
        guard let notify = closed else { return }
        closed = nil
        let active = links
        links.removeAll()
        outgoing.removeAll()
        incoming = Data()
        for link in active.values { link.local.forceCancel() }
        for case let stream? in [input as Stream?, output] {
            stream.delegate = nil
            stream.remove(from: .main, forMode: .common)
            stream.close()
        }
        notify()
    }

    private func retire(_ id: Int, graceful: Bool = false) {
        guard let link = links.removeValue(forKey: id) else { return }
        if graceful { link.local.cancel() }
        else { link.local.forceCancel() }
        if !link.remoteEnded { enqueue(id, .close) }
    }

    private func ended(_ stream: Stream) -> Bool {
        switch stream.streamStatus {
        case .opening, .open, .reading, .writing: return false
        default: return true
        }
    }

    func stream(_ stream: Stream, handle event: Stream.Event) {
        guard closed != nil, stream === input || stream === output else { return }
        guard event.isDisjoint(with: [.errorOccurred, .endEncountered]), !ended(stream) else { return close() }
        if stream === output && !event.isDisjoint(with: [.openCompleted, .hasSpaceAvailable]) { writeToChannel() }
        if stream === input && !event.isDisjoint(with: [.openCompleted, .hasBytesAvailable]) { readFromChannel() }
    }

    private func enqueue(_ id: Int, _ kind: Kind, bytes: Data = Data(), receive: Bool = false) {
        guard closed != nil else { return }
        var frame = Data([UInt8(id >> 8), UInt8(truncatingIfNeeded: id), kind.rawValue,
                          UInt8(bytes.count >> 8), UInt8(truncatingIfNeeded: bytes.count)])
        frame.append(bytes)
        outgoing.append(Write(bytes: frame, receiveAfterWrite: receive ? id : nil))
        writeToChannel()
    }

    // One outstanding receive or queued payload per TLS connection. Rotate
    // through the FIFO so one bulk transfer cannot monopolize the channel.
    private func writeToChannel() {
        guard closed != nil, !writing, let output, !outgoing.isEmpty else { return }
        guard !ended(output) else { return close() }
        guard output.streamStatus == .open else { return }
        writing = true
        for _ in 0..<16 {
            guard closed != nil, !outgoing.isEmpty, output.hasSpaceAvailable else { writing = false; return }
            let bytes = outgoing[0].bytes
            let count = bytes.withUnsafeBytes { buffer in
                output.write(buffer.bindMemory(to: UInt8.self).baseAddress!, maxLength: buffer.count)
            }
            guard closed != nil, count >= 0, count <= bytes.count, !ended(output) else { return close() }
            guard count > 0 else { writing = false; return }
            outgoing[0].bytes.removeFirst(count)
            if outgoing[0].bytes.isEmpty, let id = outgoing.removeFirst().receiveAfterWrite {
                // OPEN is always the first frame of an ID, in allocation order.
                announcedID = max(announcedID, id)
                receiveFromLocal(id)
            }
        }
        DispatchQueue.main.async { [weak self] in
            self?.writing = false
            self?.writeToChannel()
        }
    }

    private func receiveFromLocal(_ id: Int) {
        guard let link = links[id], !link.remoteEnded else { return }
        link.local.receive(minimumIncompleteLength: 1, maximumLength: Self.maxPayload) { [weak self] data, _, eof, error in
            MainActor.assumeIsolated {
                guard let self, let link = self.links[id], !link.remoteEnded else { return }
                if error == nil, eof, data?.isEmpty != false { return self.retire(id, graceful: true) }
                guard error == nil, let data, (1...Self.maxPayload).contains(data.count) else {
                    return self.retire(id)
                }
                self.enqueue(id, .bytes, bytes: data, receive: !eof)
                if eof { self.retire(id, graceful: true) }
            }
        }
    }

    private func readFromChannel() {
        guard closed != nil, !reading, let input else { return }
        guard !ended(input) else { return close() }
        guard input.streamStatus == .open, input.hasBytesAvailable else { return }
        reading = true
        var data = Data(count: 4096)
        let count = data.withUnsafeMutableBytes { buffer in
            input.read(buffer.bindMemory(to: UInt8.self).baseAddress!, maxLength: buffer.count)
        }
        guard closed != nil, count > 0, count <= data.count else { return close() }
        incoming.append(data.prefix(count))
        while incoming.count >= 5 {
            let i = incoming.startIndex
            let id = Int(incoming[i]) << 8 | Int(incoming[i + 1])
            let kind = Kind(rawValue: incoming[i + 2])
            let size = Int(incoming[i + 3]) << 8 | Int(incoming[i + 4])
            guard id > 0, id <= announcedID,
                  (kind == .close && size == 0) || (kind == .bytes && (1...Self.maxPayload).contains(size))
            else { return close() }
            guard incoming.count >= 5 + size else { break }
            let payload = incoming.dropFirst(5).prefix(size)
            incoming.removeFirst(5 + size)
            // Late bytes after a crossed CLOSE cannot reach a later connection.
            guard let link = links[id], !link.remoteEnded else { continue }
            if kind == .close {
                link.remoteEnded = true
                if link.inbound.isEmpty { retire(id, graceful: true) }
                else {
                    DispatchQueue.main.asyncAfter(deadline: .now() + 1) { [weak self] in
                        self?.retire(id)
                    }
                }
            } else {
                // Never block the presence stream on another local socket.
                guard link.inbound.count < 32 else { retire(id); continue }
                link.inbound.append(Data(payload))
                if link.inbound.count == 1 { sendToLocal(id) }
            }
        }
        DispatchQueue.main.async { [weak self] in
            self?.reading = false
            self?.readFromChannel()
        }
    }

    private func sendToLocal(_ id: Int) {
        guard let link = links[id], let data = link.inbound.first else { return }
        link.local.send(content: data, contentContext: .defaultMessage, isComplete: true,
                        completion: .contentProcessed { [weak self] error in
            MainActor.assumeIsolated {
                guard let self, let link = self.links[id] else { return }
                guard error == nil else { return self.retire(id) }
                link.inbound.removeFirst()
                if !link.inbound.isEmpty { self.sendToLocal(id) }
                else if link.remoteEnded { self.retire(id, graceful: true) }
            }
        })
    }
}

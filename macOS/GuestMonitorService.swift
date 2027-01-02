import Darwin
import Foundation
import Virtualization

// One fixed-size report per connection. Never wait on a guest on the VM queue.
struct GuestFrame {
    enum Result: Equatable {
        case waiting, invalid, complete(Data)
    }
    private var bytes = Data()
    mutating func poll(fd: Int32) -> Result {
        var chunk = [UInt8](repeating: 0, count: GuestSample.size + 1)
        let n = recv(fd, &chunk, chunk.count, MSG_DONTWAIT)
        if n < 0 && (errno == EAGAIN || errno == EINTR) { return .waiting }
        if n == 0 { return bytes.count == GuestSample.size ? .complete(bytes) : .invalid }
        guard n > 0, bytes.count + n <= GuestSample.size else { return .invalid }
        bytes.append(contentsOf: chunk.prefix(n))
        return .waiting
    }
}

final class GuestMonitorService: NSObject, VZVirtioSocketListenerDelegate {
    private let listener = VZVirtioSocketListener()
    private let device: VZVirtioSocketDevice
    private let queue: DispatchQueue
    private let memory: UInt64
    private let allowed: () -> Bool
    private let receive: (GuestReading) -> Void
    private var connection: VZVirtioSocketConnection?
    private var frame = GuestFrame()
    private var previous: GuestReading?
    private var nextAllowed = ContinuousClock.now

    init(device: VZVirtioSocketDevice, queue: DispatchQueue, memory: UInt64, allowed: @escaping () -> Bool,
         receive: @escaping (GuestReading) -> Void) {
        self.device = device
        self.queue = queue
        self.memory = memory
        self.allowed = allowed
        self.receive = receive
        super.init()
        listener.delegate = self
        device.setSocketListener(listener, forPort: GuestSample.port)
    }

    func stop() {
        listener.delegate = nil
        device.removeSocketListener(forPort: GuestSample.port)
        previous = nil
        closePeer()
    }

    private func closePeer() {
        connection?.close()
        connection = nil
        frame = GuestFrame()
    }

    func listener(_ listener: VZVirtioSocketListener, shouldAcceptNewConnection peer: VZVirtioSocketConnection,
                  from socketDevice: VZVirtioSocketDevice) -> Bool {
        let now = ContinuousClock.now
        guard listener === self.listener, listener.delegate != nil, socketDevice === device,
              peer.destinationPort == GuestSample.port, connection == nil, now >= nextAllowed, allowed() else { return false }
        var enabled: Int32 = 1
        let flags = fcntl(peer.fileDescriptor, F_GETFL)
        guard flags >= 0, fcntl(peer.fileDescriptor, F_SETFL, flags | O_NONBLOCK) == 0,
              setsockopt(peer.fileDescriptor, SOL_SOCKET, SO_NOSIGPIPE, &enabled,
                         socklen_t(MemoryLayout<Int32>.size)) == 0 else { return false }
        connection = peer
        nextAllowed = now + .milliseconds(500)
        queue.async { [weak self] in self?.read(peer, deadline: now + .milliseconds(500)) }
        return true
    }

    private func read(_ peer: VZVirtioSocketConnection, deadline: ContinuousClock.Instant) {
        guard peer === connection else { return }
        guard .now < deadline, allowed() else { return closePeer() }
        switch frame.poll(fd: peer.fileDescriptor) {
        case .waiting:
            queue.asyncAfter(deadline: .now() + .milliseconds(15)) { [weak self] in
                self?.read(peer, deadline: deadline)
            }
        case .invalid:
            closePeer()
        case .complete(let data):
            defer { closePeer() }
            guard let sample = GuestSample.parse(data, expectedMemory: memory), allowed() else { return }
            let reading = GuestReading(sample, at: .now, previous: previous)
            previous = reading
            receive(reading)
            var ack = GuestSample.ack
            _ = send(peer.fileDescriptor, &ack, 1, MSG_DONTWAIT)
        }
    }
}

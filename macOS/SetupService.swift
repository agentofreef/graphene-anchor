import Darwin
import Foundation
import Virtualization

// VM queue only. The guest gets a fixed set of choices, never a command or a
// file. Don't read anything from the peer or wait for it on the watchdog queue.
final class SetupService: NSObject, VZVirtioSocketListenerDelegate {
    private let listener = VZVirtioSocketListener()
    private let device: VZVirtioSocketDevice
    private let queue: DispatchQueue
    private let packet: Data
    private let allowed: () -> Bool
    private var connection: VZVirtioSocketConnection?

    init(device: VZVirtioSocketDevice, queue: DispatchQueue, offer: SetupOffer, allowed: @escaping () -> Bool) {
        self.device = device
        self.queue = queue
        self.packet = offer.packet
        self.allowed = allowed
        super.init()
        listener.delegate = self
        device.setSocketListener(listener, forPort: SetupOffer.port)
    }

    func stop() {
        listener.delegate = nil
        device.removeSocketListener(forPort: SetupOffer.port)
        connection?.close()
        connection = nil
    }

    func listener(_ listener: VZVirtioSocketListener, shouldAcceptNewConnection peer: VZVirtioSocketConnection,
                  from socketDevice: VZVirtioSocketDevice) -> Bool {
        guard listener === self.listener, listener.delegate != nil, socketDevice === device,
              peer.destinationPort == SetupOffer.port, connection == nil, allowed() else { return false }
        connection = peer
        queue.async { [weak self] in
            guard let self, self.connection === peer else { return }
            defer { peer.close(); self.connection = nil }
            var enabled: Int32 = 1
            let fd = peer.fileDescriptor
            guard fd >= 0, setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size)) == 0,
                  self.allowed() else { return }
            // A short write closes the channel. The guest rejects partial packets.
            _ = self.packet.withUnsafeBytes { send(fd, $0.baseAddress, $0.count, MSG_DONTWAIT) }
        }
        return true
    }
}

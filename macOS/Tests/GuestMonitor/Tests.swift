import Darwin
import Foundation

struct GuestSampler {
    var reading: GuestSample?
    var failed = false
    mutating func sample() throws -> GuestSample? {
        if failed { throw POSIXError(.EIO) }
        return reading
    }
}

private let sample = GuestSample(cpuPermille: 123, usedBytes: 1, totalBytes: 2,
                                 receivedBytes: nil, sentBytes: nil)

enum GuestSocket {
    enum Response { case valid, wrong, missing, extra, silent, stalledConnect, stalledWrite }
    static var response = Response.valid
    static var connections = 0

    static func withHost<T>(port: UInt32, check: () throws -> Void, body: (Int32) throws -> T) throws -> T {
        precondition(port == GuestSample.port)
        try check()
        connections += 1
        if response == .stalledConnect {
            while true {
                usleep(10_000)
                try check()
            }
        }

        var pair: [Int32] = [-1, -1]
        precondition(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0)
        let client = pair[0], host = pair[1]
        defer { close(client) }
        if response == .silent || response == .stalledWrite {
            defer { close(host) }
            if response == .stalledWrite {
                // Fill without blocking, then hand off a blocking fd like withHost.
                let flags = fcntl(client, F_GETFL)
                precondition(flags >= 0 && fcntl(client, F_SETFL, flags | O_NONBLOCK) == 0)
                let padding = [UInt8](repeating: 0, count: 4096)
                while send(client, padding, padding.count, MSG_DONTWAIT) > 0 {}
                precondition(errno == EAGAIN)
                precondition(fcntl(client, F_SETFL, flags) == 0)
            }
            return try body(client)
        }
        let done = DispatchSemaphore(value: 0)
        DispatchQueue.global().async { [response] in
            defer { close(host); done.signal() }
            var packet = Data()
            var chunk = [UInt8](repeating: 0, count: 7)
            while true {
                let n = read(host, &chunk, chunk.count)
                if n == 0 { break }
                precondition(n > 0)
                packet.append(contentsOf: chunk.prefix(n))
            }
            // A reply is only possible after the client half-closes its write side.
            precondition(packet == sample.packet && packet.count == 40)
            var byte: UInt8 = response == .wrong ? 0 : 1
            if response == .missing { return }
            precondition(write(host, &byte, 1) == 1)
            if response == .extra {
                usleep(20_000)
                precondition(write(host, &byte, 1) == 1)
            }
        }
        defer { precondition(done.wait(timeout: .now() + 2) == .success) }
        return try body(client)
    }
}

@main enum Tests {
    static func main() {
        alarm(10)
        var sampler = GuestSampler()
        func update() -> MonitorStatus { MonitorClient.update(using: &sampler) }
        precondition(update() == .waiting)
        sampler.failed = true
        precondition(update() == .unavailable && GuestSocket.connections == 0)
        sampler = GuestSampler(reading: sample)
        precondition(update() == .connected)
        for response in [GuestSocket.Response.wrong, .missing, .extra] {
            GuestSocket.response = response
            precondition(update() == .disconnected)
        }
        for stall in [GuestSocket.Response.stalledConnect, .stalledWrite, .silent] {
            GuestSocket.response = stall
            let start = ContinuousClock.now
            precondition(update() == .disconnected)
            let elapsed = ContinuousClock.now - start
            precondition(elapsed >= .milliseconds(800) && elapsed < .seconds(2))
        }
        GuestSocket.response = .valid
        precondition(update() == .connected && GuestSocket.connections == 8)
        print("PASS sampling states, packet, half-close, exact ACK, connect/write/read deadlines and reconnect")
    }
}

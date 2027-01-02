import Darwin
import Foundation

@main enum Tests {
    static func main() {
        let size: UInt64 = 8 << 30
        func sample(_ rx: UInt64?, _ tx: UInt64?) -> GuestSample {
            GuestSample(cpuPermille: 500, usedBytes: size / 2, totalBytes: size,
                        receivedBytes: rx, sentBytes: tx)
        }
        let baseline = sample(100, 400)
        let bytes = baseline.packet
        precondition(bytes.count == 40)
        for valid in [baseline, sample(nil, nil), sample(.max, .max)] {
            precondition(GuestSample.parse(valid.packet, expectedMemory: size) == valid)
        }
        for i in 0..<bytes.count {
            precondition(GuestSample.parse(bytes.prefix(i), expectedMemory: size) == nil)
        }
        for index in [0, 4, 6, 7, 8, 16] {
            var bad = bytes
            bad[index] = 255
            precondition(GuestSample.parse(bad, expectedMemory: size) == nil)
        }
        precondition(GuestSample.parse(bytes + Data([0]), expectedMemory: size) == nil)
        let start = ContinuousClock.now
        let first = GuestReading(baseline, at: start, previous: nil)
        precondition(first.up == nil && first.down == nil)
        let later = GuestReading(sample(400, 4400), at: start + .seconds(2), previous: first)
        precondition(later.down == 150 && later.up == 2000)
        precondition(!first.isCurrent(at: start + .seconds(3)))
        for next in [sample(0, 430), sample(110, 1), sample(nil, nil)] {
            let value = GuestReading(next, at: start + .seconds(1), previous: first)
            precondition(value.down == nil && value.up == nil)
        }
        for t in [start, start - .seconds(1), start + .seconds(4)] {
            let value = GuestReading(sample(500, 500), at: t, previous: first)
            precondition(value.down == nil && value.up == nil)
        }
        var pair = [Int32](repeating: -1, count: 2)
        precondition(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0)
        defer { pair.forEach { close($0) } }
        var frame = GuestFrame()
        precondition(frame.poll(fd: pair[0]) == .waiting)
        for i in 0..<bytes.count {
            var byte = bytes[i]
            precondition(write(pair[1], &byte, 1) == 1)
            precondition(frame.poll(fd: pair[0]) == .waiting)
        }
        precondition(shutdown(pair[1], SHUT_WR) == 0)
        precondition(frame.poll(fd: pair[0]) == .complete(bytes))
        print("PASS bounded frame, CPU and memory validation, rates, reconnect, offline and expiry")
    }
}

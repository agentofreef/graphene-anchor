import Foundation

// Untrusted guest observations. No strings, paths, addresses, process lists or
// timestamps. Only the host's monotonic clock is used for rates and expiry.
struct GuestSample: Sendable, Equatable {
    static let port: UInt32 = 53933
    static let ack: UInt8 = 1
    static let size = 40

    let cpuPermille: UInt16
    let usedBytes: UInt64
    let totalBytes: UInt64
    let receivedBytes: UInt64?
    let sentBytes: UInt64?

    var packet: Data {
        var bytes = Data("GAM1".utf8)
        bytes.append(UInt8(cpuPermille >> 8))
        bytes.append(UInt8(truncatingIfNeeded: cpuPermille))
        bytes.append(receivedBytes == nil ? 0 : 1)
        bytes.append(0)
        for value in [usedBytes, totalBytes, receivedBytes ?? 0, sentBytes ?? 0] {
            withUnsafeBytes(of: value.bigEndian) { bytes.append(contentsOf: $0) }
        }
        return bytes
    }

    static func parse(_ bytes: Data, expectedMemory: UInt64) -> Self? {
        guard bytes.count == size, bytes.starts(with: "GAM1".utf8) else { return nil }
        let data = [UInt8](bytes)
        let cpu = UInt16(data[4]) << 8 | UInt16(data[5])
        func word(_ offset: Int) -> UInt64 {
            data[offset..<(offset + 8)].reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
        }
        let used = word(8), total = word(16), rx = word(24), tx = word(32)
        guard cpu <= 1000, data[6] <= 1, data[7] == 0, total > 0,
              total == expectedMemory, used <= total,
              data[6] == 1 || (rx == 0 && tx == 0) else { return nil }
        return Self(cpuPermille: cpu, usedBytes: used, totalBytes: total,
                    receivedBytes: data[6] == 1 ? rx : nil, sentBytes: data[6] == 1 ? tx : nil)
    }
}

struct GuestReading: Equatable, Sendable {
    let sample: GuestSample
    let at: ContinuousClock.Instant
    let down: Double?
    let up: Double?

    init(_ sample: GuestSample, at now: ContinuousClock.Instant, previous: Self?) {
        self.sample = sample
        at = now
        guard let previous, previous.at < now, previous.isCurrent(at: now),
              let rx = sample.receivedBytes, let tx = sample.sentBytes,
              let lastRx = previous.sample.receivedBytes, let lastTx = previous.sample.sentBytes,
              rx >= lastRx, tx >= lastTx else {
            down = nil
            up = nil
            return
        }
        let elapsed = (now - previous.at) / .seconds(1)
        down = Double(rx - lastRx) / elapsed
        up = Double(tx - lastTx) / elapsed
    }

    func isCurrent(at now: ContinuousClock.Instant) -> Bool { now >= at && now < at + .seconds(3) }
}

enum MonitorFormat {
    static func bytes(_ bytes: Double) -> String {
        let units = ["B", "KB", "MB", "GB", "TB", "PB", "EB"]
        var value = bytes
        var index = 0
        while value >= 999.5 && index < units.count - 1 { value /= 1000; index += 1 }
        return String(format: value < 10 && index > 0 ? "%.1f %@" : "%.0f %@", value, units[index])
    }

    static func total(_ count: UInt64?) -> String { count.map { bytes(Double($0)) } ?? "—" }
    static func cpu(_ sample: GuestSample?) -> String {
        sample.map { String(format: "%.1f%%", Double($0.cpuPermille) / 10) } ?? "—"
    }
    static func gib(_ count: UInt64) -> String { String(format: "%.1f GiB", Double(count) / 1_073_741_824) }
    static func memory(_ sample: GuestSample?) -> String { sample.map { gib($0.usedBytes) } ?? "—" }
}

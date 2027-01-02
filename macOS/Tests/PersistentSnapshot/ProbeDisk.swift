import Foundation

// No backing file. The guest probes 64 MiB before saving and 128 MiB
// after resuming. Require a matching read on this worker's own bridge.
final class ProbeDisk: BlockStorage, BlockDelivery {
    private let lock = NSLock()
    private var failed = false
    private var observed = Set<Int>()

    func delivery() throws -> BlockDelivery { self }
    func deliver(_ operation: () -> Int) throws -> Int { operation() }
    func flush() throws {}
    func write(offset: UInt64, data: Data) throws {
        fail()
        throw LabError("read-only probe")
    }

    func read(offset: UInt64, length: Int) throws -> Data {
        var bytes = Data(count: length)
        let request = Int(offset)..<(Int(offset) + length)
        for round in 1...2 {
            let start = round << 26
            let overlap = request.clamped(to: start..<(start + 4096))
            if overlap.isEmpty { continue }
            let index = overlap.lowerBound - request.lowerBound
            bytes.replaceSubrange(index..<(index + overlap.count),
                                  with: repeatElement(UInt8(0x40 + round), count: overlap.count))
            _ = lock.withLock { observed.insert(round) }
        }
        return bytes
    }

    func fail() { lock.withLock { failed = true } }

    func verify(round: Int) throws {
        guard lock.withLock({ !failed && observed.contains(round) }) else {
            throw LabError("missing NBD read or bridge failure")
        }
    }
}

import Foundation
import Network

// Run with PhoneBluetooth.swift and PhoneBLEPipe.swift, or use -D RADIO_TEST_STUB
// to check the scheduler in isolation. No manager, listener or pipe is started.
#if RADIO_TEST_STUB
import CoreBluetooth

@MainActor final class PhoneBLEPipe {
    init(channel: CBL2CAPChannel, closed: @escaping () -> Void) {
        fatalError("Unexpected pipe in radio tests")
    }
    func start() { fatalError() }
    func attach(_ local: NWConnection, dataChannel: Bool) { fatalError() }
    func close() { fatalError() }
}
#endif

@main struct RadioTests {
    @MainActor static func main() {
        matching()
        deadlines()
        candidates()
        loopback()
        channelOrder()
        firstControl()
        lifecycle()
        #if !RADIO_TEST_STUB
        PipeTests.run()
        #endif
        print("Bluetooth matching, expiry, loopback isolation and channel scheduling passed.")
    }

    static func matching() {
        let material = Data(0..<97)
        let ticket = Data(0..<32)
        let known = BluetoothLookup(material: material, ticket: nil)!
        let pairing = BluetoothLookup(material: nil, ticket: ticket)!
        precondition(BluetoothLookup(material: nil, ticket: nil) == nil)
        precondition(BluetoothLookup(material: material, ticket: ticket) == nil)
        precondition(BluetoothLookup(material: material.dropLast(), ticket: nil) == nil)
        precondition(BluetoothLookup(material: nil, ticket: ticket + Data([0])) == nil)

        // Independent SHA-256 vectors for nonce 00..0f and each input above.
        let phoneHash = Data(base64Encoded: "BIcE3qvnQm+2LPuPGtK0gxnOLdFWFxIUgZ/zkG3qfYY=")!
        let ticketHash = Data(base64Encoded: "leZs5Ai8tFE04I0VnFHh9PNDLLpCBCKONHPlZIu0QI4=")!
        let encrypted = Data(0..<129)
        let base = Data("GBL1".utf8) + Data([0, 128]) + Data(0..<16) + phoneHash
        let full = base + ticketHash + encrypted
        precondition(base.count == 54 && full.count == 215)
        precondition(known.match(base) == .matched(128, nil))
        precondition(known.match(full) == .matched(128, nil))
        precondition(pairing.match(base) == .waitForReceipt)
        precondition(pairing.match(full) == .matched(128, encrypted))
        precondition(pairing.match((Data([1]) + full).dropFirst()) == .matched(128, encrypted))

        var changed = full
        changed[5] = 255
        precondition(pairing.match(changed) == .matched(255, encrypted))
        changed[54] ^= 1
        precondition(pairing.match(changed) == .waitForReceipt)
        precondition(known.match(changed) == .matched(255, nil))
        changed[22] ^= 1
        precondition(known.match(changed) == .reject)
        changed = full
        changed[6] ^= 1
        precondition(known.match(changed) == .reject && pairing.match(changed) == .waitForReceipt)

        for (index, value) in [(0, 0), (3, 50), (4, 1), (5, 0), (5, 1), (5, 127)] {
            var invalid = full
            invalid[index] = UInt8(value)
            precondition(known.match(invalid) == .reject && pairing.match(invalid) == .reject)
        }
        for length in 0...216 where length != 54 && length != 215 {
            let invalid = (full + Data([0])).prefix(length)
            precondition(known.match(invalid) == .reject && pairing.match(invalid) == .reject)
        }
    }

    static func deadlines() {
        let now = ContinuousClock.now
        let expiry = UInt64(1_000_000)
        let bytes = withUnsafeBytes(of: expiry.bigEndian) { Data($0) } + Data(1...24)
        let lookup = BluetoothLookup(material: nil, ticket: bytes)!
        precondition(lookup.deadline(now: now, milliseconds: expiry - 62_000) == now + .seconds(60))
        precondition(lookup.deadline(now: now, milliseconds: expiry - 17) == now + .milliseconds(17))
        precondition(lookup.deadline(now: now, milliseconds: expiry) == nil)
        precondition(lookup.deadline(now: now, milliseconds: expiry + 1) == nil)
        precondition(lookup.deadline(now: now, milliseconds: expiry - 65_001) == nil)
        let empty = withUnsafeBytes(of: expiry.bigEndian) { Data($0) } + Data(count: 24)
        let invalid = BluetoothLookup(material: nil, ticket: empty)!
        precondition(invalid.deadline(now: now, milliseconds: expiry - 60_000) == nil)
    }

    static func candidates() {
        var queue = BluetoothCandidates<Int>()
        let first = UUID()
        queue.add(0, id: first)
        queue.add(-1, id: first)
        for id in 1...30 { queue.add(id, id: UUID()) }
        for active in 0..<4 { precondition(queue.next(active: active) == active) }
        precondition(queue.next(active: 4) == nil)
        for id in 4..<24 { precondition(queue.next(active: 3) == id) }
        queue.add(-1, id: first)
        precondition(queue.next(active: 0) == nil)
    }

    static func loopback() {
        let parameters = BluetoothLoopback.parameters()
        precondition(parameters.requiredLocalEndpoint == .hostPort(host: .ipv4(.loopback), port: .any))
        precondition(parameters.requiredInterfaceType == .loopback && parameters.acceptLocalOnly)
        precondition(!parameters.allowLocalEndpointReuse)
        precondition(BluetoothLoopback.accepts(.hostPort(host: .ipv4(.loopback), port: 1234)))
        for host: NWEndpoint.Host in ["127.0.0.2", "10.0.0.1", "0.0.0.0", "localhost", .ipv6(.loopback)] {
            precondition(!BluetoothLoopback.accepts(.hostPort(host: host, port: 1234)))
        }
        precondition(BluetoothLoopback.validPorts(50000, 50001))
        for invalid: UInt16 in [0, 1023, 39443, 39444, 50000] {
            precondition(!BluetoothLoopback.validPorts(50000, invalid))
            precondition(!BluetoothLoopback.validPorts(invalid, 50000))
        }
    }

    static func channelOrder() {
        var queue = BluetoothOpenQueue<Int>()
        let now = ContinuousClock.now
        precondition(queue.didOpen(at: now) == nil)
        precondition(queue.enqueue(1, dataChannel: false, active: 1, now: now))
        let first = queue.beginOpening()!
        precondition(first == now + .seconds(4))
        precondition(queue.enqueue(2, dataChannel: true, active: 1, now: now + .milliseconds(1)))
        precondition(queue.enqueue(3, dataChannel: false, active: 1, now: now + .milliseconds(2)))
        precondition(queue.beginOpening() == nil)
        let control = queue.didOpen(at: now)!
        precondition(control.local == 1 && !control.dataChannel)
        precondition(queue.didOpen(at: now) == nil)
        precondition(queue.beginOpening() == first + .milliseconds(1))
        let data = queue.didOpen(at: first)!
        precondition(data.local == 2 && data.dataChannel)
        precondition(!queue.enqueue(4, dataChannel: false, active: BluetoothOpenQueue<Int>.limit - 1, now: now))
        let last = queue.beginOpening()!
        precondition(queue.didOpen(at: last) == nil)
        precondition(queue.beginOpening() == nil)
        precondition(queue.drain().map(\.local) == [3])
        precondition(queue.didOpen(at: last) == nil && queue.drain().isEmpty)
        for id in 0..<BluetoothOpenQueue<Int>.limit {
            precondition(queue.enqueue(id, dataChannel: true, active: 0, now: now))
        }
        precondition(!queue.enqueue(-1, dataChannel: false, active: 0, now: now))
        precondition(queue.drain().count == BluetoothOpenQueue<Int>.limit)
    }

    static func firstControl() {
        let now = ContinuousClock.now
        var queue = BluetoothOpenQueue<Int>()
        precondition(queue.enqueue(1, dataChannel: false, active: 0, now: now))
        precondition(queue.beginOpening() == now + .seconds(25))
        precondition(queue.enqueue(2, dataChannel: true, active: 0, now: now + .seconds(1)))
        precondition(queue.enqueue(3, dataChannel: false, active: 0, now: now + .seconds(2)))
        precondition(queue.nextDeadline == now + .seconds(5))
        precondition(queue.expireWaiting(at: now + .seconds(5)).map(\.local) == [2])
        precondition(queue.nextDeadline == now + .seconds(6))
        precondition(queue.expireWaiting(at: now + .seconds(6)).map(\.local) == [3])
        precondition(queue.nextDeadline == now + .seconds(25))
        precondition(queue.didOpen(at: now + .seconds(24))?.local == 1)
        precondition(queue.enqueue(4, dataChannel: false, active: 0, now: now + .seconds(26)))
        precondition(queue.beginOpening() == now + .seconds(30))
        precondition(queue.didOpen(at: now + .seconds(30)) == nil)
        precondition(queue.drain().map(\.local) == [4])

        var dataFirst = BluetoothOpenQueue<Int>()
        precondition(dataFirst.enqueue(5, dataChannel: true, active: 0, now: now))
        precondition(dataFirst.beginOpening() == now + .seconds(4))
        precondition(dataFirst.didOpen(at: now)?.local == 5)
        precondition(dataFirst.enqueue(6, dataChannel: false, active: 0, now: now))
        precondition(dataFirst.beginOpening() == now + .seconds(4))
    }

    @MainActor static func lifecycle() {
        let radio = PhoneBluetooth.shared
        var failures = 0
        radio.onDisconnect = { fatalError("No peer has been delivered") }
        let rejected: (Result<BluetoothPeer, Error>) -> Void = { result in
            guard case .failure(let error) = result, !error.localizedDescription.isEmpty else { fatalError() }
            failures += 1
        }
        radio.prepare(material: nil, ticket: nil, completion: rejected)
        radio.prepare(material: Data(count: 97), ticket: Data(count: 32), completion: rejected)
        radio.prepare(material: nil, ticket: Data(count: 32), completion: rejected)
        radio.stop()
        radio.stop()
        precondition(failures == 3 && !radio.isRequestingPermission)
        radio.onDisconnect = nil
    }
}

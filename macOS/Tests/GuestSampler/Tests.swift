import Darwin

// Synthetic by default. The optional Darwin check never calls sample() or prints counters.
@main
enum Tests {
    typealias Reading = GuestSampler.Reading
    typealias Network = GuestSampler.Network
    static let second: UInt64 = 1_000_000_000

    static func main() {
        precondition(GuestSampler.isGuestModel("VirtualMac2,1"))
        for model in ["", "Mac99,1", "xVirtualMac1,1", "virtualmac"] {
            precondition(!GuestSampler.isGuestModel(model))
        }
        memory()
        cpu()
        interruptions()
        routeMessages()
        interfaces()
        network()
        rates()
        print("PASS — simulated guest model, memory, CPU, sleep and Ethernet counters")
        if CommandLine.arguments.dropFirst().first == "--check-api" {
            guard Network.read() != nil else { fatalError("No eligible Darwin Ethernet counters") }
            print("PASS — NET_RT_IFLIST2 Ethernet counters available")
        }
    }

    static func memory() {
        precondition(MemoryLayout<vm_statistics64_data_t>.offset(of: \.internal_page_count) != nil)
        var vm = vm_statistics64_data_t()
        vm.internal_page_count = 100
        vm.purgeable_count = 20
        vm.wire_count = 10
        vm.compressor_page_count = 5
        vm.total_uncompressed_pages_in_compressor = 200
        vm.external_page_count = 400
        func used() -> UInt64 { GuestSampler.usedBytes(vm, pageSize: 16384, total: 1 << 33) }
        precondition(used() == 95 * 16384)
        vm.purgeable_count = 101
        precondition(used() == 15 * 16384)
        vm.wire_count = .max
        vm.compressor_page_count = .max
        precondition(used() == 1 << 33)
    }

    static func cpu() {
        var sampler = GuestSampler()
        let base = Reading(continuous: 0, uptime: 0, ticks: (10, 20, 30, 40), network: nil)
        precondition(sampler.record(base, used: 1, total: 2) == nil)
        // 400 ticks across cores, of which 50 user + 30 system + 20 nice.
        let next = Reading(continuous: second, uptime: second, ticks: (60, 50, 330, 60), network: nil)
        let value = sampler.record(next, used: 4, total: 9)!
        precondition(value.cpuPermille == 250 && value.usedBytes == 4 && value.totalBytes == 9)
        precondition(value.receivedBytes == nil && value.sentBytes == nil)
        let idle = Reading(continuous: 2 * second, uptime: 2 * second, ticks: (60, 50, 430, 60), network: nil)
        precondition(sampler.record(idle, used: 1, total: 2)?.cpuPermille == 0)
        let busy = Reading(continuous: 3 * second, uptime: 3 * second, ticks: (160, 50, 430, 60), network: nil)
        precondition(sampler.record(busy, used: 1, total: 2)?.cpuPermille == 1000)
    }

    static func header(_ index: UInt16, _ rx: UInt64, _ tx: UInt64,
                       flags: Int32 = IFF_UP | IFF_RUNNING, changed: Int32 = 0) -> if_msghdr2 {
        var h = if_msghdr2()
        h.ifm_msglen = UInt16(MemoryLayout<if_msghdr2>.size)
        h.ifm_version = UInt8(RTM_VERSION)
        h.ifm_type = UInt8(RTM_IFINFO2)
        h.ifm_index = index
        h.ifm_flags = flags
        h.ifm_data.ifi_type = UInt8(IFT_ETHER)
        h.ifm_data.ifi_lastchange.tv_sec = changed
        h.ifm_data.ifi_ibytes = rx
        h.ifm_data.ifi_obytes = tx
        return h
    }

    static func link(_ rx: UInt64, _ tx: UInt64, index: UInt16 = 1, changed: Int32 = 0) -> Network? {
        Network.select([header(index, rx, tx, changed: changed)], primary: [],
                       nameOf: { _ in "en1" }, active: { _ in nil })
    }

    static func routeMessages() {
        func parse(_ bytes: [UInt8]) -> [if_msghdr2]? {
            bytes.withUnsafeBytes { Network.headers(in: $0) }
        }
        var h = header(2, 1 << 40, .max)
        h.ifm_msglen += 4
        let record = withUnsafeBytes(of: h) { Array($0) } + [0, 0, 0, 0]
        let other: [UInt8] = [5, 0, UInt8(RTM_VERSION), UInt8(RTM_NEWADDR), 0]
        let parsed = parse(other + record + other + record)!
        precondition(parsed.count == 2 && parsed[0].ifm_index == 2)
        precondition(parsed[0].ifm_data.ifi_ibytes == 1 << 40 && parsed[1].ifm_data.ifi_obytes == .max)
        precondition(parse([0, 0, 0, 0]) == nil)
        precondition(parse([4, 0, UInt8(RTM_VERSION), UInt8(RTM_IFINFO2)]) == nil)
        precondition(parse(Array(record.dropLast())) == nil)
        precondition(parse(record + [1, 2, 3]) == nil)
        var wrongVersion = record
        wrongVersion[2] = 0
        precondition(parse(wrongVersion) == nil)
    }

    static func interfaces() {
        let first = header(1, 10, 20), second = header(2, 1 << 35, 1 << 36)
        let names: [UInt32: String] = [1: "en0", 2: "en1", 3: "utun0", 4: "bridge0", 5: "lo0"]
        func pick(_ headers: [if_msghdr2], primary: [String] = [], links: [String: Bool] = [:]) -> Network? {
            Network.select(headers, primary: primary, nameOf: { names[$0] }, active: { links[$0] })
        }
        let virtual = [header(3, 100, 200), header(4, 300, 400), header(5, 500, 600)]
        precondition(pick(virtual) == nil)
        let all = virtual + [second, first]
        let selected = pick(all, primary: ["en1"], links: ["en0": true])
        precondition(selected?.received == 1 << 35 && selected?.sent == 1 << 36)
        precondition(pick(all, primary: ["utun0", "en1"])?.index == 2)
        precondition(pick(all, primary: ["utun0"], links: ["en1": true])?.index == 2)
        precondition(pick([header(1, 0, 0), second], primary: ["utun0"])?.index == 2)
        precondition(pick(all, primary: ["en0"], links: ["en0": false])?.index == 2)
        precondition(pick(all)?.index == 1 && pick([first, second])?.index == 1)
        precondition(pick([second], links: ["en1": false]) == nil)
        precondition(pick([header(1, 0, 0)])?.received == 0)
        for flags in [IFF_UP, IFF_RUNNING, IFF_UP | IFF_RUNNING | IFF_LOOPBACK,
                      IFF_UP | IFF_RUNNING | IFF_POINTOPOINT] {
            precondition(pick([header(1, 1, 2, flags: flags)], links: ["en0": true]) == nil)
        }
        var nonEthernet = first
        nonEthernet.ifm_data.ifi_type = 0
        precondition(pick([nonEthernet]) == nil)
        precondition(pick([header(6, 1, 2)]) == nil)
        precondition(link(1, 2, index: 0) == nil)
        for name in ["en", "en01", "en1x", "en-1", "en+1", "en0.1", "vmenet0", "awdl0", "en12"] {
            let value = Network.select([first], primary: [name], nameOf: { _ in name }, active: { _ in true })
            precondition((value != nil) == (name == "en12"))
        }
    }

    static func interruptions() {
        let start = Reading(continuous: second, uptime: second, ticks: (.max, 0, 0, 0), network: link(1, 2))
        for (elapsed, awake, user, idle) in [
            (second, second, UInt32(0), UInt32(1)), // wrap
            (second, second, .max, 0),              // no ticks
            (second, second / 2, .max, 1),          // sleep
            (5 * second, 5 * second, .max, 1),      // missed calls
            (0, 0, .max, 1)
        ] {
            var sampler = GuestSampler()
            _ = sampler.record(start, used: 1, total: 2)
            let bad = Reading(continuous: second + elapsed, uptime: second + awake,
                              ticks: (user, 0, idle, 0), network: link(100, 200))
            precondition(sampler.record(bad, used: 1, total: 2) == nil)
            let next = Reading(continuous: bad.continuous + second, uptime: bad.uptime + second,
                               ticks: (user, 50, idle + 50, 0), network: link(300, 400))
            let value = sampler.record(next, used: 1, total: 2)!
            precondition(value.cpuPermille == 500 && value.receivedBytes == nil && value.sentBytes == nil)
        }
    }

    static func network() {
        var sampler = GuestSampler()
        var n: UInt32 = 0
        func step(_ network: Network?, _ rx: UInt64? = nil, _ tx: UInt64? = nil) {
            n += 1
            let time = UInt64(n) * second
            let input = Reading(continuous: time, uptime: time, ticks: (n, 0, n, 0), network: network)
            let value = sampler.record(input, used: 1, total: 2)
            precondition(value?.receivedBytes == rx && value?.sentBytes == tx)
            if n > 1 { precondition(value?.cpuPermille == 500) }
        }
        step(link(.max - 1, .max - 1))
        step(link(.max, .max), .max, .max)
        step(link(0, .max))
        step(link(1, 0))
        step(link(2, 3), 2, 3)
        step(link(4, 5, index: 2))
        step(link(5, 6, index: 2), 5, 6)
        step(link(6, 7, index: 2, changed: 1))
        step(nil)
        step(link(0, 0), 0, 0)
        step(nil)
        step(link(1 << 35, 1 << 36), 1 << 35, 1 << 36)
    }

    static func rates() {
        var sampler = GuestSampler()
        var previous: GuestReading?
        let start = ContinuousClock.now
        func step(_ n: UInt32, _ bytes: UInt64, _ delta: Double?) {
            let time = UInt64(n) * second
            // Short sleep between 3 and 4, inside the receiver's freshness window.
            let uptime = n < 4 ? time : time - second / 2
            let input = Reading(continuous: time, uptime: uptime, ticks: (n, n, n, 0),
                                network: link(bytes, bytes * 2))
            guard let sample = sampler.record(input, used: 1, total: 2) else {
                precondition(n == 1 || n == 4)
                return
            }
            let now = start.advanced(by: .seconds(Int(n)))
            let packet = sample.packet
            precondition(packet.count == 40 && packet.starts(with: "GAM1".utf8))
            let decoded = GuestSample.parse(packet, expectedMemory: 2)!
            precondition(decoded == sample)
            let reading = GuestReading(decoded, at: now, previous: previous)
            precondition(reading.down == delta && reading.up == delta.map { $0 * 2 })
            previous = reading
        }
        step(1, 10, nil)
        step(2, 20, nil)
        step(3, 30, 10)
        step(4, 10000, nil)
        step(5, 11000, nil)
        step(6, 12000, nil)
        step(7, 12050, 50)
        step(8, 0, nil)
        step(9, 5, nil)
        step(10, 12, 7)
    }
}

import Darwin
import Foundation
import SystemConfiguration

/// Keep one instance on the serial, one-second guest sampling loop.
struct GuestSampler {
    private enum Failure: Error { case notGuest, statistics }

    private var previous: Reading?
    private var interruptNetwork = false

    mutating func sample() throws -> GuestSample? {
        do {
            try Self.requireGuest()
            let host = mach_host_self()
            defer { mach_port_deallocate(mach_task_self_, host) }
            var pageSize: vm_size_t = 0
            guard host_page_size(host, &pageSize) == KERN_SUCCESS, pageSize > 0 else {
                throw Failure.statistics
            }
            let total = ProcessInfo.processInfo.physicalMemory
            guard total > 0 else { throw Failure.statistics }
            let vm = try Self.memory(host)
            let network = Network.read()
            let ticks = try Self.cpu(host)
            let current = Reading(continuous: clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW),
                                  uptime: clock_gettime_nsec_np(CLOCK_UPTIME_RAW),
                                  ticks: ticks, network: network)
            return record(current, used: Self.usedBytes(vm, pageSize: UInt64(pageSize), total: total),
                          total: total)
        } catch {
            previous = nil
            interruptNetwork = true
            throw error
        }
    }

    private static func requireGuest() throws {
        var model = [CChar](repeating: 0, count: 256)
        var size = model.count
        guard sysctlbyname("hw.model", &model, &size, nil, 0) == 0,
              size > 1, size <= model.count, model[size - 1] == 0,
              isGuestModel(String(cString: model)) else { throw Failure.notGuest }
    }

    static func isGuestModel(_ model: String) -> Bool {
        model.hasPrefix("VirtualMac")
    }

    // mach/host_info.h and mach/machine.h: aggregate ticks in CPU_STATE order.
    typealias Ticks = (user: UInt32, system: UInt32, idle: UInt32, nice: UInt32)

    private static func cpu(_ host: host_t) throws -> Ticks {
        var info = host_cpu_load_info_data_t()
        let words = MemoryLayout.size(ofValue: info) / MemoryLayout<integer_t>.size
        var count = mach_msg_type_number_t(words)
        let result = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: words) {
                host_statistics(host, HOST_CPU_LOAD_INFO, $0, &count)
            }
        }
        guard result == KERN_SUCCESS, count == words else { throw Failure.statistics }
        return info.cpu_ticks
    }

    private static func memory(_ host: host_t) throws -> vm_statistics64_data_t {
        var info = vm_statistics64_data_t()
        let words = MemoryLayout.size(ofValue: info) / MemoryLayout<integer_t>.size
        var count = mach_msg_type_number_t(words)
        let result = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: words) {
                host_statistics64(host, HOST_VM_INFO64, $0, &count)
            }
        }
        // Older kernels can return a shorter revision than the build SDK.
        guard result == KERN_SUCCESS,
              let offset = MemoryLayout<vm_statistics64_data_t>.offset(of: \.internal_page_count),
              Int(count) * MemoryLayout<integer_t>.size >= offset + MemoryLayout<natural_t>.size
        else { throw Failure.statistics }
        return info
    }

    // Approximate resident use: non-purgeable anonymous pages + wired pages
    // + physical compressor storage. Exclude file cache and logical swap size.
    static func usedBytes(_ vm: vm_statistics64_data_t, pageSize: UInt64, total: UInt64) -> UInt64 {
        let anonymous = vm.internal_page_count - min(vm.internal_page_count, vm.purgeable_count)
        let pages = UInt64(anonymous) + UInt64(vm.wire_count) + UInt64(vm.compressor_page_count)
        let (bytes, overflow) = pages.multipliedReportingOverflow(by: pageSize)
        return overflow ? total : min(bytes, total)
    }

    struct Network {
        let index: UInt32
        let lastChange: (Int32, Int32)
        let received: UInt64
        let sent: UInt64

        static func read() -> Network? {
            guard let headers = interfaceHeaders() else { return nil }
            let primary = [kSCEntNetIPv4, kSCEntNetIPv6].compactMap { entity -> String? in
                let key = SCDynamicStoreKeyCreateNetworkGlobalEntity(nil, kSCDynamicStoreDomainState, entity)
                let state = SCDynamicStoreCopyValue(nil, key) as? [String: Any]
                return state?[kSCDynamicStorePropNetPrimaryInterface as String] as? String
            }
            return select(headers, primary: primary, nameOf: { index in
                var name = [CChar](repeating: 0, count: Int(IF_NAMESIZE))
                guard if_indextoname(index, &name) != nil else { return nil }
                return String(cString: name)
            }, active: { name in
                let key = SCDynamicStoreKeyCreateNetworkInterfaceEntity(
                    nil, kSCDynamicStoreDomainState, name as CFString, kSCEntNetLink)
                let link = SCDynamicStoreCopyValue(nil, key) as? [String: Any]
                return link?[kSCPropNetLinkActive as String] as? Bool
            })
        }

        static func select(_ headers: [if_msghdr2], primary: [String],
                           nameOf: (UInt32) -> String?, active: (String) -> Bool?) -> Network? {
            var best: Network?
            var bestRank = (Int.max, Int.max, Int.max, UInt32.max)
            let required = IFF_UP | IFF_RUNNING
            for h in headers {
                let index = UInt32(h.ifm_index)
                guard index > 0, h.ifm_data.ifi_type == IFT_ETHER,
                      h.ifm_flags & required == required,
                      h.ifm_flags & (IFF_LOOPBACK | IFF_POINTOPOINT) == 0,
                      let name = nameOf(index), name.hasPrefix("en"),
                      let unit = UInt32(name.dropFirst(2)), name == "en\(unit)" else { continue }
                // Virtual Ethernet may have no Link entity. An explicit down still wins.
                let link = active(name)
                guard link != false else { continue }
                // A VPN can own the primary route. Choose one underlying Ethernet
                // deterministically. Break ties by carrier, evidence of use, then unit.
                let unused = h.ifm_data.ifi_ibytes == 0 && h.ifm_data.ifi_obytes == 0
                let rank = (primary.firstIndex(of: name) ?? primary.count,
                            link == true ? 0 : 1, unused ? 1 : 0, unit)
                guard rank < bestRank else { continue }
                bestRank = rank
                let changed = h.ifm_data.ifi_lastchange
                best = Network(index: index, lastChange: (changed.tv_sec, changed.tv_usec),
                               received: h.ifm_data.ifi_ibytes, sent: h.ifm_data.ifi_obytes)
            }
            return best
        }

        private static func interfaceHeaders() -> [if_msghdr2]? {
            // Darwin net/if.h: RTM_IFINFO2 carries if_data64. Limit the dump
            // to link family and skip all variable-length address payloads.
            var mib = [CTL_NET, PF_ROUTE, 0, AF_LINK, NET_RT_IFLIST2, 0]
            for _ in 0..<2 {
                var size = 0
                guard sysctl(&mib, 6, nil, &size, nil, 0) == 0, size > 0 else { return nil }
                var buffer = [UInt8](repeating: 0, count: size)
                let result = buffer.withUnsafeMutableBytes {
                    sysctl(&mib, 6, $0.baseAddress, &size, nil, 0)
                }
                if result != 0 {
                    // An interface may have appeared between sizing and reading.
                    if errno == ENOMEM || errno == ENOBUFS { continue }
                    return nil
                }
                guard size <= buffer.count else { return nil }
                return buffer.withUnsafeBytes { headers(in: UnsafeRawBufferPointer(rebasing: $0[..<size])) }
            }
            return nil
        }

        static func headers(in bytes: UnsafeRawBufferPointer) -> [if_msghdr2]? {
            var result: [if_msghdr2] = []
            var offset = 0
            while offset < bytes.count {
                // All routing messages share the length, version and type prefix.
                let remaining = bytes.count - offset
                guard remaining >= 4 else { return nil }
                let length = Int(bytes.loadUnaligned(fromByteOffset: offset, as: UInt16.self))
                guard length >= 4, length <= remaining, bytes[offset + 2] == RTM_VERSION else { return nil }
                if bytes[offset + 3] == RTM_IFINFO2 {
                    guard length >= MemoryLayout<if_msghdr2>.size else { return nil }
                    result.append(bytes.loadUnaligned(fromByteOffset: offset, as: if_msghdr2.self))
                }
                offset += length
            }
            return result
        }
    }

    struct Reading {
        let continuous: UInt64
        let uptime: UInt64
        let ticks: Ticks
        let network: Network?

        func load(since old: Reading) -> UInt16? {
            guard continuous > old.continuous, uptime > old.uptime else { return nil }
            let elapsed = continuous - old.continuous
            let awake = uptime - old.uptime
            // Only the continuous clock advances during sleep. Allow 10 ms
            // of skew between clock reads and at most two normal periods.
            guard elapsed <= 2_000_000_000, max(elapsed, awake) - min(elapsed, awake) <= 10_000_000,
                  ticks.user >= old.ticks.user, ticks.system >= old.ticks.system,
                  ticks.idle >= old.ticks.idle, ticks.nice >= old.ticks.nice else { return nil }
            let busy = UInt64(ticks.user - old.ticks.user) + UInt64(ticks.system - old.ticks.system)
                + UInt64(ticks.nice - old.ticks.nice)
            let all = busy + UInt64(ticks.idle - old.ticks.idle)
            guard all > 0 else { return nil }
            return UInt16((busy * 1000 + all / 2) / all)
        }
    }

    mutating func record(_ current: Reading, used: UInt64, total: UInt64) -> GuestSample? {
        defer { previous = current }
        guard let previous else { return nil }
        guard let cpu = current.load(since: previous) else {
            // A skipped packet cannot itself clear the receiver's rate baseline.
            interruptNetwork = true
            return nil
        }
        var network = current.network
        if let old = previous.network, let new = network,
           old.index != new.index || old.lastChange != new.lastChange ||
           new.received < old.received || new.sent < old.sent {
            network = nil
        }
        if interruptNetwork {
            network = nil
            interruptNetwork = false
        }
        return GuestSample(cpuPermille: cpu, usedBytes: used, totalBytes: total,
                           receivedBytes: network?.received, sentBytes: network?.sent)
    }
}

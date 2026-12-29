import Darwin
import Foundation

enum PhoneMemory {
    private static let coreFailure = LabError("无法确认本进程的 core 文件限制为零。")
    private static let bufferFailure = LabError("无法锁定专用块缓冲区，已拒绝读写。")

    static func prepare() throws {
        var limit = rlimit(rlim_cur: 0, rlim_max: 0)
        guard setrlimit(RLIMIT_CORE, &limit) == 0 else { throw coreFailure }
        try requirePrepared()
    }

    static func requirePrepared() throws {
        var limit = rlimit()
        guard getrlimit(RLIMIT_CORE, &limit) == 0, limit.rlim_cur == 0, limit.rlim_max == 0 else {
            throw coreFailure
        }
    }

    static func disableCaching(_ descriptor: Int32) throws {
        guard fcntl(descriptor, F_NOCACHE, 1) == 0, fcntl(descriptor, F_RDAHEAD, 0) == 0 else {
            throw LabError("不能关闭文件描述符的缓存和预读，已拒绝读写。")
        }
    }

    static func buffer(count: Int) throws -> Data {
        guard count >= 0, count <= 32 * 1024 * 1024 else { throw bufferFailure }
        if count == 0 { return Data() }
        guard let address = mmap(nil, count, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0),
              address != MAP_FAILED else { throw bufferFailure }
        guard mlock(address, count) == 0 else {
            munmap(address, count)
            throw bufferFailure
        }
        return Data(bytesNoCopy: address, count: count, deallocator: .custom { pointer, length in
            _ = memset_s(pointer, length, 0, length)
            munmap(pointer, length)
        })
    }

    private static func hibernationMode() -> Int? {
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/usr/bin/pmset")
        task.arguments = ["-g", "live"]
        task.environment = ["LC_ALL": "C", "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]
        task.standardInput = FileHandle.nullDevice
        task.standardError = FileHandle.nullDevice
        let output = Pipe()
        task.standardOutput = output
        guard (try? task.run()) != nil else { return nil }
        let bytes = try? output.fileHandleForReading.readToEnd()
        task.waitUntilExit()
        guard task.terminationReason == .exit, task.terminationStatus == 0, let bytes else { return nil }
        let rows = String(decoding: bytes, as: UTF8.self).split(whereSeparator: \.isNewline)
            .map { $0.split(whereSeparator: \.isWhitespace) }.filter { $0.first == "hibernatemode" }
        guard rows.count == 1, rows[0].count == 2, let mode = Int(rows[0][1]), [0, 3, 25].contains(mode) else {
            return nil
        }
        return mode
    }

    static func audit() throws {
        func describe(_ value: rlim_t) -> String {
            value == rlim_t(Int64.max) ? "无限制" : String(value)
        }
        print("本机只读快照，不代表明文或密钥不落盘。")
        var core = rlimit()
        let coreKnown = getrlimit(RLIMIT_CORE, &core) == 0
        print("本进程 RLIMIT_CORE 软/硬：" + (coreKnown ? "\(describe(core.rlim_cur))/\(describe(core.rlim_max))" : "未知"))
        var locked = rlimit()
        let lockKnown = getrlimit(RLIMIT_MEMLOCK, &locked) == 0
        print("本进程 RLIMIT_MEMLOCK 软/硬（字节，不代表实际锁页）：" +
              (lockKnown ? "\(describe(locked.rlim_cur))/\(describe(locked.rlim_max))" : "未知"))
        var swap = xsw_usage()
        var size = MemoryLayout.size(ofValue: swap)
        let swapKnown = sysctlbyname("vm.swapusage", &swap, &size, nil, 0) == 0 &&
            size == MemoryLayout.size(ofValue: swap) && swap.xsu_pagesize > 0 &&
            swap.xsu_used <= swap.xsu_total && swap.xsu_avail <= swap.xsu_total &&
            (swap.xsu_encrypted == 0 || swap.xsu_encrypted == 1)
        if swapKnown {
            print("系统 swap 当前已用：\(swap.xsu_used > 0 ? "非零" : "零（不等于禁用）")；内核加密标志：\(swap.xsu_encrypted)。")
        } else {
            print("系统 swap 状态：未知。")
        }
        let mode = hibernationMode()
        print("当前 hibernatemode（不代表实际休眠写入）：" + (mode.map(String.init) ?? "未知"))
        let temporary = try? FileManager.default.contentsOfDirectory(atPath: "/private/tmp").filter { entry in
            ["AnchorRAM-", "ga-"].contains { prefix in
                entry.hasPrefix(prefix) && UUID(uuidString: String(entry.dropFirst(prefix.count))) != nil
            }
        }.count
        print("匹配 RAM 挂载点或套接字目录命名的临时项（可能在用）：" + (temporary.map(String.init) ?? "未知"))
        print("未保证：系统交换、休眠、诊断转储、缓存、框架及客机副本、RAM 卷异常清理、Android 端与恶意宿主。")
        guard coreKnown, lockKnown, swapKnown, mode != nil, let temporary else {
            throw LabError("本机检查不完整，不能视为通过。")
        }
        guard core.rlim_cur == 0, core.rlim_max == 0 else { throw coreFailure }
        guard locked.rlim_cur > 0 else { throw bufferFailure }
        guard temporary == 0 else { throw LabError("发现匹配的临时项，无法确认已清理。") }
    }
}

extension Data {
    mutating func wipeBlock() {
        guard !isEmpty else { return }
        withUnsafeMutableBytes { bytes in
            _ = memset_s(bytes.baseAddress, bytes.count, 0, bytes.count)
        }
    }
}

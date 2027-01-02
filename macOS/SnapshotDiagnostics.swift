#if LAB_SNAPSHOT_CHECK
import CryptoKit
import Darwin
import Foundation
import Virtualization

@main
enum SnapshotDiagnostics {
    // Exercise the same non-guest page and admission checks without any device,
    // production identity, or persistent key material.
    private final class TestVolume: BlockStorage {
        let key = SymmetricKey(size: .bits256)
        var stored: Data?
        var commits = 0
        var reads = 0
        func delivery() throws -> BlockDelivery { throw PhoneError.order }
        func read(offset: UInt64, length: Int) throws -> Data {
            guard offset == PhoneSnapshotKey.offset, length == PhoneSnapshotKey.pageSize, let stored else {
                throw PhoneError.order
            }
            reads += 1
            return try AES.GCM.open(AES.GCM.SealedBox(combined: stored), using: key)
        }
        func write(offset: UInt64, data: Data) throws {
            guard offset >= UInt64(PhoneStorage.capacity),
                  offset + UInt64(data.count) == UInt64(PhoneStorage.slotSize) else { throw PhoneError.order }
            stored = try AES.GCM.seal(data, using: key).combined
        }
        func flush() throws { commits += 1 }
    }

    private static func checkProtectedKey() throws {
        let disk = TestVolume()
        let recipient = try PhoneSnapshotKey.provision(in: disk, check: {})
        guard disk.commits == 1, disk.reads == 0, disk.stored != nil else { throw PhoneError.order }
        var permitted = false
        func check() throws { if !permitted { throw LabError("已撤权") } }
        try expectRejection("未授权取回快照密钥") {
            try PhoneSnapshotKey.withRecipient(in: disk, check: check) { _ in fatalError() }
        }
        guard disk.reads == 0 else { throw PhoneError.order }
        permitted = true
        let recovered = try PhoneSnapshotKey.withRecipient(in: disk, check: check) { key in
            guard key.publicKey.rawRepresentation == recipient.rawRepresentation else { throw PhoneError.order }
        }
        guard disk.reads == 1, recovered.rawRepresentation == recipient.rawRepresentation else { throw PhoneError.order }
        try expectRejection("取回时撤权") {
            try PhoneSnapshotKey.withRecipient(in: disk, check: check) { _ in permitted = false }
        }
        let next = try PhoneSnapshotKey.provision(in: disk, check: {})
        guard next.rawRepresentation != recipient.rawRepresentation else { throw PhoneError.order }
        print("通过：快照密钥只写入加密盘的保留页，恢复前和恢复中检查授权。")
    }
    private final class InactiveStorage: BlockStorage {
        func delivery() throws -> BlockDelivery { throw PhoneError.order }
        func read(offset: UInt64, length: Int) throws -> Data { throw PhoneError.order }
        func write(offset: UInt64, data: Data) throws { throw PhoneError.order }
        func flush() throws { throw PhoneError.order }
    }

    private static func checkSocket(interrupt: Bool) throws {
        let platform = try VolatilePlatform()
        let mount = platform.folder.deletingLastPathComponent()
        let result = Result {
            let bridge = try BlockBridge(storage: InactiveStorage(), platform: platform) { _ in }
            defer { bridge.stop() }
            let socket = platform.folder.appending(path: "disk")
            var endpoint = stat()
            var parent = stat()
            guard lstat(platform.folder.path, &parent) == 0, lstat(socket.path, &endpoint) == 0,
                  endpoint.st_mode & (S_IFMT | 0o7777) == S_IFSOCK | 0o600,
                  endpoint.st_uid == geteuid(), endpoint.st_dev == parent.st_dev else {
                throw LabError("系统盘套接字未在本次专用内存卷内建立。")
            }
            if interrupt {
                var filesystem = statfs()
                guard statfs(mount.path, &filesystem) == 0 else { throw LabError("无法识别样本挂载。") }
                let node = withUnsafeBytes(of: filesystem.f_mntfromname) {
                    String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self)
                }
                var device = stat()
                guard lstat(node, &device) == 0, device.st_mode & S_IFMT == S_IFBLK,
                      device.st_rdev == endpoint.st_dev else { throw LabError("样本挂载设备不符。") }
                try FileHandle.standardOutput.write(contentsOf: Data("\(mount.path)\n\(node)".utf8))
                _exit(73)
            }
        }
        try platform.close()
        try requireMissing(mount, "套接字所在的内存卷")
        try result.get()
        print("通过：系统盘套接字位于专用内存卷，会话结束后已清理。")
    }

    private static func checkInterruptedOwner() throws {
        let child = Process()
        let output = Pipe()
        child.executableURL = Bundle.main.executableURL
        child.arguments = ["--interrupt-socket-owner"]
        child.standardOutput = output
        try child.run()
        child.waitUntilExit()
        let report = String(decoding: try output.fileHandleForReading.readToEnd() ?? Data(), as: UTF8.self)
        let fields = report.components(separatedBy: "\n")
        let prefix = "/private/tmp/AnchorRAM-"
        guard child.terminationReason == .exit, child.terminationStatus == 73,
              fields.count == 2, let path = fields.first, let device = fields.last,
              let index = Int32(device.dropFirst("/dev/disk".count)), index > 0, device == "/dev/disk\(index)",
              path.hasPrefix(prefix), UUID(uuidString: String(path.dropFirst(prefix.count))) != nil else {
            throw LabError("未确认隔离样本已在监听期间退出。")
        }
        let root = URL(fileURLWithPath: path, isDirectory: true)
        let node = URL(fileURLWithPath: device, isDirectory: false)
        let deadline = ContinuousClock.now + .seconds(18)
        while ContinuousClock.now < deadline {
            if (try? requireMissing(root, "中断样本的挂载点")) != nil,
               (try? requireMissing(node, "中断样本的 RAM 设备")) != nil {
                print("通过：持有进程异常退出后，本次套接字所在的挂载点及 RAM 设备均已消失。")
                return
            }
            Thread.sleep(forTimeInterval: 0.1)
        }
        throw LabError("中断样本退出后无法确认内存卷已清理。")
    }

    private static func expectRejection<T>(_ operation: String, _ run: () throws -> T) throws {
        do { _ = try run() }
        catch is LabError { return }
        throw LabError("未拒绝\(operation)。")
    }

    private static func requireMissing(_ url: URL, _ item: String) throws {
        var info = stat()
        guard lstat(url.path, &info) == -1, errno == ENOENT else {
            throw LabError("无法确认\(item)已清理。")
        }
    }

    private static func check(_ name: String, _ run: (SessionSnapshot, URL) throws -> Void) throws {
        let snapshot = try SessionSnapshot(memorySize: UInt64(getpagesize()))
        var mountPoint: URL?
        let result = Result {
            try expectRejection("初始恢复", snapshot.restoreSource)
            let destination = try snapshot.destination()
            let root = destination.deletingLastPathComponent().deletingLastPathComponent()
            mountPoint = root
            var info = stat()
            guard lstat(root.path, &info) == 0, info.st_mode & S_IFMT == S_IFDIR else {
                throw LabError("无法确认测试卷挂载点。")
            }
            try run(snapshot, destination)
        }
        try snapshot.close()
        if let mountPoint { try requireMissing(mountPoint, "本次挂载点") }
        try result.get()
        try expectRejection("关闭后恢复", snapshot.restoreSource)
        try expectRejection("关闭后写入", snapshot.destination)
        print("通过：\(name)，已确认清理。")
    }

    private static func roundTrip(_ snapshot: SessionSnapshot, _ destination: URL, round: Int) throws {
        let bytes = Data("P0 snapshot \(round)".utf8)
        try expectRejection("写入前恢复", snapshot.restoreSource)
        try bytes.write(to: destination, options: .withoutOverwriting)
        try expectRejection("未封存恢复", snapshot.restoreSource)
        guard try snapshot.seal(before: .now + .seconds(10)) == Int64(bytes.count) else {
            throw LabError("封存大小与实际快照不符。")
        }
        try expectRejection("覆盖已封存快照", snapshot.destination)
        let source = try snapshot.restoreSource()
        guard source == destination, try Data(contentsOf: source) == bytes else {
            throw LabError("第 \(round) 轮恢复的文件或内容不符。")
        }
        try snapshot.discard()
        try requireMissing(destination, "第 \(round) 轮快照")
        try expectRejection("丢弃后恢复", snapshot.restoreSource)
    }

    static func main() {
        do {
            try PhoneMemory.prepare()
            if Array(CommandLine.arguments.dropFirst()) == ["--interrupt-socket-owner"] {
                try checkSocket(interrupt: true)
                exit(1)
            }
            guard MachineStore.guestCPUCount == 8, MachineStore.guestMemorySize == 16 << 30,
                  try SessionSnapshot.requiredCapacity(for: MachineStore.guestMemorySize) == 20 << 30,
                  MachineStore.guestSnapshotCapacity == 20 << 30 else {
                throw LabError("客机配置与快照容量不匹配。")
            }
            for size in [UInt64(0), 1, MachineStore.guestMemorySize + UInt64(getpagesize()), .max] {
                try expectRejection("无效快照容量") { try SessionSnapshot.requiredCapacity(for: size) }
            }
            try checkProtectedKey()
            try checkSocket(interrupt: false)
            try checkInterruptedOwner()
            try check("同一会话两轮保存、读取与丢弃") { snapshot, first in
                try roundTrip(snapshot, first, round: 1)
                let second = try snapshot.destination()
                guard second != first else { throw LabError("第二轮复用了旧路径。") }
                try roundTrip(snapshot, second, round: 2)
            }
            try check("拒绝空文件") { snapshot, url in
                try Data().write(to: url, options: .withoutOverwriting)
                try expectRejection("封存空文件") { try snapshot.seal(before: .now + .seconds(10)) }
                try expectRejection("恢复空文件", snapshot.restoreSource)
            }
            let sample = Data("P0 snapshot sample".utf8)
            try check("超时后拒绝封存及迟到的回执") { snapshot, url in
                try sample.write(to: url, options: .withoutOverwriting)
                try expectRejection("封存过期快照") { try snapshot.seal(before: .now - .milliseconds(1)) }
                try expectRejection("重复封存过期快照") { try snapshot.seal(before: .now + .seconds(10)) }
                try expectRejection("恢复过期快照", snapshot.restoreSource)
            }
            try check("拒绝封存后截断") { snapshot, url in
                let flags = O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW_ANY | O_CLOEXEC
                let descriptor = open(url.path, flags, 0o600)
                guard descriptor >= 0 else { throw LabError("无法创建截断样本。") }
                let file = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
                try file.write(contentsOf: sample)
                try snapshot.seal(before: .now + .seconds(10))
                try file.truncate(atOffset: 1)
                try file.close()
                try expectRejection("恢复被截断的快照", snapshot.restoreSource)
            }
            try check("拒绝封存后符号链接替换") { snapshot, url in
                try sample.write(to: url, options: .withoutOverwriting)
                try snapshot.seal(before: .now + .seconds(10))
                let original = url.appendingPathExtension("original")
                try FileManager.default.moveItem(at: url, to: original)
                try FileManager.default.createSymbolicLink(at: url, withDestinationURL: original)
                try expectRejection("通过符号链接恢复", snapshot.restoreSource)
            }
            try check("拒绝封存后新增硬链接") { snapshot, url in
                try sample.write(to: url, options: .withoutOverwriting)
                try snapshot.seal(before: .now + .seconds(10))
                try FileManager.default.linkItem(at: url, to: url.appendingPathExtension("link"))
                try expectRejection("恢复存在硬链接的快照", snapshot.restoreSource)
            }
            print("P0 快照存储自检通过，仅使用合成数据，未启动客机。")
        } catch {
            fputs("快照存储自检失败：\(error.localizedDescription)\n", stderr)
            exit(1)
        }
    }
}
#endif

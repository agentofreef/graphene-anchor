import CryptoKit
import Darwin
import Foundation
import Virtualization

struct PlatformCleanupFailure: LocalizedError {
    let retryDetach: () throws -> Void

    var errorDescription: String? {
        "请关闭占用临时内存卷的程序并重试卸载。确认清理完成后才能重新验证和使用工作区。"
    }

    static func confirm(_ detach: @escaping () throws -> Void) throws {
        do { try detach() }
        catch { throw PlatformCleanupFailure(retryDetach: detach) }
    }
}

final class VolatilePlatform {
    private static let names = ["AuxiliaryStorage", "HardwareModel", "MachineIdentifier"]
    private static let start: UInt64 = 64 * 1024 * 1024 * 1024
    private static let capacity = 64 * 1024 * 1024
    private static let chunkSize = 1024 * 1024
    private static let headerSize = 16 * 1024
    private static let magic = Data("GAVZ0001".utf8)
    private static let invalid = LabError("虚拟机平台数据不完整或大小异常。")

    let folder: URL
    private let disk: PlatformRAMDisk
    private let lock = NSLock()
    private let lifetime = Pipe()
    private let watcher = Process()
    private var directory: Int32 = -1
    private var closed = false

    init() throws {
        disk = try PlatformRAMDisk.attach()
        folder = disk.mountPoint.appending(path: "Platform", directoryHint: .isDirectory)
        do {
            try disk.watch(watcher, lifetime: lifetime)
            try disk.formatAndMount()
            let root = try disk.openDirectory(disk.mountPoint)
            defer { Darwin.close(root) }
            guard mkdirat(root, folder.lastPathComponent, 0o700) == 0 else { throw PlatformRAMDisk.failure }
            directory = try disk.openDirectory(folder)
            try verifyDirectory()
        } catch {
            try close()
            throw error
        }
    }

    private func verifyDirectory() throws {
        guard directory >= 0, watcher.isRunning else { throw PlatformRAMDisk.failure }
        let current = try disk.openDirectory(folder)
        defer { Darwin.close(current) }
        var original = stat()
        var present = stat()
        guard fstat(directory, &original) == 0, fstat(current, &present) == 0,
              original.st_dev == present.st_dev, original.st_ino == present.st_ino else {
            throw PlatformRAMDisk.failure
        }
    }

    private func create(_ name: String) throws -> FileHandle {
        let flags = O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK
        let descriptor = openat(directory, name, flags, 0o600)
        guard descriptor >= 0 else { throw PlatformRAMDisk.failure }
        let file = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        try PhoneMemory.disableCaching(descriptor)
        return file
    }

    func prepare(model: VZMacHardwareModel) throws {
        try lock.withLock {
            try verifyDirectory()
            for name in Self.names.dropFirst() {
                var bytes = name == Self.names[1] ? model.dataRepresentation : VZMacMachineIdentifier().dataRepresentation
                defer { bytes.wipeBlock() }
                guard !bytes.isEmpty, bytes.count <= Self.chunkSize else { throw Self.invalid }
                let file = try create(name)
                try file.write(contentsOf: bytes)
                try file.close()
            }
            try verifyDirectory()
            do {
                _ = try VZMacAuxiliaryStorage(creatingStorageAt: folder.appending(path: Self.names[0]), hardwareModel: model)
            } catch {
                throw Self.invalid
            }
            try verifyDirectory()
        }
    }

    private static func header(for sizes: [Int]) throws -> Data {
        guard sizes.count == names.count, sizes.allSatisfy({ $0 > 0 && $0 <= capacity }),
              sizes.dropFirst().allSatisfy({ $0 <= chunkSize }), sizes.reduce(0, +) <= capacity - headerSize else {
            throw invalid
        }
        var header = magic
        for size in sizes {
            withUnsafeBytes(of: UInt32(size).bigEndian) { header.append(contentsOf: $0) }
        }
        header.count = headerSize - SHA256.Digest.byteCount
        return header
    }

    func restore(from storage: BlockStorage) throws {
        try lock.withLock {
            try verifyDirectory()
            var header = try storage.read(offset: Self.start, length: Self.headerSize)
            defer { header.wipeBlock() }
            guard header.count == Self.headerSize, header.starts(with: Self.magic) else { throw Self.invalid }
            let sizes = header.withUnsafeBytes { bytes in
                Self.names.indices.map { index in
                    let position = Self.magic.count + index * MemoryLayout<UInt32>.size
                    return Int(UInt32(bigEndian: bytes.loadUnaligned(fromByteOffset: position, as: UInt32.self)))
                }
            }
            let prefix = try Self.header(for: sizes)
            guard header.starts(with: prefix) else { throw Self.invalid }
            var digest = SHA256()
            digest.update(data: prefix)
            var offset = Self.start + UInt64(Self.headerSize)
            var created = [String]()
            do {
                for (name, size) in zip(Self.names, sizes) {
                    let file = try create(name)
                    created.append(name)
                    for position in stride(from: 0, to: size, by: Self.chunkSize) {
                        let length = min(size - position, Self.chunkSize)
                        var bytes = try storage.read(offset: offset, length: length)
                        defer { bytes.wipeBlock() }
                        guard bytes.count == length else { throw Self.invalid }
                        digest.update(data: bytes)
                        try file.write(contentsOf: bytes)
                        offset += UInt64(length)
                    }
                    try file.close()
                }
                guard header.suffix(SHA256.Digest.byteCount).elementsEqual(digest.finalize()) else { throw Self.invalid }
                try verifyDirectory()
            } catch {
                for name in created { unlinkat(directory, name, 0) }
                throw error
            }
        }
    }

    private func input(_ name: String) throws -> (file: FileHandle, size: Int) {
        let descriptor = openat(directory, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
        guard descriptor >= 0 else { throw Self.invalid }
        var attributes = stat()
        guard fstat(descriptor, &attributes) == 0, attributes.st_dev == disk.deviceID,
              attributes.st_mode & S_IFMT == S_IFREG, attributes.st_nlink == 1, attributes.st_uid == geteuid() else {
            Darwin.close(descriptor)
            throw Self.invalid
        }
        let file = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        try PhoneMemory.disableCaching(descriptor)
        return (file, Int(attributes.st_size))
    }

    func persist(to storage: BlockStorage) throws {
        try lock.withLock {
            try verifyDirectory()
            let inputs = try Self.names.map(input)
            defer { for entry in inputs { try? entry.file.close() } }
            var header = try Self.header(for: inputs.map(\.size))
            defer { header.wipeBlock() }
            var digest = SHA256()
            digest.update(data: header)
            var offset = Self.start + UInt64(Self.headerSize)
            for (file, size) in inputs {
                for position in stride(from: 0, to: size, by: Self.chunkSize) {
                    let length = min(size - position, Self.chunkSize)
                    var bytes = try PhoneMemory.buffer(count: length)
                    defer { bytes.wipeBlock() }
                    guard bytes.withUnsafeMutableBytes({
                        pread(file.fileDescriptor, $0.baseAddress, length, off_t(position))
                    }) == length else { throw Self.invalid }
                    digest.update(data: bytes)
                    try storage.write(offset: offset, data: bytes)
                    offset += UInt64(length)
                }
                var attributes = stat()
                guard fstat(file.fileDescriptor, &attributes) == 0, attributes.st_size == size else { throw Self.invalid }
            }
            try verifyDirectory()
            header.append(contentsOf: digest.finalize())
            try storage.write(offset: Self.start, data: header)
            try storage.flush()
        }
    }

    func close() throws {
        try PlatformCleanupFailure.confirm(detach)
    }

    private func detach() throws {
        try lock.withLock {
            guard !closed else { return }
            if directory >= 0 {
                for name in Self.names { unlinkat(directory, name, 0) }
                Darwin.close(directory)
                directory = -1
            }
            try disk.detach()
            closed = true
            try? lifetime.fileHandleForWriting.close()
        }
    }

    deinit {
        if directory >= 0 { Darwin.close(directory) }
        try? lifetime.fileHandleForWriting.close()
    }
}

private struct PlatformRAMDisk {
    static let failure = LabError("无法确认专用内存盘，已阻止操作。")
    private static let hdiutil = "/usr/bin/hdiutil"
    private let device: String
    private let inode: ino_t
    private let sectors: Int
    let deviceID: dev_t
    let mountPoint: URL
    private let placeholder: stat

    @discardableResult
    private static func run(_ executable: String, _ arguments: [String]) throws -> [String: Any] {
        let task = Process()
        task.executableURL = URL(fileURLWithPath: executable)
        task.arguments = arguments
        task.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"]
        task.standardInput = FileHandle.nullDevice
        task.standardError = FileHandle.nullDevice
        let output = Pipe()
        task.standardOutput = output
        try task.run()
        let bytes = try output.fileHandleForReading.readToEnd() ?? Data()
        task.waitUntilExit()
        guard task.terminationStatus == 0 else { throw failure }
        guard arguments.contains("-plist") else { return [:] }
        guard let result = try PropertyListSerialization.propertyList(from: bytes, format: nil) as? [String: Any] else {
            throw failure
        }
        return result
    }

    private static func images() throws -> [[String: Any]] {
        guard let images = try run(hdiutil, ["info", "-plist"])["images"] as? [[String: Any]] else { throw failure }
        return images
    }

    static func attach() throws -> PlatformRAMDisk {
        let sectors = Int.random(in: 18432...24576) * 8
        let source = "ram://\(sectors)"
        guard geteuid() != 0, try !images().contains(where: { $0["image-path"] as? String == source }) else {
            throw failure
        }
        let existing = try FileManager.default.contentsOfDirectory(atPath: "/dev")
        let mountPoint = URL(fileURLWithPath: "/private/tmp/AnchorRAM-\(UUID())", isDirectory: true)
        var placeholder = stat()
        guard mkdir(mountPoint.path, 0o500) == 0, lstat(mountPoint.path, &placeholder) == 0,
              placeholder.st_uid == geteuid(), placeholder.st_mode & (S_IFMT | 0o7777) == S_IFDIR | 0o500 else {
            throw failure
        }
        var attached = false
        defer {
            if !attached { try? removePlaceholder(mountPoint, placeholder) }
        }
        let result = try run(hdiutil, ["attach", "-nomount", "-plist", source])
        var node = stat()
        guard let entries = result["system-entities"] as? [[String: Any]], entries.count == 1,
              let device = entries.first?["dev-entry"] as? String,
              let index = Int32(device.dropFirst("/dev/disk".count)), index > 0, device == "/dev/disk\(index)",
              !existing.contains("disk\(index)"), !existing.contains("rdisk\(index)"),
              lstat(device, &node) == 0, node.st_mode & S_IFMT == S_IFBLK, node.st_uid == geteuid() else {
            throw failure
        }
        let disk = PlatformRAMDisk(device: device, inode: node.st_ino, sectors: sectors, deviceID: node.st_rdev,
                                   mountPoint: mountPoint, placeholder: placeholder)
        do {
            guard try disk.isAttached(unmounted: true) else { throw failure }
        } catch {
            try PlatformCleanupFailure.confirm(disk.detach)
            throw error
        }
        attached = true
        return disk
    }

    private static func removePlaceholder(_ url: URL, _ original: stat) throws {
        var current = stat()
        if lstat(url.path, &current) != 0 {
            guard errno == ENOENT else { throw failure }
            return
        }
        guard current.st_dev == original.st_dev, current.st_ino == original.st_ino,
              current.st_uid == geteuid(), current.st_mode == original.st_mode,
              rmdir(url.path) == 0 else { throw failure }
    }

    private func isAttached(unmounted: Bool = false) throws -> Bool {
        let matches = try Self.images().filter { $0["image-path"] as? String == "ram://\(sectors)" }
        var node = stat()
        if lstat(device, &node) != 0 {
            guard errno == ENOENT, matches.isEmpty else { throw Self.failure }
            return false
        }
        if matches.isEmpty, node.st_ino != inode { return false }
        guard matches.count == 1, let image = matches.first, image["owner-uid"] as? Int == Int(geteuid()),
              image["blockcount"] as? Int == sectors, image["blocksize"] as? Int == 512,
              image["shadow-path"] == nil, let entries = image["system-entities"] as? [[String: Any]],
              entries.count == 1, entries.first?["dev-entry"] as? String == device,
              !unmounted || entries.first?["mount-point"] == nil,
              node.st_ino == inode, node.st_rdev == deviceID,
              node.st_uid == geteuid(), node.st_mode & S_IFMT == S_IFBLK else { throw Self.failure }
        return true
    }

    func formatAndMount() throws {
        let raw = "/dev/r" + device.dropFirst("/dev/".count)
        let descriptor = open(raw, O_RDONLY | O_NOFOLLOW_ANY | O_CLOEXEC | O_NONBLOCK)
        guard descriptor >= 0 else { throw Self.failure }
        do {
            defer { Darwin.close(descriptor) }
            var node = stat()
            var path = stat()
            let info = try Self.run("/usr/sbin/diskutil", ["info", "-plist", device])
            guard info["DeviceNode"] as? String == device, info["WholeDisk"] as? Bool == true,
                  info["BusProtocol"] as? String == "Disk Image", info["VirtualOrPhysical"] as? String == "Virtual",
                  info["Internal"] as? Bool == false, info["TotalSize"] as? Int == sectors * 512,
                  info["VolumeSize"] as? Int == 0, info["FilesystemType"] == nil, info["Writable"] as? Bool == true,
                  (info["MountPoint"] as? String ?? "").isEmpty, try isAttached(unmounted: true),
                  fstat(descriptor, &node) == 0, lstat(raw, &path) == 0, node.st_ino == path.st_ino,
                  node.st_dev == path.st_dev, node.st_mode & S_IFMT == S_IFCHR,
                  node.st_uid == geteuid(), node.st_rdev == deviceID else { throw Self.failure }
            try Self.run("/sbin/newfs_hfs", ["-U", "\(geteuid())", "-G", "\(getegid())",
                                             "-M", "700", "-v", "AnchorRAM", raw])
        }
        var current = stat()
        guard try isAttached(unmounted: true), lstat(mountPoint.path, &current) == 0,
              current.st_ino == placeholder.st_ino, current.st_dev == placeholder.st_dev,
              current.st_uid == geteuid(), current.st_mode == placeholder.st_mode else { throw Self.failure }
        try Self.run("/sbin/mount_hfs", ["-o", "nobrowse,nodev,nosuid,noexec", "-m", "700", device, mountPoint.path])
        guard try isAttached() else { throw Self.failure }
    }

    func openDirectory(_ url: URL) throws -> Int32 {
        func string<Field>(_ field: Field) -> String {
            withUnsafeBytes(of: field) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
        }
        let descriptor = open(url.path, O_DIRECTORY | O_RDONLY | O_NOFOLLOW_ANY | O_CLOEXEC)
        guard descriptor >= 0 else { throw Self.failure }
        var attributes = stat()
        var volume = statfs()
        let flags = UInt32(MNT_DONTBROWSE | MNT_NODEV | MNT_NOEXEC | MNT_NOSUID)
        guard fstat(descriptor, &attributes) == 0, attributes.st_dev == deviceID,
              attributes.st_uid == geteuid(), attributes.st_mode & 0o777 == 0o700,
              fstatfs(descriptor, &volume) == 0, volume.f_flags & flags == flags,
              string(volume.f_fstypename) == "hfs", string(volume.f_mntfromname) == device,
              string(volume.f_mntonname) == mountPoint.path else {
            Darwin.close(descriptor)
            throw Self.failure
        }
        return descriptor
    }

    func watch(_ watcher: Process, lifetime: Pipe) throws {
        watcher.executableURL = URL(fileURLWithPath: "/bin/sh")
        watcher.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]
        watcher.arguments = ["-c", """
            read -r finished && exit 0
            same_disk() { [ -b "$1" ] && [ "$(/usr/bin/stat -f '%i:%r:%u' "$1")" = "$2" ]; }
            for delay in 1 1 2 3 5; do
                same_disk "$1" "$2" || break
                if [ -d "$3" ] && [ ! -L "$3" ] && [ "$(/usr/bin/stat -f '%d' "$3")" = "$4" ]; then
                    /sbin/umount "$3" || { /bin/sleep "$delay"; continue; }
                fi
                [ "$(/usr/bin/stat -f '%d:%i:%u' "$3")" = "$5" ] || break
                same_disk "$1" "$2" && /usr/bin/hdiutil detach -quiet "$1" && break
                /bin/sleep "$delay"
            done
            [ "$(/usr/bin/stat -f '%d:%i:%u' "$3")" = "$5" ] && /bin/rmdir "$3"
            """, "AnchorRAMCleanup", device, "\(inode):\(deviceID):\(geteuid())", mountPoint.path, "\(deviceID)",
            "\(placeholder.st_dev):\(placeholder.st_ino):\(geteuid())"]
        watcher.standardInput = lifetime
        watcher.standardOutput = FileHandle.nullDevice
        watcher.standardError = FileHandle.nullDevice
        try watcher.run()
    }

    func detach() throws {
        for attempt in 0..<4 {
            if attempt > 0 { Thread.sleep(forTimeInterval: 0.25) }
            if try !isAttached() {
                try Self.removePlaceholder(mountPoint, placeholder)
                return
            }
            var root = stat()
            if lstat(mountPoint.path, &root) == 0, root.st_dev == deviceID {
                guard unmount(mountPoint.path, 0) == 0 else { continue }
            }
            guard try isAttached(unmounted: true) else { continue }
            if (try? Self.run(Self.hdiutil, ["detach", "-quiet", device])) != nil, try !isAttached() {
                try Self.removePlaceholder(mountPoint, placeholder)
                return
            }
        }
        throw LabError("专用内存盘未能卸载。请关闭占用它的程序并重试。")
    }
}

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
    private static let socketName = "disk"
    private static let start: UInt64 = 64 * 1024 * 1024 * 1024
    private static let capacity = 64 * 1024 * 1024
    private static let chunkSize = 1024 * 1024
    private static let headerSize = 16 * 1024
    private static let magic = Data("GAVZ0001".utf8)
    private static let invalid = LabError("虚拟机平台数据不完整或大小异常。")

    private let volume: PlatformRAMDirectory
    private let lock = NSLock()
    private var reservedForSnapshot = false
    private static let restoredAuxiliary = "RestoredAuxiliary"
    var folder: URL { volume.folder }
    private var directory: Int32 { volume.descriptor }

    init() throws {
        volume = try PlatformRAMDirectory()
    }

    func socketPath() throws -> String {
        try lock.withLock {
            try volume.verify()
            var info = stat()
            guard fstatat(directory, Self.socketName, &info, AT_SYMLINK_NOFOLLOW) == -1,
                  errno == ENOENT else { throw PlatformRAMDisk.failure }
            return folder.appending(path: Self.socketName, directoryHint: .notDirectory).path
        }
    }

    func secureSocket() throws {
        try lock.withLock {
            try volume.verify()
            var info = stat()
            guard fstatat(directory, Self.socketName, &info, AT_SYMLINK_NOFOLLOW) == 0,
                  info.st_dev == volume.deviceID, info.st_uid == geteuid(), info.st_nlink == 1,
                  info.st_mode & S_IFMT == S_IFSOCK,
                  fchmodat(directory, Self.socketName, 0o600, AT_SYMLINK_NOFOLLOW) == 0 else {
                throw PlatformRAMDisk.failure
            }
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
            try volume.verify()
            for name in Self.names.dropFirst() {
                var bytes = name == Self.names[1] ? model.dataRepresentation : VZMacMachineIdentifier().dataRepresentation
                defer { bytes.wipeBlock() }
                guard !bytes.isEmpty, bytes.count <= Self.chunkSize else { throw Self.invalid }
                let file = try create(name)
                try file.write(contentsOf: bytes)
                try file.close()
            }
            try volume.verify()
            do {
                _ = try VZMacAuxiliaryStorage(creatingStorageAt: folder.appending(path: Self.names[0]), hardwareModel: model)
            } catch {
                throw Self.invalid
            }
            try volume.verify()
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
            try volume.verify()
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
                try volume.verify()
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
        guard fstat(descriptor, &attributes) == 0, attributes.st_dev == volume.deviceID,
              attributes.st_mode & S_IFMT == S_IFREG, attributes.st_nlink == 1, attributes.st_uid == geteuid() else {
            Darwin.close(descriptor)
            throw Self.invalid
        }
        let file = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        try PhoneMemory.disableCaching(descriptor)
        return (file, Int(attributes.st_size))
    }

    // The last encrypted page of the non-guest area is available only if
    // neither the existing nor a later firmware image overlaps it.
    func reserveSnapshotPage() throws {
        try lock.withLock {
            try volume.verify()
            let sizes = try Self.names.map { name -> Int in
                let entry = try input(name)
                defer { try? entry.file.close() }
                return entry.size
            }
            _ = try Self.header(for: sizes)
            guard sizes.reduce(0, +) <= Self.capacity - Self.headerSize - PhoneSnapshotKey.pageSize else {
                throw Self.invalid
            }
            reservedForSnapshot = true
        }
    }

    func withSnapshotAuxiliary(restoring: Bool, _ body: (URL) throws -> Void) throws {
        try lock.withLock {
            try volume.verify()
            guard reservedForSnapshot else { throw Self.invalid }
            let name = restoring ? Self.restoredAuxiliary : Self.names[0]
            try body(folder.appending(path: name))
            try volume.verify()
            if restoring {
                let source = try input(name)
                defer { try? source.file.close() }
                guard source.size > 0, source.size <= Self.capacity - Self.headerSize - PhoneSnapshotKey.pageSize,
                      renameat(directory, name, directory, Self.names[0]) == 0 else { throw Self.invalid }
            }
        }
    }

    func persist(to storage: BlockStorage) throws {
        try lock.withLock {
            try volume.verify()
            let inputs = try Self.names.map(input)
            defer { for entry in inputs { try? entry.file.close() } }
            var header = try Self.header(for: inputs.map(\.size))
            if reservedForSnapshot {
                guard inputs.reduce(0, { $0 + $1.size }) <= Self.capacity - Self.headerSize - PhoneSnapshotKey.pageSize
                else { throw Self.invalid }
            }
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
            try volume.verify()
            header.append(contentsOf: digest.finalize())
            try storage.write(offset: Self.start, data: header)
            try storage.flush()
        }
    }

    func close() throws {
        try lock.withLock { try volume.close(removing: Self.names + [Self.socketName, Self.restoredAuxiliary]) }
    }
}

final class PlatformRAMDirectory {
    private let disk: PlatformRAMDisk
    private let disposableShare: Bool
    private let lifetime = Pipe()
    private let watcher = Process()
    private let cleanupLock = NSLock()
    private var detached = false
    private(set) var descriptor: Int32 = -1
    let folder: URL
    var deviceID: dev_t { disk.deviceID }

    convenience init(snapshotCapacity: UInt64? = nil) throws {
        try self.init(capacity: snapshotCapacity, disposableShare: false)
    }

    convenience init(shareCapacity: UInt64) throws {
        try self.init(capacity: shareCapacity, disposableShare: true)
    }

    private init(capacity: UInt64?, disposableShare: Bool) throws {
        self.disposableShare = disposableShare
        disk = try PlatformRAMDisk.attach(snapshotCapacity: capacity)
        let name = disposableShare ? "ReadOnlyShare" : (capacity == nil ? "Platform" : "Snapshot")
        folder = disk.mountPoint.appending(path: name, directoryHint: .isDirectory)
        do {
            try disk.watch(watcher, lifetime: lifetime)
            try disk.formatAndMount()
            let root = try disk.openDirectory(disk.mountPoint)
            defer { Darwin.close(root) }
            guard mkdirat(root, folder.lastPathComponent, 0o700) == 0 else { throw PlatformRAMDisk.failure }
            descriptor = try disk.openDirectory(folder)
            try verify()
        } catch {
            try close(removing: [])
            throw error
        }
    }

    func verify() throws {
        guard descriptor >= 0, watcher.isRunning else { throw PlatformRAMDisk.failure }
        let root = try disk.openDirectory(disk.mountPoint)
        defer { Darwin.close(root) }
        let current = try disk.openDirectory(folder)
        defer { Darwin.close(current) }
        var original = stat()
        var present = stat()
        guard fstat(descriptor, &original) == 0, fstat(current, &present) == 0,
              original.st_dev == present.st_dev, original.st_ino == present.st_ino else {
            throw PlatformRAMDisk.failure
        }
    }

    func close(removing names: [String]) throws {
        try PlatformCleanupFailure.confirm { try self.detach(removing: names) }
    }

    private func detach(removing names: [String]) throws {
        try cleanupLock.withLock {
            guard !detached else { return }
            if descriptor >= 0 {
                if (try? verify()) != nil {
                    for name in names where !name.contains("/") && !name.utf8.contains(0) {
                        unlinkat(descriptor, name, 0)
                    }
                }
                Darwin.close(descriptor)
                descriptor = -1
            }
            try disk.detach(disposableShare: disposableShare)
            detached = true
            try? lifetime.fileHandleForWriting.close()
        }
    }

    deinit {
        if descriptor >= 0 { Darwin.close(descriptor) }
        try? lifetime.fileHandleForWriting.close()
    }
}

private struct PlatformRAMDisk {
    private struct ImageIdentity: Equatable {
        let device: String
        let processID: Int?
    }

    static let failure = LabError("无法确认专用内存盘，已阻止操作。")
    private static let uncertain = LabError("无法确认空白内存盘已释放，已停止启动。此盘未写入工作区数据，可退出应用。")
    private static let hdiutil = "/usr/bin/hdiutil"
    private let device: String
    private let imageProcessID: Int?
    private let inode: ino_t
    private let sectors: Int
    let deviceID: dev_t
    let mountPoint: URL
    private let placeholder: stat

    private static func drain(_ reader: FileHandle, until deadline: DispatchTime) throws -> Data {
        let descriptor = reader.fileDescriptor
        let flags = fcntl(descriptor, F_GETFL)
        guard flags >= 0, fcntl(descriptor, F_SETFL, flags | O_NONBLOCK) == 0 else { throw failure }
        var input = pollfd(fd: descriptor, events: Int16(POLLIN), revents: 0)
        var buffer = [UInt8](repeating: 0, count: 16 * 1024)
        var bytes = Data()
        while true {
            let now = DispatchTime.now()
            guard now < deadline else { throw failure }
            let remaining = deadline.uptimeNanoseconds - now.uptimeNanoseconds
            let ready = poll(&input, 1, Int32((remaining + 999_999) / 1_000_000))
            if ready < 0, errno == EINTR { continue }
            guard ready > 0, input.revents & Int16(POLLIN | POLLHUP) != 0 else { throw failure }
            let count = Darwin.read(descriptor, &buffer, buffer.count)
            if count < 0, errno == EINTR || errno == EAGAIN { continue }
            guard count >= 0, bytes.count + count <= 8 * 1024 * 1024 else { throw failure }
            if count == 0 { return bytes }
            bytes.append(contentsOf: buffer.prefix(count))
        }
    }

    @discardableResult
    private static func run(_ executable: String, _ arguments: [String],
                            until limit: DispatchTime = .distantFuture,
                            observe: ((Process, [String: Any]?) -> Void)? = nil) throws -> [String: Any] {
        let deadline = min(limit, DispatchTime.now() + .seconds(arguments.first == "info" ? 3 : 10))
        let task = Process()
        task.executableURL = URL(fileURLWithPath: executable)
        task.arguments = arguments
        task.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"]
        task.standardInput = FileHandle.nullDevice
        task.standardError = FileHandle.nullDevice
        let output = arguments.contains("-plist") ? Pipe() : nil
        if let output { task.standardOutput = output }
        else { task.standardOutput = FileHandle.nullDevice }
        let finished = DispatchSemaphore(value: 0)
        task.terminationHandler = { _ in finished.signal() }
        guard DispatchTime.now() < deadline else { throw failure }
        var result: [String: Any]?
        try task.run()
        defer {
            if task.isRunning { task.terminate() }
            try? output?.fileHandleForReading.close()
            observe?(task, result)
        }
        let bytes = try output.map { try drain($0.fileHandleForReading, until: deadline) }
        if let bytes {
            result = try? PropertyListSerialization.propertyList(from: bytes, format: nil) as? [String: Any]
        }
        guard finished.wait(timeout: deadline) == .success, DispatchTime.now() <= deadline,
              task.terminationReason == .exit, task.terminationStatus == 0,
              bytes == nil || result != nil else { throw failure }
        return result ?? [:]
    }

    private static func images(until deadline: DispatchTime = .distantFuture) throws -> [[String: Any]] {
        guard let images = try run(hdiutil, ["info", "-plist"], until: deadline)["images"] as? [[String: Any]] else {
            throw failure
        }
        return images
    }

    static func attach(snapshotCapacity: UInt64?) throws -> PlatformRAMDisk {
        let sectors: Int
        if let snapshotCapacity {
            guard snapshotCapacity >= 128 << 20, snapshotCapacity <= MachineStore.guestSnapshotCapacity else { throw failure }
            sectors = (Int(snapshotCapacity / 4096) - Int.random(in: 0...2048)) * 8
        } else {
            sectors = Int.random(in: 18432...24576) * 8
        }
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
        func identify(_ device: String, processID: Int? = nil) throws -> PlatformRAMDisk? {
            var node = stat()
            guard let index = Int32(device.dropFirst("/dev/disk".count)), index > 0, device == "/dev/disk\(index)",
                  !existing.contains("disk\(index)"), !existing.contains("rdisk\(index)") else { throw uncertain }
            guard lstat(device, &node) == 0 else { return nil }
            guard node.st_mode & S_IFMT == S_IFBLK, node.st_uid == geteuid(), node.st_ino != 0 else { throw uncertain }
            return PlatformRAMDisk(device: device, imageProcessID: processID, inode: node.st_ino, sectors: sectors,
                                   deviceID: node.st_rdev, mountPoint: mountPoint, placeholder: placeholder)
        }

        var attachment: Process?
        var report: [String: Any]?
        var accepted = false
        defer { if !accepted { try? removePlaceholder(mountPoint, placeholder) } }
        let result = try? run(hdiutil, ["attach", "-nomount", "-plist", source]) { task, output in
            attachment = task
            report = output
        }
        guard let attachment else { throw failure }
        let reported = report?["system-entities"] as? [[String: Any]]
        let reportedPID = report?["process-id"] as? Int
        guard (reported?.count ?? 0) <= 1, reported?.first?["mount-point"] == nil,
              report?["process-id"] == nil || (reportedPID ?? 0) > 0 else { throw uncertain }
        let reportedNode = reported?.first?["dev-entry"] as? String
        let original = try reportedNode.flatMap { try identify($0, processID: reportedPID) }
        if result != nil, let disk = original {
            if (try? disk.isAttached(unmounted: true)) == true {
                accepted = true
                return disk
            }
            do { try disk.detach(unmountedOnly: true) } catch { throw uncertain }
            throw failure
        }

        let deadline = DispatchTime.now() + .seconds(5)
        var initial: ImageIdentity?
        for delay in [0.0, 0.1, 0.3, 0.6] {
            guard DispatchTime.now() + delay < deadline else { break }
            if delay > 0 { Thread.sleep(forTimeInterval: delay) }
            guard !attachment.isRunning, let inventory = try? images(until: deadline),
                  inventory.allSatisfy({ $0["image-path"] is String }) else { continue }
            let current: ImageIdentity?
            do { current = try verifiedDevice(in: inventory, sectors: sectors, unmounted: true) }
            catch { throw uncertain }
            guard let current else { throw failure }
            if initial == nil { initial = current }
            guard initial == current, reportedNode == nil || reportedNode == current.device,
                  reportedPID == nil || reportedPID == current.processID,
                  reportedNode != nil || reportedPID != nil ||
                  current.processID == Int(attachment.processIdentifier) else { throw uncertain }
            guard let disk = try identify(current.device, processID: current.processID) else { continue }
            if let original, original.inode != disk.inode || original.deviceID != disk.deviceID { throw uncertain }
            do { try disk.detach(unmountedOnly: true) } catch { throw uncertain }
            throw failure
        }
        throw uncertain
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

    private static func verifiedDevice(in inventory: [[String: Any]], sectors: Int, unmounted: Bool) throws -> ImageIdentity? {
        let source = "ram://\(sectors)"
        let matches = inventory.filter { $0["image-path"] as? String == source }
        guard !matches.isEmpty else { return nil }
        guard matches.count == 1, let image = matches.first, image["owner-uid"] as? Int == Int(geteuid()),
              image["blockcount"] as? Int == sectors, image["blocksize"] as? Int == 512,
              image["shadow-path"] == nil, let entries = image["system-entities"] as? [[String: Any]],
              entries.count == 1, let device = entries.first?["dev-entry"] as? String,
              !unmounted || entries.first?["mount-point"] == nil else { throw failure }
        for other in inventory where other["image-path"] as? String != source {
            let entities = other["system-entities"] as? [[String: Any]]
            if entities?.contains(where: { $0["dev-entry"] as? String == device }) == true { throw failure }
        }
        let processID = image["process-id"] as? Int
        guard image["process-id"] == nil || (processID ?? 0) > 0 else { throw failure }
        return ImageIdentity(device: device, processID: processID)
    }

    private func isAttached(unmounted: Bool = false, until deadline: DispatchTime = .distantFuture) throws -> Bool {
        let current = try Self.verifiedDevice(in: Self.images(until: deadline), sectors: sectors, unmounted: unmounted)
        var node = stat()
        if lstat(device, &node) != 0 {
            guard errno == ENOENT, current == nil else { throw Self.failure }
            return false
        }
        if current == nil, node.st_ino != inode { return false }
        guard current?.device == device, imageProcessID == nil || current?.processID == imageProcessID,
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
              attributes.st_uid == geteuid(), attributes.st_mode & 0o7777 == 0o700,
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
                if same_disk "$1" "$2" && /usr/bin/hdiutil detach -quiet "$1"; then
                    for retry in 1 2 3; do
                        if [ ! -e "$1" ] && [ ! -L "$1" ]; then
                            [ "$(/usr/bin/stat -f '%d:%i:%u' "$3")" = "$5" ] && /bin/rmdir "$3"
                            exit $?
                        fi
                        /bin/sleep 1
                    done
                    exit 1
                fi
                /bin/sleep "$delay"
            done
            exit 1
            """, "AnchorRAMCleanup", device, "\(inode):\(deviceID):\(geteuid())", mountPoint.path, "\(deviceID)",
            "\(placeholder.st_dev):\(placeholder.st_ino):\(geteuid())"]
        watcher.standardInput = lifetime
        watcher.standardOutput = FileHandle.nullDevice
        watcher.standardError = FileHandle.nullDevice
        try watcher.run()
    }

    func detach(unmountedOnly: Bool = false, disposableShare: Bool = false) throws {
        let deadline = DispatchTime.now() + .seconds(5)
        var detachAccepted = false
        for delay in [0.0, 0.1, 0.2, 0.3, 0.4, 0.5] {
            guard DispatchTime.now() + delay < deadline else { break }
            if delay > 0 { Thread.sleep(forTimeInterval: delay) }
            do {
                if try isAttached(unmounted: unmountedOnly, until: deadline) {
                    guard !detachAccepted else { continue }
                    var root = stat()
                    if !unmountedOnly, lstat(mountPoint.path, &root) == 0, root.st_dev == deviceID {
                        if unmount(mountPoint.path, 0) != 0 {
                            // VirtioFS can retain read handles after the guest
                            // loses the share. Only the private copy may be
                            // discarded. Never force a disk or snapshot off.
                            guard errno == EBUSY, disposableShare,
                                  try isAttached(until: deadline),
                                  lstat(mountPoint.path, &root) == 0, root.st_dev == deviceID,
                                  unmount(mountPoint.path, MNT_FORCE) == 0 else { continue }
                        }
                    }
                    guard try isAttached(unmounted: true, until: deadline) else { continue }
                    try Self.run(Self.hdiutil, ["detach", "-quiet", device], until: deadline)
                    detachAccepted = true
                    guard try !isAttached(until: deadline) else { continue }
                }
                try Self.removePlaceholder(mountPoint, placeholder)
                return
            } catch {
                continue
            }
        }
        throw LabError("专用内存盘未能卸载。请关闭占用它的程序并重试。")
    }
}

import CryptoKit
import Darwin
import Foundation

let backupChanged = LabError("备份文件、系统盘或目录已更改，或无法安全访问。")
let backupInvalid = LabError("加密备份格式、身份或完整性校验失败。")
struct BackupCleanupFailure: LocalizedError {
    // Don't lose a cancellation or authorization failure if cleanup also fails.
    var cause: Error?

    static func cleanUp(after cause: Error, _ cleanup: () throws -> Void) throws -> Never {
        do { try cleanup() }
        catch { throw BackupCleanupFailure(cause: cause) }
        throw cause
    }

    var errorDescription: String? {
        "无法确认备份暂存项已清理。请退出应用，核对导出目录或工作区目录。仅将确认未完成的暂存项移出并保留，无法确认时请勿移动或删除。"
    }
}

private let flags = O_NOFOLLOW_ANY | O_CLOEXEC | O_NONBLOCK

func sameBackupItem(_ lhs: stat, _ rhs: stat) -> Bool {
    lhs.st_dev == rhs.st_dev && lhs.st_ino == rhs.st_ino && lhs.st_gen == rhs.st_gen
}

func sameBackupVersion(_ lhs: stat, _ rhs: stat) -> Bool {
    sameBackupItem(lhs, rhs) && lhs.st_size == rhs.st_size && lhs.st_mode == rhs.st_mode &&
        lhs.st_mtimespec.tv_sec == rhs.st_mtimespec.tv_sec && lhs.st_mtimespec.tv_nsec == rhs.st_mtimespec.tv_nsec &&
        lhs.st_ctimespec.tv_sec == rhs.st_ctimespec.tv_sec && lhs.st_ctimespec.tv_nsec == rhs.st_ctimespec.tv_nsec
}

final class BackupDirectory {
    let url: URL
    let fd: Int32
    let info: stat

    init(_ url: URL) throws {
        let descriptor = open(url.path, flags | O_RDONLY | O_DIRECTORY)
        guard descriptor >= 0 else { throw backupChanged }
        var value = stat(), volume = statfs()
        guard fstat(descriptor, &value) == 0, value.st_uid == geteuid(), value.st_mode & 0o022 == 0,
              value.st_flags & UInt32(SF_DATALESS) == 0, fstatfs(descriptor, &volume) == 0,
              volume.f_flags & UInt32(MNT_LOCAL | MNT_IGNORE_OWNERSHIP) == UInt32(MNT_LOCAL),
              !FileManager.default.isUbiquitousItem(at: url) else {
            close(descriptor)
            throw backupChanged
        }
        self.url = url
        fd = descriptor
        info = value
    }

    deinit { close(fd) }

    static func selected(_ url: URL, outside root: BackupDirectory) throws -> BackupDirectory {
        let path = url.path
        let components = path.utf8.dropFirst().split(separator: 47, omittingEmptySubsequences: false)
        let suffix = ".gabackup".utf8
        guard url.isFileURL, url.baseURL == nil, (url.host ?? "").isEmpty || url.host == "localhost",
              url.query == nil, url.fragment == nil, url.user == nil, url.port == nil, !url.hasDirectoryPath,
              path.utf8.first == 47, path.utf8.count <= 1023, !path.utf8.contains(58), !path.utf8.contains(92),
              let leaf = components.last, leaf.count > suffix.count, leaf.suffix(suffix.count).elementsEqual(suffix),
              leaf.elementsEqual(url.lastPathComponent.utf8),
              path.utf8.elementsEqual(url.path(percentEncoded: false).utf8),
              !path.unicodeScalars.contains(where: {
                  [.control, .format, .lineSeparator, .paragraphSeparator].contains($0.properties.generalCategory)
              }),
              components.allSatisfy({ bytes in
                  let part = String(decoding: bytes, as: UTF8.self)
                  return !bytes.isEmpty && part != "." && part != ".." && bytes.count <= 255 &&
                      !["mobile documents", "cloudstorage"].contains(part.lowercased())
              }) else { throw LabError("请选择本地 .gabackup 文件。") }
        let parent = try BackupDirectory(url.deletingLastPathComponent())
        // Also reject aliases for the library (case variants and APFS firmlinks).
        var ancestor = parent.url
        while ancestor.path != "/" {
            var entry = stat()
            guard lstat(ancestor.path, &entry) == 0, !sameBackupItem(root.info, entry),
                  entry.st_mode & S_IFMT == S_IFDIR, !FileManager.default.isUbiquitousItem(at: ancestor)
            else { throw backupChanged }
            ancestor.deleteLastPathComponent()
        }
        return parent
    }

    func verify() throws {
        guard sameBackupItem(try BackupDirectory(url).info, info) else { throw backupChanged }
    }

    // No Foundation resource lookups, file reads or callbacks under PhonePower.
    func verifyPath() throws {
        let current = open(url.path, flags | O_RDONLY | O_DIRECTORY)
        guard current >= 0 else { throw backupChanged }
        defer { close(current) }
        var item = stat()
        guard fstat(current, &item) == 0, sameBackupItem(item, info),
              item.st_mode == info.st_mode, item.st_uid == geteuid(),
              item.st_flags & UInt32(SF_DATALESS) == 0 else { throw backupChanged }
    }

    func entry(_ leaf: String) throws -> stat? {
        var item = stat()
        guard fstatat(fd, leaf, &item, AT_SYMLINK_NOFOLLOW) == 0 else {
            if errno == ENOENT { return nil }
            throw backupChanged
        }
        guard item.st_dev == info.st_dev, item.st_mode & S_IFMT == S_IFREG, item.st_nlink == 1,
              item.st_uid == geteuid(), item.st_flags & UInt32(SF_DATALESS) == 0 else { throw backupChanged }
        return item
    }

    func requireNew(_ leaf: String) throws {
        guard try entry(leaf) == nil else { throw LabError("备份目标已存在，不会覆盖。") }
    }

    func rename(_ leaf: String, to name: String) throws {
        guard renameatx_np(fd, leaf, fd, name, UInt32(RENAME_EXCL | RENAME_NOFOLLOW_ANY)) == 0 else {
            throw LabError("无法发布备份或工作区，不会覆盖已有内容。")
        }
    }

    func sync() throws {
        guard fsync(fd) == 0 else { throw LabError("无法确认目录已同步，请核对文件。") }
    }
}

// Capture before validating. Directory versions cover new, removed or renamed
// entries. File versions additionally catch in-place edits to the same inode.
struct BackupBoundary {
    private let directory: BackupDirectory
    private let version: stat
    private let entries: [(String, stat)]

    init(_ directory: BackupDirectory, files: [String]) throws {
        self.directory = directory
        var value = stat()
        guard fstat(directory.fd, &value) == 0, sameBackupItem(value, directory.info) else { throw backupChanged }
        version = value
        entries = try files.compactMap { name in
            try directory.entry(name).map { (name, $0) }
        }
    }

    // The full restoreNames scan (including legacy image checks) runs outside
    // the power lock. Commit only checks that its inputs are still the same.
    static func catalog(_ root: BackupDirectory, excluding staging: URL) throws -> [BackupBoundary] {
        var boundaries = [try BackupBoundary(root, files: ["machine.lock", "phone.pin"])]
        for leaf in try FileManager.default.contentsOfDirectory(atPath: root.url.path) {
            let url = root.url.appending(path: leaf, directoryHint: .isDirectory)
            if url == staging { continue }
            var entry = stat()
            guard fstatat(root.fd, leaf, &entry, AT_SYMLINK_NOFOLLOW) == 0 else { throw backupChanged }
            if entry.st_mode & S_IFMT == S_IFDIR {
                let directory = try BackupDirectory(url)
                boundaries.append(try BackupBoundary(directory, files: ["Settings.json", "SettingsRequired",
                    PhoneStorage.sessionFileName, PhoneStorage.localFileName, PhoneStorage.fileName]))
            }
        }
        return boundaries
    }

    func verify() throws {
        try directory.verifyPath()
        for (leaf, original) in entries {
            guard let current = try directory.entry(leaf), sameBackupVersion(original, current)
            else { throw backupChanged }
        }
        var current = stat()
        guard fstat(directory.fd, &current) == 0, sameBackupVersion(current, version) else { throw backupChanged }
    }
}

final class BackupFile {
    let directory: BackupDirectory
    let leaf: String
    let handle: FileHandle
    var fd: Int32 { handle.fileDescriptor }
    private(set) var stamp: stat

    init(_ directory: BackupDirectory, _ leaf: String, creating: Bool = false, exclusive: Bool = false) throws {
        let before = try directory.entry(leaf)
        guard creating == (before == nil) else { throw backupChanged }
        let mode = creating ? O_CREAT | O_EXCL | O_RDWR : O_RDONLY
        let descriptor = openat(directory.fd, leaf, mode | flags | (exclusive ? O_EXLOCK : 0), 0o600)
        guard descriptor >= 0 else { throw backupChanged }
        handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        self.directory = directory
        self.leaf = leaf
        var value = stat()
        guard fstat(descriptor, &value) == 0 else {
            if creating { throw BackupCleanupFailure() }
            throw backupChanged
        }
        stamp = value
        do {
            if let before {
                guard sameBackupVersion(before, value) else { throw backupChanged }
            } else {
                guard value.st_size == 0, value.st_mode & 0o7777 == 0o600 else { throw backupChanged }
            }
            try verify()
        } catch {
            if creating { try removeOwned() }
            throw error
        }
    }

    func verify() throws {
        try directory.verify()
        try verifyEntry()
    }

    func verifyEntry() throws {
        guard let entry = try directory.entry(leaf), sameBackupVersion(stamp, entry) else { throw backupChanged }
    }

    func finish() throws {
        try handle.synchronize()
        var value = stat()
        guard fstat(fd, &value) == 0, sameBackupItem(value, stamp),
              value.st_mode & 0o7777 == 0o600 else { throw backupChanged }
        stamp = value
        try verify()
    }

    func removeOwned() throws {
        guard let item = try? directory.entry(leaf), sameBackupItem(stamp, item),
              unlinkat(directory.fd, leaf, 0) == 0 else { throw BackupCleanupFailure() }
    }

    func read(_ count: Int) throws -> Data {
        guard let bytes = try handle.read(upToCount: count), bytes.count == count else { throw backupInvalid }
        return bytes
    }
}

// No plaintext is ever written to a named temporary file. As in TransferWire,
// unlink the empty inode first, then prepare the verified configuration.
private func anonymousSettings(in folder: BackupDirectory, data: Data) throws -> FileHandle {
    let leaf = ".config-\(UUID().uuidString)"
    let fd = openat(folder.fd, leaf, flags | O_CREAT | O_EXCL | O_RDWR, 0)
    guard fd >= 0 else { throw backupChanged }
    let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    var item = stat()
    guard fstat(fd, &item) == 0, let named = try? folder.entry(leaf), sameBackupItem(item, named),
          unlinkat(folder.fd, leaf, 0) == 0 else { throw BackupCleanupFailure() }
    guard fstat(fd, &item) == 0, item.st_nlink == 0, item.st_size == 0, fchmod(fd, 0o600) == 0
    else { throw backupChanged }
    try file.write(contentsOf: data)
    try file.synchronize()
    try file.seek(toOffset: 0)
    guard try file.read(upToCount: data.count + 1) == data else { throw backupChanged }
    return file
}

final class BackupStaging {
    let root: BackupDirectory
    let folder: BackupDirectory
    private var files = [BackupFile]()
    private var settings: FileHandle?
    private var movedTo: String?
    private(set) var published = false

    init(_ root: BackupDirectory, opening: (URL) throws -> BackupDirectory = BackupDirectory.init) throws {
        self.root = root
        let leaf = "Restore-\(UUID().uuidString)"
        guard mkdirat(root.fd, leaf, 0o700) == 0 else { throw backupChanged }
        var created = stat()
        guard fstatat(root.fd, leaf, &created, AT_SYMLINK_NOFOLLOW) == 0,
              created.st_mode & S_IFMT == S_IFDIR, created.st_uid == geteuid(), created.st_dev == root.info.st_dev
        else { throw BackupCleanupFailure() }
        do {
            folder = try opening(root.url.appending(path: leaf, directoryHint: .isDirectory))
            guard sameBackupItem(created, folder.info) else { throw backupChanged }
            try verify()
        } catch {
            try Self.removeEmpty(root, leaf: leaf, expected: created)
            throw error
        }
    }

    private static func removeEmpty(_ root: BackupDirectory, leaf: String, expected: stat) throws {
        var current = stat()
        guard fstatat(root.fd, leaf, &current, AT_SYMLINK_NOFOLLOW) == 0, sameBackupItem(current, expected),
              unlinkat(root.fd, leaf, AT_REMOVEDIR) == 0 else { throw BackupCleanupFailure() }
    }

    func create(_ name: String, contents: Data? = nil) throws -> BackupFile {
        let file = try BackupFile(folder, name, creating: true)
        files.append(file)
        if let contents {
            try file.handle.write(contentsOf: contents)
            try file.finish()
            try file.handle.seek(toOffset: 0)
            guard file.stamp.st_size == contents.count,
                  try contents.isEmpty || file.read(contents.count) == contents else { throw backupChanged }
        }
        return file
    }

    func prepareSettings(_ data: Data) throws {
        settings = try anonymousSettings(in: folder, data: data)
        try folder.sync()
    }

    func verify() throws {
        try root.verify()
        try folder.verify()
        guard folder.info.st_dev == root.info.st_dev, folder.info.st_mode & 0o7777 == 0o700,
              try FileManager.default.contentsOfDirectory(atPath: folder.url.path).sorted() == files.map(\.leaf).sorted()
        else { throw backupChanged }
        for file in files { try file.verify() }
    }

    private func matches(_ name: String) -> Bool {
        var current = stat()
        return fstatat(root.fd, name, &current, AT_SYMLINK_NOFOLLOW) == 0 && sameBackupItem(current, folder.info)
    }

    func commit(to target: URL, boundary: BackupBoundary) throws {
        guard !published, movedTo == nil, let settings else { throw PhoneError.order }
        for file in files { try file.verifyEntry() }
        try boundary.verify()
        // Move ciphertext first. A UUID bundle without Settings.json is never
        // bootable. Only the final atomic, no-clobber clone makes it usable.
        let name = target.lastPathComponent
        try root.rename(folder.url.lastPathComponent, to: name)
        movedTo = name
        var item = stat()
        guard matches(name), fstat(settings.fileDescriptor, &item) == 0, item.st_nlink == 0,
              fclonefileat(settings.fileDescriptor, folder.fd, "Settings.json",
                           UInt32(CLONE_NOFOLLOW_ANY | CLONE_NOOWNERCOPY)) == 0 else { throw backupChanged }
        published = true
    }

    func cancel() throws {
        guard !published else { return }
        let leaf = folder.url.lastPathComponent
        if let movedTo {
            guard matches(movedTo), (try? root.rename(movedTo, to: leaf)) != nil else {
                throw BackupCleanupFailure()
            }
        }
        guard matches(leaf) else { throw BackupCleanupFailure() }
        var failed = false
        for file in files {
            do { try file.removeOwned() } catch { failed = true }
        }
        guard !failed else { throw BackupCleanupFailure() }
        try Self.removeEmpty(root, leaf: leaf, expected: folder.info)
    }
}

func backupBytes<T: FixedWidthInteger>(_ value: T) -> Data {
    withUnsafeBytes(of: value.bigEndian) { Data($0) }
}

// Payload is a sequence of UInt32 BE block indices followed by exactly 64 KiB.
// Omit every zero block, even when allocated. This gives one representation
// per logical image independent of APFS extent layout or allocation history.
enum BackupPayload {
    static let size = PhoneStorage.sessionFileSize
    private static let block: Int64 = 64 * 1024
    private static let record = block + 4
    private static let zero = Data(count: Int(block))

    // Darwin lseek(2): only ENXIO from SEEK_DATA denotes the final hole.
    // Never fall back to a linear scan on a filesystem without hole support.
    static func pack(_ disk: BackupFile, into archive: BackupFile? = nil,
                     check: () throws -> Void, progress: (Double) -> Void) throws -> Data {
        guard disk.stamp.st_size == size, fpathconf(disk.fd, _PC_MIN_HOLE_SIZE) > 0 else {
            throw LabError("系统盘大小异常或不支持稀疏文件。")
        }
        var hash = SHA256()
        var offset: Int64 = 0
        var occupied: Int64 = 0
        guard disk.stamp.st_blocks > 0, disk.stamp.st_blocks <= Int64.max / 512 else { throw backupInvalid }
        let allocated = disk.stamp.st_blocks * 512
        var emitted = false
        var last = 0.0
        while offset < size {
            try check()
            let start = lseek(disk.fd, offset, SEEK_DATA)
            if start == -1 && errno == ENXIO { break }
            guard start >= offset, start < size else { throw backupChanged }
            let end = lseek(disk.fd, start, SEEK_HOLE)
            guard end > start, end <= size else { throw backupChanged }
            occupied += end - start
            guard occupied <= allocated else { throw backupChanged }
            offset = start / block * block
            try disk.handle.seek(toOffset: UInt64(offset))
            while offset < end {
                try autoreleasepool {
                    if offset % (1 << 20) == 0 { try check() }
                    let bytes = try disk.read(Int(block))
                    if bytes != zero {
                        let index = backupBytes(UInt32(offset / block))
                        hash.update(data: index)
                        hash.update(data: bytes)
                        try archive?.handle.write(contentsOf: index)
                        try archive?.handle.write(contentsOf: bytes)
                        emitted = true
                    }
                }
                offset += block
                // SEEK_DATA skips the unallocated ranges. Show work on the
                // occupied extents, independent of where they sit on disk.
                let processed = occupied - max(0, end - offset)
                let fraction = Double(processed) / Double(allocated)
                if fraction < 1, fraction - last >= 0.001 { progress(fraction); last = fraction }
            }
        }
        guard emitted else { throw backupInvalid }
        progress(1)
        try check()
        try disk.verify()
        return Data(hash.finalize())
    }

    static func unpack(_ archive: BackupFile, into disk: BackupFile? = nil,
                       check: () throws -> Void, progress: (Double) -> Void) throws -> Data {
        let length = archive.stamp.st_size - Int64(try archive.handle.offset())
        guard length > 0, length % record == 0, length / record <= size / block else { throw backupInvalid }
        let count = Int(length / record)
        var hash = SHA256()
        var previous: Int64 = -1
        for ordinal in 0..<count {
            if ordinal % 16 == 0 { try check() }
            if ordinal % max(1, count / 1000) == 0 { progress(Double(ordinal) / Double(count)) }
            try autoreleasepool {
                let encoded = try archive.read(4)
                let index = Int64(encoded.withUnsafeBytes { UInt32(bigEndian: $0.loadUnaligned(as: UInt32.self)) })
                guard index > previous, index < size / block else { throw backupInvalid }
                let bytes = try archive.read(Int(block))
                guard bytes != zero else { throw backupInvalid }
                hash.update(data: encoded)
                hash.update(data: bytes)
                try disk?.handle.seek(toOffset: UInt64(index * block))
                try disk?.handle.write(contentsOf: bytes)
                previous = index
            }
        }
        progress(1)
        try check()
        try archive.verify()
        return Data(hash.finalize())
    }
}

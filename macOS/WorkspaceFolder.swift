import CryptoKit
import Darwin
import Foundation
import Virtualization

// Keep the selected directory open for the entire approval and exposure. The
// approval identifies this root, not an immutable snapshot of its contents.
final class WorkspaceFolder {
    static let monitorHelper = "工作区监测.app"
    static let helper = "工作区文件传输.app"
    static let setupHelper = "工作区设置.app"
    let url: URL
    let name: String
    let identity: Data
    var destination: String { "/My Shared Files/" + name }
    fileprivate let handle: Int32
    fileprivate let device: dev_t
    private let inode: ino_t
    private static let flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW_ANY | O_NONBLOCK

    init(url: URL, excluding library: URL) throws {
        let path = url.path
        let name = url.lastPathComponent
        let lower = path.lowercased() + "/"
        guard url.isFileURL, url.host == nil || url.host == "" || url.host == "localhost",
              url.user == nil, url.password == nil, url.port == nil, url.query == nil, url.fragment == nil,
              let decoded = url.path(percentEncoded: true).removingPercentEncoding,
              decoded.utf8.elementsEqual(path.utf8) || decoded.utf8.elementsEqual((path + "/").utf8),
              path.hasPrefix("/"), path != "/", !path.utf8.contains(0), !name.isEmpty,
              path.utf8.dropFirst().split(separator: 47, omittingEmptySubsequences: false).allSatisfy({
                  !$0.isEmpty && !$0.elementsEqual(".".utf8) && !$0.elementsEqual("..".utf8)
              }),
              name.lowercased() != Self.helper.lowercased(), name.lowercased() != Self.setupHelper.lowercased(),
              name.lowercased() != Self.monitorHelper.lowercased(),
              !lower.contains("/library/cloudstorage/"), !lower.contains("/library/mobile documents/"),
              !FileManager.default.isUbiquitousItem(at: url) else { throw Self.invalid }
        try VZMultipleDirectoryShare.validateName(name)
        let properties = try url.resourceValues(forKeys: [.isDirectoryKey, .isPackageKey, .isSymbolicLinkKey,
            .volumeIsInternalKey, .volumeIsRemovableKey, .volumeIsLocalKey, .volumeIsEjectableKey, .isVolumeKey])
        guard properties.isDirectory == true, properties.isPackage == false, properties.isSymbolicLink == false,
              properties.volumeIsInternal == true, properties.volumeIsLocal == true, properties.isVolume == false,
              properties.volumeIsRemovable == false, properties.volumeIsEjectable == false else { throw Self.invalid }
        let fd = open(path, Self.flags)
        guard fd >= 0 else { throw Self.invalid }
        var accepted = false
        defer { if !accepted { Darwin.close(fd) } }
        var root = stat(), protected = stat()
        guard fstat(fd, &root) == 0, stat(library.path, &protected) == 0, root.st_dev == protected.st_dev,
              try !Self.contains(root, in: library), try !Self.contains(protected, in: url),
              Self.hasNoMounts(under: path) else { throw Self.invalid }
        self.url = url
        self.name = name
        handle = fd
        device = root.st_dev
        inode = root.st_ino
        let id = "\(root.st_dev)/\(root.st_ino)/\(root.st_birthtimespec.tv_sec)/\(root.st_birthtimespec.tv_nsec)"
        identity = Data(SHA256.hash(data: Data(id.utf8)))
        accepted = true
    }

    deinit { Darwin.close(handle) }

    private static var invalid: LabError { LabError("请选择本机内置磁盘上、工作区存储目录以外的独立文件夹。") }

    // Compare filesystem identities as APFS can expose a path under multiple names.
    private static func contains(_ root: stat, in child: URL) throws -> Bool {
        var url = child
        while true {
            var info = stat()
            guard stat(url.path, &info) == 0 else { throw invalid }
            if root.st_dev == info.st_dev && root.st_ino == info.st_ino { return true }
            if url.path == "/" { return false }
            url.deleteLastPathComponent()
        }
    }

    private static func hasNoMounts(under path: String) -> Bool {
        var table: UnsafeMutablePointer<statfs>?
        let count = getmntinfo_r_np(&table, MNT_NOWAIT)
        guard count > 0, let table else { return false }
        defer { free(table) }
        let base = path.lowercased()
        for i in 0..<Int(count) {
            let point = withUnsafeBytes(of: table[i].f_mntonname) {
                String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self).lowercased()
            }
            if point == base || point.hasPrefix(base + "/") { return false }
        }
        return true
    }

    var current: Bool {
        let fd = open(url.path, Self.flags)
        guard fd >= 0 else { return false }
        defer { Darwin.close(fd) }
        var info = stat()
        return fstat(fd, &info) == 0 && device == info.st_dev && inode == info.st_ino &&
            Self.hasNoMounts(under: url.path)
    }
}

// A reservation is created before starting the worker. This covers a lock
// during RAM volume allocation as well as retirement of an attached view.
final class WorkspaceFolderCleanup: @unchecked Sendable {
    private let jobs = DispatchGroup()
    private let lock = NSLock()
    private var failures: [PlatformCleanupFailure] = []

    var pending: Bool {
        jobs.wait(timeout: .now()) != .success || lock.withLock { !failures.isEmpty }
    }

    final class Reservation: @unchecked Sendable {
        private let owner: WorkspaceFolderCleanup
        private let failed: () -> Void
        private var volume: PlatformRAMDirectory?

        init(_ owner: WorkspaceFolderCleanup, failed: @escaping () -> Void) {
            self.owner = owner
            self.failed = failed
            owner.jobs.enter()
        }

        fileprivate func allocate(_ capacity: UInt64) throws -> PlatformRAMDirectory {
            guard volume == nil else { throw LabError("共享内存盘已分配。") }
            do {
                let ram = try PlatformRAMDirectory(shareCapacity: capacity)
                volume = ram
                return ram
            } catch let error as PlatformCleanupFailure {
                owner.record(error)
                failed()
                throw error
            }
        }

        deinit {
            DispatchQueue.global(qos: .userInitiated).async { [owner, volume, failed] in
                defer { owner.jobs.leave() }
                guard let volume else { return }
                do { try volume.close(removing: []) }
                catch {
                    owner.record(PlatformCleanupFailure { try volume.close(removing: []) })
                    failed()
                }
            }
        }
    }

    func record(_ failure: PlatformCleanupFailure) {
        lock.withLock { failures.append(failure) }
    }

    // Called on the same cleanup worker as the guest disk and snapshot.
    func drain() throws {
        jobs.wait()
        let retired = lock.withLock { () -> [PlatformCleanupFailure] in
            defer { failures.removeAll() }
            return failures
        }
        for item in retired {
            do { try item.retryDetach() }
            catch { record(item) }
        }
        if let failure = lock.withLock({ failures.first }) { throw failure }
    }
}

// VZ accepts a directory URL, with no option to restrict a lookup to a
// particular volume. Give it a private RAM view, never the source tree.
// Only this worker can publish entries. Every source read uses a checked fd.
final class WorkspaceFolderMirror: @unchecked Sendable {
    let source: WorkspaceFolder
    private let reservation: WorkspaceFolderCleanup.Reservation
    private let ram: PlatformRAMDirectory
    private let view: Int32
    let url: URL
    private let worker = DispatchQueue(label: "lab.folder.mirror", qos: .utility)
    private let state = NSLock()
    private var stopped = false
    private var versions: [String: Version] = [:]
    private static let invalid = LabError("无法安全读取共享目录或内存盘空间不足。请改为单次导入。")
    private static let flags = O_RDONLY | O_NOFOLLOW_ANY | O_CLOEXEC | O_NONBLOCK
    static var capacity: UInt64 {
        min(ProcessInfo.processInfo.physicalMemory / 16, MachineStore.guestSnapshotCapacity)
    }

    private struct Version: Equatable {
        let inode: ino_t
        let size: off_t
        let seconds: Int
        let fraction: Int
        let directory: Bool

        init(_ info: stat) {
            inode = info.st_ino
            size = info.st_size
            seconds = info.st_ctimespec.tv_sec
            fraction = info.st_ctimespec.tv_nsec
            directory = info.st_mode & S_IFMT == S_IFDIR
        }
    }

    init(_ source: WorkspaceFolder, reservation: WorkspaceFolderCleanup.Reservation, check: () throws -> Void) throws {
        try check()
        guard source.current else { throw Self.invalid }
        self.source = source
        self.reservation = reservation
        let ram = try reservation.allocate(Self.capacity)
        guard mkdirat(ram.descriptor, "View", 0o700) == 0 else {
            throw Self.invalid
        }
        let fd = openat(ram.descriptor, "View", Self.flags | O_DIRECTORY)
        guard fd >= 0 else {
            throw Self.invalid
        }
        self.ram = ram
        view = fd
        url = ram.folder.appending(path: "View", directoryHint: .isDirectory)
        try refresh(check: check)
    }

    deinit { Darwin.close(view) }

    func stop() { state.withLock { stopped = true } }
    var live: Bool { state.withLock { !stopped } }

    func monitor(allowed: @escaping () -> Bool, failed: @escaping () -> Void) {
        worker.asyncAfter(deadline: .now() + .milliseconds(750)) { [weak self] in
            guard let self, live else { return }
            do {
                try refresh {
                    guard self.live, allowed() else { throw Self.invalid }
                }
                if live { monitor(allowed: allowed, failed: failed) }
            } catch {
                if live { failed() }
            }
        }
    }

    // Serialized initial population and subsequent refreshes. Never follow
    // links, enter another filesystem, or ask a provider to download a file.
    func refresh(check: () throws -> Void) throws {
        try check()
        try ram.verify()
        var viewInfo = stat()
        guard source.current, fstat(view, &viewInfo) == 0, viewInfo.st_dev == ram.deviceID else { throw Self.invalid }
        var next: [String: Version] = [:]
        var names = Set<String>()
        var pending = [""]
        while let path = pending.popLast() {
            try check()
            let fd = openat(source.handle, path.isEmpty ? "." : path, Self.flags | O_DIRECTORY)
            if fd < 0 && errno == ENOENT { continue }
            guard fd >= 0 else { throw Self.invalid }
            var parent = stat()
            guard fstat(fd, &parent) == 0, parent.st_dev == source.device,
                  path.isEmpty || parent.st_ino == next[path]?.inode, let stream = fdopendir(fd) else {
                Darwin.close(fd)
                throw Self.invalid
            }
            defer { closedir(stream) }
            while true {
                errno = 0
                guard let entry = readdir(stream) else {
                    if errno != 0 { throw Self.invalid }
                    break
                }
                let length = Int(entry.pointee.d_namlen)
                guard length > 0, length < MAXPATHLEN else { throw Self.invalid }
                let name = try withUnsafePointer(to: &entry.pointee.d_name) { pointer -> String in
                    let bytes = UnsafeRawBufferPointer(start: pointer, count: length)
                    guard let name = String(bytes: bytes, encoding: .utf8),
                          !bytes.contains(0), !bytes.contains(47) else { throw Self.invalid }
                    return name
                }
                if name == "." || name == ".." { continue }
                var info = stat()
                if fstatat(fd, name, &info, AT_SYMLINK_NOFOLLOW) != 0 {
                    if errno == ENOENT { continue }
                    throw Self.invalid
                }
                guard info.st_dev == source.device else { throw Self.invalid }
                let version = Version(info)
                guard version.directory || (info.st_mode & S_IFMT == S_IFREG && info.st_nlink == 1),
                      info.st_flags & UInt32(SF_DATALESS) == 0 else { continue }
                let child = path.isEmpty ? name : path + "/" + name
                guard child.utf8.count < MAXPATHLEN, names.insert(child.lowercased()).inserted else { throw Self.invalid }
                next[child] = version
                if version.directory { pending.append(child) }
            }
        }
        try check()
        guard source.current else { throw Self.invalid }
        for path in versions.keys.sorted(by: { $0.utf8.count > $1.utf8.count }) {
            guard let old = versions[path], old.directory != next[path]?.directory else { continue }
            try check()
            try inView(path) { parent, name in
                guard unlinkat(parent, name, old.directory ? AT_REMOVEDIR : 0) == 0 else { throw Self.invalid }
            }
            versions[path] = nil
        }
        for path in next.keys.sorted(by: { $0.utf8.count < $1.utf8.count }) {
            guard let version = next[path], versions[path] != version else { continue }
            try check()
            if version.directory {
                if versions[path] == nil {
                    try inView(path) { parent, name in
                        guard mkdirat(parent, name, 0o700) == 0 else { throw Self.invalid }
                    }
                }
            } else if try !copy(path, version, check: check) { continue }
            versions[path] = version
        }
        try check()
        try ram.verify()
        guard source.current else { throw Self.invalid }
    }

    private func inView(_ path: String, _ work: (Int32, String) throws -> Void) throws {
        let bytes = path.utf8
        guard let slash = bytes.lastIndex(of: 47) else { return try work(view, path) }
        let parent = String(decoding: bytes[..<slash], as: UTF8.self)
        let fd = openat(view, parent, Self.flags | O_DIRECTORY)
        guard fd >= 0 else { throw Self.invalid }
        defer { Darwin.close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_dev == ram.deviceID else { throw Self.invalid }
        try work(fd, String(decoding: bytes[bytes.index(after: slash)...], as: UTF8.self))
    }

    private func copy(_ path: String, _ version: Version, check: () throws -> Void) throws -> Bool {
        let input = openat(source.handle, path, Self.flags)
        if input < 0 && errno == ENOENT { return false }
        guard input >= 0 else { throw Self.invalid }
        defer { Darwin.close(input) }
        func matches(_ info: stat) -> Bool {
            info.st_dev == source.device && info.st_mode & S_IFMT == S_IFREG && info.st_nlink == 1 &&
                info.st_flags & UInt32(SF_DATALESS) == 0 && Version(info) == version
        }
        var info = stat()
        guard fstat(input, &info) == 0, matches(info) else { return false }
        let temporary = UUID().uuidString
        let output = openat(ram.descriptor, temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW_ANY | O_CLOEXEC, 0o600)
        guard output >= 0 else { throw Self.invalid }
        defer {
            Darwin.close(output)
            unlinkat(ram.descriptor, temporary, 0)
        }
        var buffer = Data(count: 256 << 10)
        defer { buffer.wipeBlock() }
        var remaining = version.size
        while remaining > 0 {
            try check()
            let count = buffer.withUnsafeMutableBytes { Darwin.read(input, $0.baseAddress, min($0.count, Int(remaining))) }
            if count == 0 { return false }
            guard count > 0, buffer.withUnsafeBytes({ Darwin.write(output, $0.baseAddress, count) }) == count
            else { throw Self.invalid }
            remaining -= off_t(count)
        }
        try check()
        guard fstat(input, &info) == 0, matches(info),
              fstatat(source.handle, path, &info, AT_SYMLINK_NOFOLLOW) == 0, matches(info) else { return false }
        try inView(path) { parent, name in
            try check()
            guard renameat(ram.descriptor, temporary, parent, name) == 0 else { throw Self.invalid }
        }
        return true
    }
}

// Access only on the VM queue. Never put a user URL into the persistent
// configuration. Restores always start with just the signed guest utility.
final class WorkspaceFolderShare {
    private var active: (device: VZVirtioFileSystemDevice, original: VZMultipleDirectoryShare, mirror: WorkspaceFolderMirror)?

    func expose(_ mirror: WorkspaceFolderMirror, on device: VZVirtioFileSystemDevice, allowed: () -> Bool) -> Bool {
        let folder = mirror.source
        guard active == nil, let original = device.share as? VZMultipleDirectoryShare,
              original.directories[WorkspaceFolder.helper]?.isReadOnly == true,
              original.directories.allSatisfy({ name, item in
                  item.isReadOnly && (name == WorkspaceFolder.helper || name == WorkspaceFolder.setupHelper || name == WorkspaceFolder.monitorHelper)
              }),
              mirror.live, folder.current, allowed() else { return false }
        var directories = original.directories
        directories[folder.name] = VZSharedDirectory(url: mirror.url, readOnly: true)
        let combined = VZMultipleDirectoryShare(directories: directories)
        active = (device, original, mirror)
        guard allowed() else { active = nil; return false }
        device.share = combined
        guard device.share === combined, folder.current, allowed() else {
            _ = remove()
            return false
        }
        return true
    }

    func exposes(_ folder: WorkspaceFolder) -> Bool { active?.mirror.source === folder }

    func remove() -> Bool {
        guard let previous = active else { return true }
        previous.mirror.stop()
        previous.device.share = previous.original
        guard previous.device.share === previous.original else {
            previous.device.share = nil
            return false
        }
        active = nil
        return true
    }
}

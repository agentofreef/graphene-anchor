import Darwin
import Foundation

final class SessionSnapshot {
    private enum State {
        case empty
        case saving(String)
        case sealed(String, FileHandle, stat)
        case invalid(String)
        case closed
    }

    private static let insufficient = LabError("快照临时卷可用空间不足，无法保存或恢复快照。")
    private static let invalid = LabError("无法确认本次会话的内存快照，不能恢复。")
    private let volume: PlatformRAMDirectory
    private let memorySize: UInt64
    private let capacity: UInt64
    private let lock = NSLock()
    private var state = State.empty

    static func requiredCapacity(for memorySize: UInt64) throws -> UInt64 {
        guard memorySize > 0, memorySize <= MachineStore.guestMemorySize,
              memorySize.isMultiple(of: UInt64(getpagesize())) else { throw LabError("虚拟机内存配置无效。") }
        return SnapshotBudget.capacity(for: memorySize)
    }

    init(memorySize: UInt64) throws {
        self.memorySize = memorySize
        capacity = try Self.requiredCapacity(for: memorySize)
        // Prepare the empty volume before the bounded freeze operation. Its file
        // capacity does not set a minimum amount of free RAM on the host.
        volume = try PlatformRAMDirectory(snapshotCapacity: capacity)
    }

    deinit {
        if case .closed = state { return }
        try? close()
    }

    private func requireMissing(_ name: String) throws {
        var attributes = stat()
        guard fstatat(volume.descriptor, name, &attributes, AT_SYMLINK_NOFOLLOW) == -1,
              errno == ENOENT else { throw Self.invalid }
    }

    func destination() throws -> URL {
        try lock.withLock {
            guard case .empty = state else { throw Self.invalid }
            try volume.verify()
            var filesystem = statfs()
            guard fstatfs(volume.descriptor, &filesystem) == 0, filesystem.f_bsize > 0 else { throw Self.invalid }
            guard filesystem.f_bavail > memorySize / UInt64(filesystem.f_bsize) else { throw Self.insufficient }
            let name = UUID().uuidString + ".vzvmsave"
            try requireMissing(name)
            state = .saving(name)
            return volume.folder.appending(path: name, directoryHint: .notDirectory)
        }
    }

    private func metadata(_ name: String) throws -> stat {
        var attributes = stat()
        guard fstatat(volume.descriptor, name, &attributes, AT_SYMLINK_NOFOLLOW) == 0,
              attributes.st_dev == volume.deviceID, attributes.st_mode & S_IFMT == S_IFREG,
              attributes.st_uid == geteuid(), attributes.st_nlink == 1, attributes.st_mode & 0o7022 == 0,
              attributes.st_size > 0, attributes.st_size <= capacity else { throw Self.invalid }
        return attributes
    }

    private func validate(_ name: String, file: FileHandle, original: stat) throws {
        try volume.verify()
        var pinned = stat()
        let current = try metadata(name)
        guard fstat(file.fileDescriptor, &pinned) == 0, pinned.st_dev == original.st_dev,
              pinned.st_ino == original.st_ino, pinned.st_nlink == 1,
              current.st_ino == original.st_ino, current.st_gen == original.st_gen,
              current.st_mode == original.st_mode, current.st_gid == original.st_gid,
              current.st_size == original.st_size, current.st_flags == original.st_flags,
              current.st_birthtimespec.tv_sec == original.st_birthtimespec.tv_sec,
              current.st_birthtimespec.tv_nsec == original.st_birthtimespec.tv_nsec,
              current.st_mtimespec.tv_sec == original.st_mtimespec.tv_sec,
              current.st_mtimespec.tv_nsec == original.st_mtimespec.tv_nsec,
              current.st_ctimespec.tv_sec == original.st_ctimespec.tv_sec,
              current.st_ctimespec.tv_nsec == original.st_ctimespec.tv_nsec else { throw Self.invalid }
    }

    @discardableResult
    func seal(before deadline: ContinuousClock.Instant) throws -> Int64 {
        try lock.withLock {
            guard case let .saving(name) = state else { throw Self.invalid }
            state = .invalid(name)
            try volume.verify()
            let original = try metadata(name)
            let descriptor = openat(volume.descriptor, name, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW_ANY)
            guard descriptor >= 0 else { throw Self.invalid }
            let file = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
            try validate(name, file: file, original: original)
            guard ContinuousClock.now < deadline else { throw LabError("快照保存超时。") }
            state = .sealed(name, file, original)
            return original.st_size
        }
    }

    func restoreSource() throws -> URL {
        try lock.withLock {
            guard case let .sealed(name, file, original) = state else { throw Self.invalid }
            state = .invalid(name)
            try validate(name, file: file, original: original)
            state = .sealed(name, file, original)
            return volume.folder.appending(path: name, directoryHint: .notDirectory)
        }
    }

    func discard() throws {
        try lock.withLock {
            guard case let .sealed(name, file, original) = state else { throw Self.invalid }
            state = .invalid(name)
            try validate(name, file: file, original: original)
            guard unlinkat(volume.descriptor, name, 0) == 0 else { throw Self.invalid }
            try file.close()
            try requireMissing(name)
            state = .empty
        }
    }

    func close() throws {
        try lock.withLock {
            let names: [String]
            switch state {
            case let .sealed(name, file, _):
                try? file.close()
                names = [name]
            case let .saving(name), let .invalid(name):
                names = [name]
            case .empty, .closed:
                names = []
            }
            state = .closed
            try volume.close(removing: names)
        }
    }
}

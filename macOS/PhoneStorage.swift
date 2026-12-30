import Darwin
import Foundation

final class PhoneStorage: BlockStorage {
    enum ResumeIssue: String {
        case busy = "正在确认磁盘状态，请稍后重试。"
        case coldBootRequired = "磁盘读写中断，无法安全恢复。请强制关机后重新申请手机授权，冷启动工作区。"
    }

    static let fileName = "System.ga02"
    static let capacity: Int64 = 64 * 1024 * 1024 * 1024
    static let slotSize = capacity + 64 * 1024 * 1024
    static let fileSize = slotSize * 2
    private static let pageSize = 16384
    private static let maxBatch = 1024 * 1024
    private let descriptor: Int32
    private let lock = NSLock()
    private var link: PhoneBlockLink
    private var dirtyBytes = 0
    private var writeThrough = false
    private var failed = false
    private var snapshotIdentity: stat?

    init(folder: URL, link: PhoneBlockLink, creating: Bool) throws {
        try link.check()
        guard link.permission == (creating ? .createVolume : .openVolume) else { throw PhoneError.order }
        self.link = link
        let url = folder.appending(path: Self.fileName)
        let flags = O_RDWR | O_NOFOLLOW_ANY | O_CLOEXEC | O_NONBLOCK | O_EXLOCK | (creating ? O_CREAT | O_EXCL : 0)
        let file = open(url.path, flags, 0o600)
        guard file >= 0 else { throw LabError("无法独占打开手机加密系统盘。") }
        var status = stat()
        guard fstat(file, &status) == 0, status.st_mode & S_IFMT == S_IFREG, status.st_nlink == 1,
              status.st_uid == geteuid(), status.st_mode & 0o7777 == 0o600,
              creating ? ftruncate(file, Self.fileSize) == 0 : status.st_size == Self.fileSize else {
            close(file)
            throw LabError("手机加密盘的类型、权限或长度异常。")
        }
        do {
            try PhoneMemory.disableCaching(file)
        } catch {
            close(file)
            throw error
        }
        descriptor = file
    }

    deinit { close(descriptor) }

    private var cleanRuntimeLocked: Bool { writeThrough && !failed && dirtyBytes == 0 }

    private func snapshotMetadata() throws -> stat {
        var current = stat()
        guard cleanRuntimeLocked, fstat(descriptor, &current) == 0, current.st_nlink == 1,
              current.st_size == Self.fileSize, current.st_uid == geteuid(),
              current.st_mode & (S_IFMT | 0o7777) == S_IFREG | 0o600 else { throw PhoneError.order }
        if let saved = snapshotIdentity {
            guard current.st_dev == saved.st_dev, current.st_ino == saved.st_ino,
                  current.st_ctimespec.tv_sec == saved.st_ctimespec.tv_sec,
                  current.st_ctimespec.tv_nsec == saved.st_ctimespec.tv_nsec,
                  current.st_mtimespec.tv_sec == saved.st_mtimespec.tv_sec,
                  current.st_mtimespec.tv_nsec == saved.st_mtimespec.tv_nsec else { throw PhoneError.order }
        }
        return current
    }

    func checkpoint() throws {
        guard lock.try() else { throw PhoneError.order }
        defer { lock.unlock() }
        guard !link.live, snapshotIdentity == nil else { throw PhoneError.order }
        snapshotIdentity = try snapshotMetadata()
    }

    var resumeIssue: ResumeIssue? {
        guard lock.try() else { return .busy }
        defer { lock.unlock() }
        guard snapshotIdentity != nil, (try? snapshotMetadata()) != nil else { return .coldBootRequired }
        return link.live ? .busy : nil
    }

    func resume(with next: PhoneBlockLink) throws {
        guard lock.try() else { throw LabError("磁盘正忙，本次恢复已取消。") }
        defer { lock.unlock() }
        try next.check()
        guard !link.live, next.permission == .openVolume, link.volume == next.volume,
              link.phoneFingerprint == next.phoneFingerprint else { throw PhoneError.order }
        guard snapshotIdentity != nil, (try? snapshotMetadata()) != nil else {
            throw LabError(ResumeIssue.coldBootRequired.rawValue)
        }
        link = next
    }

    func requireRestorable(completing: Bool) throws {
        guard lock.try() else { throw PhoneError.order }
        defer { lock.unlock() }
        guard snapshotIdentity != nil else { throw PhoneError.order }
        _ = try snapshotMetadata()
        try link.check()
        if completing { snapshotIdentity = nil }
    }

    func beginRuntime() {
        lock.withLock { writeThrough = true }
    }

    func delivery() throws -> BlockDelivery {
        try lock.withLock {
            guard !failed else { throw PhoneError.order }
            try link.check()
            return link
        }
    }

    func invalidate() {
        lock.withLock {
            failed = true
            link.close()
        }
    }

    private func access<Value>(_ action: () throws -> Value) throws -> Value {
        try lock.withLock {
            do {
                guard !failed, snapshotIdentity == nil else { throw PhoneError.order }
                try link.check()
                let result = try action()
                try link.check()
                return result
            } catch {
                failed = true
                link.close()
                throw error
            }
        }
    }

    func read(offset: UInt64, length: Int) throws -> Data {
        var result = Data()
        var completed = false
        defer { if !completed { result.wipeBlock() } }
        try access {
            try validate(offset, length)
            result = try PhoneMemory.buffer(count: length)
            try result.withUnsafeMutableBytes { destination in
                for start in stride(from: 0, to: length, by: Self.maxBatch) {
                    let size = min(length - start, Self.maxBatch)
                    var batch = try transfer(offset + UInt64(start), size, nil)
                    defer { batch.wipeBlock() }
                    guard batch.count == size else { throw PhoneError.order }
                    batch.withUnsafeBytes { destination[start..<(start + size)].copyBytes(from: $0) }
                }
            }
        }
        completed = true
        return result
    }

    func write(offset: UInt64, data: Data) throws {
        try access {
            try validate(offset, data.count)
            for start in stride(from: 0, to: data.count, by: Self.maxBatch) {
                let size = min(data.count - start, Self.maxBatch)
                let patch = data.dropFirst(start).prefix(size)
                _ = try transfer(offset + UInt64(start), size, patch)
                dirtyBytes += max(size, Self.pageSize)
                if offset < UInt64(Self.capacity), dirtyBytes >= 32 * Self.maxBatch { try commit() }
            }
            if writeThrough && offset < UInt64(Self.capacity) { try commit() }
        }
    }

    func flush() throws {
        try access { try commit() }
    }

    func finalizeInstallation() throws {
        try access {
            guard !writeThrough, dirtyBytes == 0 else { throw PhoneError.order }
            _ = try link.exchange(operation: 4, offset: 0, length: 0, pages: 0, replyBytes: 0) { _ in Data() }
        }
    }

    private func commit() throws {
        guard dirtyBytes > 0 else { return }
        guard fcntl(descriptor, F_FULLFSYNC) == 0 else { throw LabError("无法同步系统盘密文。") }
        _ = try link.exchange(operation: 3, offset: 0, length: 0, pages: 0, replyBytes: 0) { _ in Data() }
        dirtyBytes = 0
    }

    private func validate(_ offset: UInt64, _ length: Int) throws {
        guard length > 0, length <= 32 * Self.maxBatch,
              offset <= UInt64(Self.slotSize) - UInt64(length) else { throw PhoneError.order }
    }

    private func transfer(_ offset: UInt64, _ length: Int, _ patch: Data?) throws -> Data {
        let size = Self.pageSize
        let start = Int(offset) / size * size
        let end = Int(offset) + length
        let count = (end - start + size - 1) / size
        let response = try link.exchange(operation: patch == nil ? 1 : 2, offset: offset, length: length,
                                         pages: count, replyBytes: patch == nil ? length : count * size) { slots in
            guard slots.count == count else { throw PhoneError.order }
            let pageBytes = slots.reduce(0) { $0 + ($1 & 3 == 0 ? 0 : size) }
            var input = try patch == nil ? Data(count: pageBytes) : PhoneMemory.buffer(count: pageBytes + length)
            try input.withUnsafeMutableBytes { bytes in
                var cursor = 0
                for (index, slot) in slots.enumerated() {
                    let source = Int(slot & 3)
                    let target = Int(slot >> 2)
                    let base = start + index * size
                    let full = base >= Int(offset) && base + size <= end
                    guard source <= 2, patch == nil ? target == 0 : (1...2).contains(target) && (!full || source == 0) else {
                        throw PhoneError.order
                    }
                    if source != 0 {
                        let position = Int64(base) + Int64(source - 1) * Self.slotSize
                        guard pread(descriptor, bytes.baseAddress! + cursor, size, position) == size else {
                            throw LabError("无法读取完整的磁盘密文。")
                        }
                        cursor += size
                    }
                }
                if let patch { patch.withUnsafeBytes { bytes[cursor...].copyBytes(from: $0) } }
            }
            return input
        }
        guard patch != nil else { return response.output }
        guard response.slots.count == count, response.output.count == count * size else { throw PhoneError.order }
        try response.output.withUnsafeBytes { bytes in
            for (index, slot) in response.slots.enumerated() {
                let position = Int64(start + index * size) + Int64((slot >> 2) - 1) * Self.slotSize
                guard pwrite(descriptor, bytes.baseAddress! + index * size, size, position) == size else {
                    throw LabError("无法写入完整的磁盘密文。")
                }
            }
        }
        return Data()
    }
}

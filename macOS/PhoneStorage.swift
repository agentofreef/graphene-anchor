import Darwin
import Foundation

final class PhoneStorage: GroupedBlockStorage {
    enum ResumeIssue: String {
        case busy = "正在确认磁盘状态，请稍后重试。"
        case coldBootRequired = "磁盘读写中断，无法安全恢复。请强制关机后重新申请手机授权，冷启动工作区。"
    }

    static let fileName = "System.ga02"
    static let localFileName = "System.ga04"
    static let sessionFileName = "System.ga05"
    static let capacity: Int64 = 64 * 1024 * 1024 * 1024
    static let slotSize = capacity + 64 * 1024 * 1024
    static let fileSize = slotSize * 2
    static let sessionFileSize = fileSize + 512 * 1024 * 1024
    let format: PhoneDiskFormat
    private static let pageSize = 16384
    private static let maxBatch = 1024 * 1024
    private let descriptor: Int32
    private let lock = NSLock()
    private let link: PhoneBlockLink
    private var dirtyBytes = 0
    private var writeThrough = false
    private var failed = false
    private var snapshotIdentity: stat?
    private var resumePending: (signal: DispatchGroup, until: ContinuousClock.Instant)?

    init(folder: URL, link: PhoneBlockLink, creating: Bool) throws {
        try link.check()
        guard creating ? link.permission.isCreatingDisk : link.permission.isOpeningDisk else { throw PhoneError.order }
        self.link = link
        format = link.permission.isSessionDisk ? .ga05 : link.permission.isLocalDisk ? .ga04 : .ga02
        let url = folder.appending(path: format.fileName)
        let flags = O_RDWR | O_NOFOLLOW_ANY | O_CLOEXEC | O_NONBLOCK | O_EXLOCK | (creating ? O_CREAT | O_EXCL : 0)
        let file = open(url.path, flags, 0o600)
        guard file >= 0 else { throw LabError("无法独占打开手机加密系统盘。") }
        var status = stat()
        guard fstat(file, &status) == 0, status.st_mode & S_IFMT == S_IFREG, status.st_nlink == 1,
              status.st_uid == geteuid(), status.st_mode & 0o7777 == 0o600,
              creating ? ftruncate(file, format.fileSize) == 0 : status.st_size == format.fileSize else {
            close(file)
            throw LabError("手机加密盘的类型、权限或长度异常。")
        }
        do {
            try PhoneMemory.disableCaching(file)
            if link.permission.isLocalDisk { try link.localDisk { try $0.attach(file) } }
        } catch {
            close(file)
            throw error
        }
        descriptor = file
    }

    deinit { close(descriptor) }

    private var cleanRuntimeLocked: Bool { writeThrough && !failed && dirtyBytes == 0 }

    private var cleanSessionRuntimeLocked: Bool {
        cleanRuntimeLocked && snapshotIdentity == nil && format == .ga05 && link.permission == .openSession
    }

    // A normal guest shutdown is the only caller. Bind its record to the
    // actual open descriptor after firmware persistence, never a path lookup.
    func shutdownStamp() throws -> stat {
        try lock.withLock {
            guard cleanSessionRuntimeLocked, resumePending == nil else { throw PhoneError.order }
            try link.check()
            let metadata = try snapshotMetadata()
            try link.check()
            return metadata
        }
    }

    var supportsRequestGrouping: Bool {
        lock.withLock { cleanSessionRuntimeLocked && link.live }
    }

    private func snapshotMetadata() throws -> stat {
        var current = stat()
        guard cleanRuntimeLocked, fstat(descriptor, &current) == 0, current.st_nlink == 1,
              current.st_size == format.fileSize, current.st_uid == geteuid(),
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

    // Reopen an existing checkpoint only under a freshly approved volume link.
    // Keep the NBD data path closed until the native VM restore is complete.
    func pinReopenedCheckpoint() throws {
        try lock.withLock {
            guard snapshotIdentity == nil, link.permission.isOpeningDisk else { throw PhoneError.order }
            try link.check()
            snapshotIdentity = try snapshotMetadata()
        }
    }

    func checkpointContext(memorySize: UInt64 = MachineStore.guestMemorySize,
                           cores: Int = MachineStore.guestCPUCount) throws -> Data {
        try lock.withLock {
            guard snapshotIdentity != nil else { throw PhoneError.order }
            let info = try snapshotMetadata()
            var data = Data("GrapheneAnchor/snapshot/v1".utf8)
            data.append(link.phoneFingerprint)
            data.append(link.volume)
            data.append(contentsOf: format.rawValue.utf8)
            for value in [UInt64(info.st_ino), UInt64(info.st_size), UInt64(truncatingIfNeeded: info.st_mtimespec.tv_sec),
                          UInt64(info.st_mtimespec.tv_nsec), UInt64(truncatingIfNeeded: info.st_ctimespec.tv_sec),
                          UInt64(info.st_ctimespec.tv_nsec), memorySize, UInt64(cores)] {
                withUnsafeBytes(of: value.bigEndian) { data.append(contentsOf: $0) }
            }
            return data
        }
    }

    var resumeIssue: ResumeIssue? {
        guard lock.try() else { return .busy }
        defer { lock.unlock() }
        guard snapshotIdentity != nil, (try? snapshotMetadata()) != nil else { return .coldBootRequired }
        return link.live ? .busy : nil
    }

    func requireRestorable(resumingUntil deadline: ContinuousClock.Instant?) throws {
        guard lock.try() else { throw PhoneError.order }
        defer { lock.unlock() }
        guard snapshotIdentity != nil else { throw PhoneError.order }
        _ = try snapshotMetadata()
        try link.check()
        if let deadline {
            guard resumePending == nil, ContinuousClock.now < deadline else { throw PhoneError.order }
            let pending = DispatchGroup()
            pending.enter()
            resumePending = (pending, deadline)
        }
    }

    // A VM can submit disk requests before its resume callback. Block the
    // NBD worker, never the authorization queue. A failed resume cannot
    // mutate the disk to which the still-encrypted archive is bound.
    func completeRestore(consume: () throws -> Void) throws {
        try lock.withLock {
            guard let pending = resumePending, snapshotIdentity != nil else { throw PhoneError.order }
            defer { resumePending = nil; pending.signal.leave() }
            guard ContinuousClock.now < pending.until else { throw PhoneError.order }
            _ = try snapshotMetadata()
            try link.check()
            try consume()
            snapshotIdentity = nil
        }
    }

    func cancelRestore() {
        lock.withLock {
            resumePending?.signal.leave()
            resumePending = nil
        }
    }

    func beginRuntime() {
        lock.withLock { writeThrough = true }
    }

    func delivery() throws -> BlockDelivery {
        if let pending = lock.withLock({ resumePending }) {
            let remaining = (pending.until - .now) / .seconds(1)
            guard remaining > 0, pending.signal.wait(timeout: .now() + remaining) == .success else {
                throw PhoneError.order
            }
        }
        return try lock.withLock {
            guard !failed, snapshotIdentity == nil else { throw PhoneError.order }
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
            let reuse = cleanSessionRuntimeLocked && offset + UInt64(length) <= UInt64(Self.capacity)
            try Self.readBatches(length: length, reuseLockedBatch: reuse, into: &result) { start, size in
                try transfer(offset + UInt64(start), size, nil)
            }
        }
        completed = true
        return result
    }

    // Keep the buffer in read's wipe scope through the final authorization check.
    static func readBatches(length: Int, reuseLockedBatch: Bool, into result: inout Data,
                            _ read: (Int, Int) throws -> Data) throws {
        if reuseLockedBatch && length <= maxBatch {
            result = try read(0, length)
            guard result.count == length else { throw PhoneError.order }
            return
        }
        result = try PhoneMemory.buffer(count: length)
        try result.withUnsafeMutableBytes { destination in
            for start in stride(from: 0, to: length, by: maxBatch) {
                let size = min(length - start, maxBatch)
                var batch = try read(start, size)
                defer { batch.wipeBlock() }
                guard batch.count == size else { throw PhoneError.order }
                batch.withUnsafeBytes { destination[start..<(start + size)].copyBytes(from: $0) }
            }
        }
    }

    private func stageWrite(_ offset: UInt64, _ data: Data) throws {
        _ = try transfer(offset, data.count, data)
        dirtyBytes += max(data.count, Self.pageSize)
    }

    func write(offset: UInt64, data: Data) throws {
        try access {
            try validate(offset, data.count)
            for start in stride(from: 0, to: data.count, by: Self.maxBatch) {
                let size = min(data.count - start, Self.maxBatch)
                let patch = data.dropFirst(start).prefix(size)
                try stageWrite(offset + UInt64(start), patch)
                if offset < UInt64(Self.capacity), dirtyBytes >= 32 * Self.maxBatch { try commit() }
            }
            if writeThrough && offset < UInt64(Self.capacity) { try commit() }
        }
    }

    func writeGroup(_ body: (_ append: (UInt64, Data) throws -> Void) throws -> Void) throws {
        try access {
            guard cleanSessionRuntimeLocked else { throw PhoneError.order }
            var ranges = [Range<UInt64>]()
            var remaining = BlockSession.maxGroupedBytes
            // A caught append error must still prevent committing a partial group.
            var appendFailed = false
            try body { offset, data in
                guard !appendFailed else { throw PhoneError.order }
                appendFailed = true
                try link.check()
                try validate(offset, data.count)
                let range = offset..<(offset + UInt64(data.count))
                guard ranges.count < BlockSession.maxGroupedWrites, data.count <= remaining,
                      range.upperBound <= UInt64(Self.capacity),
                      !ranges.contains(where: { $0.overlaps(range) }) else { throw PhoneError.order }
                try stageWrite(offset, data)
                ranges.append(range)
                remaining -= data.count
                appendFailed = false
            }
            guard !appendFailed, !ranges.isEmpty else { throw PhoneError.order }
            try commit()
        }
    }

    func flush() throws {
        try access { try commit() }
    }

    func finalizeInstallation() throws {
        try access {
            guard !writeThrough, dirtyBytes == 0 else { throw PhoneError.order }
            if link.permission.isLocalDisk { return try link.localDisk { try $0.commit(finalize: true) } }
            _ = try link.exchange(operation: 4, offset: 0, length: 0, pages: 0, replyBytes: 0) { _ in Data() }
        }
    }

    private func commit() throws {
        guard dirtyBytes > 0 else { return }
        if !link.permission.isSessionDisk {
            guard fcntl(descriptor, F_FULLFSYNC) == 0 else { throw LabError("无法同步系统盘密文。") }
        }
        if link.permission.isLocalDisk {
            try link.localDisk { try $0.commit(finalize: false) }
        } else {
            _ = try link.exchange(operation: 3, offset: 0, length: 0, pages: 0, replyBytes: 0) { _ in Data() }
        }
        dirtyBytes = 0
    }

    private func validate(_ offset: UInt64, _ length: Int) throws {
        guard length > 0, length <= 32 * Self.maxBatch,
              offset <= UInt64(Self.slotSize) - UInt64(length) else { throw PhoneError.order }
    }

    private func transfer(_ offset: UInt64, _ length: Int, _ patch: Data?) throws -> Data {
        if link.permission.isLocalDisk {
            return try link.localDisk { try $0.transfer(offset: offset, length: length, patch: patch) }
        }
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

import CryptoKit
import Darwin
import Foundation

func checkGroupedDisk(_ path: String) throws {
    func randomData(_ count: Int) -> Data {
        var data = Data(count: count)
        data.withUnsafeMutableBytes { arc4random_buf($0.baseAddress!, $0.count) }
        return data
    }

    let blockSize = 4096
    let writeCount = 64
    // 同页内乱序写入不同内容，重开时连同没有修改的部分一起核对。
    let initial = randomData(writeCount * 2 * blockSize)
    var expected = initial
    var writes = [(UInt64, Data)]()
    for start in stride(from: 0, to: writeCount, by: 8) {
        for index in [1, 0, 5, 6, 3, 4, 2, 7] {
            let offset = (start + index) * 2 * blockSize
            let data = randomData(blockSize)
            expected.replaceSubrange(offset..<(offset + blockSize), with: data)
            writes.append((UInt64(offset), data))
        }
    }

    for (grouped, burstSize) in [(false, 8), (true, 8), (true, 16), (true, 32)] {
        let descriptor = open(path, O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0o600)
        guard descriptor >= 0 else { throw LabError("无法创建 GA05 测试盘。") }
        let file = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        defer {
            try? file.close()
            unlink(path)
        }
        guard ftruncate(descriptor, PhoneStorage.sessionFileSize) == 0 else {
            throw LabError("无法设置 GA05 测试盘长度。")
        }
        try PhoneMemory.disableCaching(descriptor)
        let volume = randomData(32)
        let source = DiskTestKey()
        defer { withExtendedLifetime(source) {} } // SessionDisk 弱引用密钥源。
        func attach(creating: Bool = false) throws -> SessionDisk {
            try SessionDisk(volume: volume, file: file, creating: creating, source: source)
        }

        let creator = try attach(creating: true)
        _ = try creator.transfer(offset: 0, length: initial.count, patch: initial)
        try creator.commit()
        try creator.finalize()

        let storage = try DiskTestStorage(disk: attach(), grouped: grouped)
        let start = ContinuousClock.now
        for base in stride(from: 0, to: writeCount, by: burstSize) {
            try exerciseBurst(storage: storage, writes: Array(writes[base..<(base + burstSize)]))
        }
        let elapsed = ContinuousClock.now - start
        let mode = grouped ? "分组提交" : "逐写提交"
        print("GA05 \(mode) \(writeCount) × 4 KiB，每批 \(burstSize) 个，耗时 \(elapsed)，提交 \(storage.commits) 次")
        let expectedCommits = grouped ? writeCount / burstSize : writeCount
        guard storage.commits == expectedCommits else {
            throw LabError("GA05 \(mode)预期提交 \(expectedCommits) 次，实际 \(storage.commits) 次。")
        }
        let lengths = Array(repeating: blockSize, count: burstSize)
        for base in stride(from: 0, to: writeCount, by: burstSize) {
            let offset = base * blockSize
            try exerciseReadBurst(storage: storage, offset: UInt64(offset), lengths: lengths,
                                  expected: expected[offset..<(offset + burstSize * blockSize)])
        }
        let expectedReads = grouped ? writeCount / burstSize : writeCount
        guard storage.reads == expectedReads else {
            throw LabError("GA05 预期读取 \(expectedReads) 次，实际 \(storage.reads) 次。")
        }
        print("GA05 \(writeCount) × 4 KiB 连续读，每批 \(burstSize) 个，存储读取 \(storage.reads) 次")
        let mixed = [1, 4096, 16385, 17]
        try exerciseReadBurst(storage: storage, offset: 7, lengths: mixed,
                              expected: expected[7..<(7 + mixed.reduce(0, +))])
        let reopened = try attach()
        guard try reopened.transfer(offset: 0, length: expected.count, patch: nil) == expected else {
            throw LabError("GA05 \(mode)重开后数据不一致。")
        }
    }
}

private final class DiskTestKey: SessionKeySource {
    private let key = SymmetricKey(size: .bits256)

    func check() throws {}
    func withKey(_ use: (SymmetricKey) throws -> Void) throws { try use(key) }
}

private final class DiskTestStorage: GroupedBlockStorage, BlockDelivery {
    private let disk: SessionDisk
    let supportsRequestGrouping: Bool
    private(set) var commits = 0
    private(set) var reads = 0
    private var canReply = false

    init(disk: SessionDisk, grouped: Bool) {
        self.disk = disk
        supportsRequestGrouping = grouped
    }

    func delivery() throws -> BlockDelivery {
        canReply = false
        return self
    }

    func deliver(_ operation: () -> Int) throws -> Int {
        guard canReply else { throw LabError("GA05 请求完成前尝试发送回执。") }
        return operation()
    }

    func read(offset: UInt64, length: Int) throws -> Data {
        reads += 1
        let data = try disk.transfer(offset: offset, length: length, patch: nil)
        canReply = true
        return data
    }

    private func stage(_ offset: UInt64, _ data: Data) throws {
        _ = try disk.transfer(offset: offset, length: data.count, patch: data)
    }

    func write(offset: UInt64, data: Data) throws {
        try stage(offset, data)
        try flush()
    }

    func writeGroup(_ body: (_ append: (UInt64, Data) throws -> Void) throws -> Void) throws {
        try body(stage)
        try flush()
    }

    func flush() throws {
        try disk.commit()
        commits += 1
        canReply = true
    }
}

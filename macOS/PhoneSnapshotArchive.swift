import CryptoKit
import Darwin
import Foundation

// The caller owns the private RAM directories, validates the phone grant in
// check(), and supplies the approved workspace / snapshot binding as context.
// HPKE base mode does not authenticate a writer or detect a whole-archive replay.
enum PhoneSnapshotArchive {
    static let name = "Snapshot.ga"

    private enum Failure: LocalizedError {
        case invalid, storage

        var errorDescription: String? {
            switch self {
            case .invalid: return "快照格式、文件或路径异常，已停止操作。"
            case .storage: return "无法安全读写或同步快照文件。"
            }
        }
    }

    private static let suite = HPKE.Ciphersuite(kem: .Curve25519_HKDF_SHA256,
                                               kdf: .HKDF_SHA256, aead: .AES_GCM_256)
    private static let magic = Data("GASNAP01".utf8)
    private static let encapsulationSize = 32
    private static let tagSize = 16
    private static let blockSize = 2 << 20

    // GASNAP01 | X25519 encapsulation | HPKE(lengths) | HPKE(state blocks) |
    // HPKE(auxiliary blocks). One ordered HPKE stream, no variable record headers.
    private struct Layout {
        let state: Int
        let auxiliary: Int

        init(_ state: Int64, _ auxiliary: Int64) throws {
            guard (1...(20 << 30)).contains(state), (1...(64 << 20)).contains(auxiliary) else {
                throw Failure.invalid
            }
            self.state = Int(state)
            self.auxiliary = Int(auxiliary)
        }

        init(_ bytes: Data) throws {
            guard bytes.count == 16 else { throw Failure.invalid }
            func length(at offset: Int) -> Int64 {
                bytes.withUnsafeBytes { Int64(bigEndian: $0.loadUnaligned(fromByteOffset: offset, as: Int64.self)) }
            }
            try self.init(length(at: 0), length(at: 8))
        }

        private func encoded(_ value: Int) -> Data {
            withUnsafeBytes(of: UInt64(value).bigEndian) { Data($0) }
        }

        var lengths: Data { encoded(state) + encoded(auxiliary) }

        var archiveSize: Int64 {
            func sealedSize(_ length: Int) -> Int {
                length + ((length + blockSize - 1) / blockSize) * tagSize
            }
            let header = magic.count + encapsulationSize + 16 + tagSize
            return Int64(header + sealedSize(state) + sealedSize(auxiliary))
        }

        func blocks(_ stateFile: File, _ auxiliaryFile: File,
                    process: (File, Int, Data) throws -> Void) throws {
            let sizes = lengths
            for (role, file, size) in [(UInt8(0), stateFile, state), (UInt8(1), auxiliaryFile, auxiliary)] {
                for offset in stride(from: 0, to: size, by: blockSize) {
                    let count = min(blockSize, size - offset)
                    let aad = sizes + [role] + encoded(offset) + encoded(count)
                    try autoreleasepool { try process(file, count, aad) }
                }
            }
        }
    }

    // Presence isn't authentication. Even a damaged regular archive must stay
    // visible for explicit discard rather than silently triggering a cold boot.
    static func exists(in folder: URL) throws -> Bool {
        try Directory(folder).entry(name) != nil
    }

    static func save(in folder: URL, state: URL, auxiliary: URL, recipient: Curve25519.KeyAgreement.PublicKey,
                     context: Data, check: () throws -> Void) throws {
        let directory = try Directory(folder)
        guard !context.isEmpty, try directory.entry(name) == nil else { throw Failure.invalid }
        let source = try File(state, creating: false)
        let aux = try File(auxiliary, creating: false)
        guard !sameFile(source.stamp, aux.stamp) else { throw Failure.invalid }
        let layout = try Layout(source.stamp.st_size, aux.stamp.st_size)
        try check()
        var sender = try HPKE.Sender(recipientKey: recipient, ciphersuite: suite, info: magic + context)
        guard sender.encapsulatedKey.count == encapsulationSize else { throw Failure.invalid }

        let temp = try File(directory, ".\(name).\(UUID().uuidString)", creating: true)
        var published = false
        defer { if !published { temp.cleanUp() } }
        let prefix = magic + sender.encapsulatedKey
        try temp.write(prefix + sender.seal(layout.lengths, authenticating: prefix))
        try layout.blocks(source, aux) { input, count, aad in
            try check()
            var clear = try input.read(count)
            defer { wipe(&clear) }
            let sealed = try sender.seal(clear, authenticating: aad)
            guard sealed.count == count + tagSize else { throw Failure.invalid }
            try temp.write(sealed)
        }

        guard temp.stamp.st_size == layout.archiveSize, fcntl(temp.fd, F_FULLFSYNC) == 0 else {
            throw Failure.storage
        }
        try check()
        try source.verify()
        try aux.verify()
        try temp.verify()
        let flags = UInt32(RENAME_EXCL | RENAME_NOFOLLOW_ANY)
        guard renameatx_np(directory.fd, temp.leaf, directory.fd, name, flags) == 0 else { throw Failure.storage }
        published = true
        guard fsync(directory.fd) == 0, let result = try directory.entry(name),
              sameFile(result, temp.stamp) else { throw Failure.storage }
    }

    static func restore(in folder: URL, state: URL, auxiliary: URL, recipient: Curve25519.KeyAgreement.PrivateKey,
                        context: Data, check: () throws -> Void) throws {
        let archive = try File(Directory(folder), name, creating: false)
        guard !context.isEmpty, try archive.read(magic.count) == magic else { throw Failure.invalid }
        let encapsulation = try archive.read(encapsulationSize)
        let manifest = try archive.read(16 + tagSize)
        try check()
        var receiver = try HPKE.Recipient(privateKey: recipient, ciphersuite: suite, info: magic + context,
                                          encapsulatedKey: encapsulation)
        let layout = try Layout(receiver.open(manifest, authenticating: magic + encapsulation))
        guard archive.stamp.st_size == layout.archiveSize else { throw Failure.invalid }
        try check()
        try archive.verify()

        var complete = false
        let target = try File(state, creating: true)
        defer { if !complete { target.cleanUp() } }
        let aux = try File(auxiliary, creating: true)
        defer { if !complete { aux.cleanUp() } }
        try layout.blocks(target, aux) { output, count, aad in
            let sealed = try archive.read(count + tagSize)
            try check()
            var clear = try receiver.open(sealed, authenticating: aad)
            defer { wipe(&clear) }
            guard clear.count == count else { throw Failure.invalid }
            try check()
            try output.write(clear)
        }
        try check()
        try archive.verify()
        try target.verify()
        try aux.verify()
        guard target.stamp.st_size == layout.state, aux.stamp.st_size == layout.auxiliary else {
            throw Failure.invalid
        }
        complete = true
    }

    static func discard(in folder: URL, expected: (device: dev_t, inode: ino_t)? = nil) throws {
        let directory = try Directory(folder)
        guard let original = try directory.entry(name) else {
            if expected != nil { throw Failure.invalid }
            return
        }
        if let expected {
            guard original.st_dev == expected.device, original.st_ino == expected.inode else { throw Failure.invalid }
        }
        let archive = try File(directory, name, creating: false)
        defer { withExtendedLifetime(archive) {} }
        guard sameFile(original, archive.stamp) else { throw Failure.invalid }
        let isolated = ".\(name).discard.\(UUID().uuidString)"
        let flags = UInt32(RENAME_EXCL | RENAME_NOFOLLOW_ANY)
        try archive.verify()
        guard renameatx_np(directory.fd, name, directory.fd, isolated, flags) == 0 else { throw Failure.storage }
        do {
            // Rename changes ctime. Recheck the directory and the pinned file
            // under the unpredictable name before the only destructive step.
            guard sameFile(try Directory(folder).identity, directory.identity),
                  let moved = try directory.entry(isolated), sameFile(moved, original) else {
                throw Failure.invalid
            }
            guard unlinkat(directory.fd, isolated, 0) == 0 else { throw Failure.storage }
        } catch {
            // A new snapshot may already occupy the public name. Never replace it.
            if renameatx_np(directory.fd, isolated, directory.fd, name, flags) == 0 {
                _ = fsync(directory.fd)
            }
            throw error
        }
        guard fsync(directory.fd) == 0 else { throw Failure.storage }
    }

    private static func wipe(_ data: inout Data) {
        data.withUnsafeMutableBytes { bytes in
            _ = memset_s(bytes.baseAddress, bytes.count, 0, bytes.count)
        }
    }

    private static let flags = O_CLOEXEC | O_NOFOLLOW_ANY | O_NONBLOCK

    private static func sameFile(_ a: stat, _ b: stat) -> Bool {
        a.st_dev == b.st_dev && a.st_ino == b.st_ino && a.st_gen == b.st_gen
    }

    private final class Directory {
        let fd: Int32
        let url: URL
        let identity: stat

        init(_ url: URL) throws {
            guard url.isFileURL, (url.host ?? "").isEmpty || url.host == "localhost",
                  url.path.hasPrefix("/"), !url.path.utf8.contains(0) else { throw Failure.invalid }
            let descriptor = open(url.path, flags | O_RDONLY | O_DIRECTORY)
            guard descriptor >= 0 else { throw Failure.storage }
            var value = stat()
            guard fstat(descriptor, &value) == 0, value.st_uid == geteuid(), value.st_mode & 0o022 == 0 else {
                close(descriptor)
                throw Failure.invalid
            }
            self.url = url
            fd = descriptor
            identity = value
        }

        deinit { close(fd) }

        func entry(_ leaf: String) throws -> stat? {
            var value = stat()
            guard fstatat(fd, leaf, &value, AT_SYMLINK_NOFOLLOW) == 0 else {
                if errno == ENOENT { return nil }
                throw Failure.storage
            }
            guard value.st_dev == identity.st_dev, value.st_mode & S_IFMT == S_IFREG,
                  value.st_uid == geteuid(), value.st_nlink == 1, value.st_mode & 0o7022 == 0 else {
                throw Failure.invalid
            }
            return value
        }
    }

    // Hold both descriptors through verification or cleanup, even if a caller
    // check throws, or a pathname is replaced while processing another file.
    private final class File {
        let directory: Directory
        let leaf: String
        let handle: FileHandle
        var fd: Int32 { handle.fileDescriptor }
        private(set) var stamp: stat

        convenience init(_ url: URL, creating: Bool) throws {
            let leaf = url.lastPathComponent
            guard !leaf.isEmpty, leaf != ".", leaf != "..", !leaf.contains("/"),
                  !leaf.utf8.contains(0) else { throw Failure.invalid }
            try self.init(Directory(url.deletingLastPathComponent()), leaf, creating: creating)
            guard fcntl(fd, F_NOCACHE, 1) == 0, fcntl(fd, F_RDAHEAD, 0) == 0 else {
                if creating { cleanUp() }
                throw Failure.storage
            }
        }

        init(_ directory: Directory, _ leaf: String, creating: Bool) throws {
            let prior = try directory.entry(leaf)
            guard (prior == nil) == creating else { throw Failure.invalid }
            let mode = creating ? O_WRONLY | O_CREAT | O_EXCL : O_RDONLY
            let descriptor = openat(directory.fd, leaf, flags | mode, 0o600)
            guard descriptor >= 0 else { throw Failure.storage }
            handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
            self.directory = directory
            self.leaf = leaf
            var value = stat()
            guard fstat(descriptor, &value) == 0 else { throw Failure.storage }
            stamp = value
            do {
                if let prior {
                    guard sameFile(value, prior) else { throw Failure.invalid }
                } else {
                    guard value.st_size == 0, value.st_mode & 0o7777 == 0o600 else { throw Failure.invalid }
                }
                try verify()
            } catch {
                if creating { cleanUp() }
                throw error
            }
        }

        func verify() throws {
            guard sameFile(try Directory(directory.url).identity, directory.identity),
                  let current = try directory.entry(leaf), sameFile(current, stamp),
                  current.st_mode == stamp.st_mode, current.st_size == stamp.st_size,
                  current.st_mtimespec.tv_sec == stamp.st_mtimespec.tv_sec,
                  current.st_mtimespec.tv_nsec == stamp.st_mtimespec.tv_nsec,
                  current.st_ctimespec.tv_sec == stamp.st_ctimespec.tv_sec,
                  current.st_ctimespec.tv_nsec == stamp.st_ctimespec.tv_nsec else { throw Failure.invalid }
        }

        func read(_ count: Int) throws -> Data {
            guard let data = try handle.read(upToCount: count), data.count == count else { throw Failure.invalid }
            return data
        }

        func write(_ data: Data) throws {
            try verify()
            try handle.write(contentsOf: data)
            var value = stat()
            guard fstat(fd, &value) == 0, value.st_size == stamp.st_size + Int64(data.count) else {
                throw Failure.storage
            }
            stamp = value
        }

        func cleanUp() {
            // Only truncate our still-open output. A replacement at the original
            // name belongs to somebody else and must not be unlinked.
            _ = ftruncate(fd, 0)
            var current = stat()
            if fstatat(directory.fd, leaf, &current, AT_SYMLINK_NOFOLLOW) == 0, sameFile(current, stamp) {
                unlinkat(directory.fd, leaf, 0)
            }
        }
    }
}

import CryptoKit
import Darwin
import Foundation

enum TransferDirection: UInt8, Sendable {
    case importToGuest = 13, exportFromGuest = 14
}

enum TransferFailure: LocalizedError {
    case invalid, changed, integrity, conflict, storage, cleanup, protocolError, disconnected, timeout

    var errorDescription: String? {
        switch self {
        case .invalid: return "文件列表、路径或大小无效，或与审批内容不符。"
        case .changed: return "文件或目录已变更、含链接或不在本地磁盘上。"
        case .integrity: return "文件内容与审批的 SHA-256 摘要不符。"
        case .conflict: return "目标已存在或不可用，未覆盖已有文件。"
        case .storage: return "无法完整写入或独占发布文件，请核对目标目录。"
        case .cleanup: return "未能确认清理成功，目标目录可能留有不完整的文件，请立即检查。"
        case .protocolError: return "传输消息无效或顺序错误。"
        case .disconnected: return "文件传输连接已断开。"
        case .timeout: return "文件传输等待超时，请检查目标目录是否有未完成的文件。"
        }
    }
}

private enum TransferPaths {
    // Split on slash bytes. A combining mark may make a slash part of a
    // larger Swift Character, but does not change how the kernel splits it.
    static func validate(_ path: String) throws {
        guard path.utf8.first == 47, path.utf8.count <= 1023,
              !path.unicodeScalars.contains(where: {
                  $0 == ":" || $0 == "\\" ||
                  [.control, .format, .lineSeparator, .paragraphSeparator].contains($0.properties.generalCategory)
              }) else { throw TransferFailure.invalid }
        for bytes in path.utf8.dropFirst().split(separator: 47, omittingEmptySubsequences: false) {
            guard !bytes.isEmpty, !bytes.elementsEqual(".".utf8), !bytes.elementsEqual("..".utf8)
            else { throw TransferFailure.invalid }
        }
    }

    static func local(_ url: URL, directory: Bool) throws -> String {
        guard url.isFileURL, (url.host ?? "").isEmpty || url.host == "localhost",
              url.user == nil, url.password == nil, url.port == nil, url.query == nil, url.fragment == nil,
              var decoded = url.path(percentEncoded: true).removingPercentEncoding else {
            throw TransferFailure.invalid
        }
        if directory && decoded.hasSuffix("/") { decoded.removeLast() }
        guard decoded.utf8.elementsEqual(url.path.utf8) else { throw TransferFailure.invalid }
        try validate(decoded)
        return decoded
    }

    static func split(_ path: String) -> (parent: String, name: String) {
        let slash = path.utf8.lastIndex(of: 47)!
        let parent = String(decoding: path.utf8[..<slash], as: UTF8.self)
        let name = String(decoding: path.utf8[path.utf8.index(after: slash)...], as: UTF8.self)
        return (parent.isEmpty ? "/" : parent, name)
    }

    static func targets(in directory: String, files: [TransferFile], importing: Bool = false) throws -> [String] {
        try validate(directory)
        try TransferFile.validate(files, importing: importing)
        return try files.map {
            let target = directory + "/" + $0.relativePath
            try validate(target)
            return target
        }
    }
}

struct TransferFile: Equatable, Sendable {
    let path: String
    let size: UInt64
    let digest: Data
    let name: String
    fileprivate let relativePath: String
    fileprivate let folders: [String]

    init(path: String, size: UInt64, digest: Data, relativePath: String? = nil) throws {
        try TransferPaths.validate(path)
        guard size <= Int64.max, digest.count == 32, digest.contains(where: { $0 != 0 }) else {
            throw TransferFailure.invalid
        }
        self.path = path
        self.size = size
        self.digest = digest
        name = TransferPaths.split(path).name
        let relative = relativePath ?? name
        // A tree record may select only whole trailing components of its
        // validated absolute source. Never interpret an independent output path.
        let suffix = "/" + relative
        guard path.utf8.suffix(suffix.utf8.count).elementsEqual(suffix.utf8)
        else { throw TransferFailure.invalid }
        self.relativePath = relative
        folders = relative.utf8.split(separator: 47).dropLast().map { String(decoding: $0, as: UTF8.self) }
    }

    // Approval binds the exact UTF-8 spelling, including normalization.
    static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.size == rhs.size && lhs.digest == rhs.digest && lhs.path.utf8.elementsEqual(rhs.path.utf8) &&
        lhs.relativePath.utf8.elementsEqual(rhs.relativePath.utf8)
    }

    fileprivate static func validate(_ files: [TransferFile], importing: Bool = false) throws {
        guard (1...64).contains(files.count) else { throw TransferFailure.invalid }
        var names = Set<String>()
        var sources = Set<Data>()
        var directories: [String: Data] = [:]
        var total: UInt64 = 0
        let tree = files.contains { !$0.folders.isEmpty }
        guard importing || !tree else { throw TransferFailure.invalid }
        var encoded = 1
        for file in files {
            encoded += 8 + 32 + 2 + file.path.utf8.count + (tree ? 2 + file.relativePath.utf8.count : 0)
            let key = file.relativePath.lowercased().precomposedStringWithCanonicalMapping
            guard encoded <= TransferFrame.manifestLimit, file.size <= UInt64(Int64.max) - total,
                  !tree || sources.insert(Data(file.path.utf8)).inserted,
                  names.insert(key).inserted, directories[key] == nil
            else { throw TransferFailure.invalid }
            total += file.size
            // Shared directories must come from the same exact source prefix.
            // Refuse file/directory collisions and case or normalization aliases.
            var prefix = ""
            let base = file.path.utf8.count - file.relativePath.utf8.count
            for folder in file.folders {
                prefix += folder
                let key = prefix.lowercased().precomposedStringWithCanonicalMapping
                let source = Data(file.path.utf8.prefix(base + prefix.utf8.count))
                guard !names.contains(key), directories[key] == nil || directories[key] == source
                else { throw TransferFailure.invalid }
                directories[key] = source
                prefix += "/"
            }
        }
    }
}

struct TransferHello: Sendable {
    let direction: TransferDirection
    let files: [TransferFile]
    let destination: String

    init(direction: TransferDirection, files: [TransferFile], destination: String) throws {
        switch direction {
        case .importToGuest:
            guard files.isEmpty else { throw TransferFailure.invalid }
            try TransferPaths.validate(destination)
        case .exportFromGuest:
            guard destination.isEmpty else { throw TransferFailure.invalid }
            try TransferFile.validate(files)
        }
        self.direction = direction
        self.files = files
        self.destination = destination
    }
}

private let transferOpenFlags = O_NOFOLLOW_ANY | O_CLOEXEC | O_NONBLOCK

private func sameNode(_ a: stat, _ b: stat) -> Bool {
    a.st_dev == b.st_dev && a.st_ino == b.st_ino
}

private func regularFile(_ s: stat) -> Bool {
    s.st_mode & S_IFMT == S_IFREG && s.st_nlink == 1 && s.st_size >= 0
}

private func sameVersion(_ a: stat, _ b: stat) -> Bool {
    sameNode(a, b) && regularFile(b) && a.st_size == b.st_size &&
    a.st_mtimespec.tv_sec == b.st_mtimespec.tv_sec && a.st_mtimespec.tv_nsec == b.st_mtimespec.tv_nsec &&
    a.st_ctimespec.tv_sec == b.st_ctimespec.tv_sec && a.st_ctimespec.tv_nsec == b.st_ctimespec.tv_nsec
}

private final class TransferDirectory {
    let path: String
    let fd: Int32
    let isAPFS: Bool
    private let link: (parent: TransferDirectory, name: String)?
    private static let flags = O_DIRECTORY | O_RDONLY | transferOpenFlags

    init(_ path: String, writable: Bool = false, parent: TransferDirectory? = nil) throws {
        self.path = path
        link = parent.map { ($0, TransferPaths.split(path).name) }
        let handle = link.map { openat($0.parent.fd, $0.name, Self.flags) } ?? open(path, Self.flags)
        guard handle >= 0 else { throw TransferFailure.changed }
        var volume = statfs()
        guard fstatfs(handle, &volume) == 0, volume.f_flags & UInt32(MNT_LOCAL) != 0,
              !writable || volume.f_flags & UInt32(MNT_RDONLY) == 0 else {
            Darwin.close(handle)
            throw TransferFailure.changed
        }
        fd = handle
        isAPFS = withUnsafeBytes(of: volume.f_fstypename) { $0.prefix { $0 != 0 }.elementsEqual("apfs".utf8) }
    }

    deinit { Darwin.close(fd) }

    func metadata(_ name: String) throws -> stat {
        var info = stat()
        guard fstatat(fd, name, &info, AT_SYMLINK_NOFOLLOW) == 0 else { throw TransferFailure.changed }
        return info
    }

    func verify() throws {
        // The same leaf can be moved back under a replacement ancestor.
        // Verify every pinned edge, then the original absolute anchor.
        var node = self
        var pinned = stat(), current = stat()
        guard fstat(fd, &pinned) == 0 else { throw TransferFailure.changed }
        while let link = node.link {
            guard sameNode(pinned, try link.parent.metadata(link.name)),
                  fstat(link.parent.fd, &pinned) == 0 else { throw TransferFailure.changed }
            node = link.parent
        }
        let now = open(node.path, Self.flags)
        guard now >= 0 else { throw TransferFailure.changed }
        defer { Darwin.close(now) }
        guard fstat(now, &current) == 0, sameNode(pinned, current) else { throw TransferFailure.changed }
    }

    func requireAbsent(_ name: String) throws {
        var info = stat()
        guard fstatat(fd, name, &info, AT_SYMLINK_NOFOLLOW) < 0, errno == ENOENT else {
            throw TransferFailure.conflict
        }
    }
}

// Keep only the active traversal and the ancestry of selected files.
// fdopendir owns its descriptor, independent of pinned selections.
private final class ImportCursor {
    let directory: TransferDirectory
    let relative: String
    private let stream: UnsafeMutablePointer<DIR>
    private let snapshot: stat

    init(parent: TransferDirectory, path: String, relative: String, snapshot: stat) throws {
        directory = try TransferDirectory(path, parent: parent)
        self.relative = relative
        self.snapshot = snapshot
        try directory.verify()
        var opened = stat()
        guard fstat(directory.fd, &opened) == 0, sameNode(snapshot, opened),
              faccessat(directory.fd, ".", R_OK | X_OK, 0) == 0 else { throw TransferFailure.changed }
        let fd = fcntl(directory.fd, F_DUPFD_CLOEXEC, 0)
        guard fd >= 0 else { throw TransferFailure.changed }
        guard let entries = fdopendir(fd) else {
            Darwin.close(fd)
            throw TransferFailure.changed
        }
        stream = entries
    }

    deinit { closedir(stream) }

    func next() throws -> String? {
        errno = 0
        guard let entry = readdir(stream) else {
            var after = stat()
            guard errno == 0, fstat(directory.fd, &after) == 0,
                  snapshot.st_ctimespec.tv_sec == after.st_ctimespec.tv_sec,
                  snapshot.st_ctimespec.tv_nsec == after.st_ctimespec.tv_nsec else { throw TransferFailure.changed }
            try directory.verify()
            return nil
        }
        let count = Int(entry.pointee.d_namlen)
        guard count > 0, count < MAXPATHLEN else { throw TransferFailure.invalid }
        return try withUnsafePointer(to: &entry.pointee.d_name) { buffer in
            let bytes = UnsafeRawBufferPointer(start: buffer, count: count)
            let name = String(decoding: bytes, as: UTF8.self)
            guard !bytes.contains(0), !bytes.contains(47), name.utf8.elementsEqual(bytes)
            else { throw TransferFailure.invalid }
            return name
        }
    }
}

private struct ImportScope {
    let library: TransferDirectory

    // Check both directions before entering a directory, including alternate
    // spellings on case-insensitive volumes. A missing relationship is fatal.
    func inspect(_ path: String, info: stat) throws -> Bool {
        let isDirectory = info.st_mode & S_IFMT == S_IFDIR
        let lower = path.lowercased() + "/"
        guard isDirectory || regularFile(info), info.st_flags & UInt32(SF_DATALESS) == 0,
              !lower.contains("/library/cloudstorage/"), !lower.contains("/library/mobile documents/")
        else { throw TransferFailure.changed }
        try library.verify()
        let root = URL(fileURLWithPath: library.path, isDirectory: true)
        let item = URL(fileURLWithPath: path, isDirectory: isDirectory)
        var relation = FileManager.URLRelationship.other
        try FileManager.default.getRelationship(&relation, ofDirectoryAt: root, toItemAt: item)
        guard relation == .other else { throw TransferFailure.invalid }
        if isDirectory {
            try FileManager.default.getRelationship(&relation, ofDirectoryAt: item, toItemAt: root)
            guard relation == .other else { throw TransferFailure.invalid }
        }
        let values = try item.resourceValues(forKeys: [.isUbiquitousItemKey, .isHiddenKey])
        // Local APFS items can omit the ubiquitous key altogether.
        guard let hidden = values.isHidden, values.isUbiquitousItem != true,
              !FileManager.default.isUbiquitousItem(at: item) else { throw TransferFailure.changed }
        return hidden || info.st_flags & UInt32(UF_HIDDEN) != 0
    }
}

// Shared by the local fingerprint, authorized send and external-volume copy.
// Keep one bounded buffer live and check EOF even for an empty selection.
private func streamFile(_ fd: Int32, size: UInt64, check: () throws -> Void,
                        consume: (Data) throws -> Void) throws -> Data {
    var hasher = SHA256()
    var remaining = Int(size)
    while remaining > 0 {
        let length = min(remaining, TransferWire.chunkSize)
        var block = Data(count: length)
        defer { block.resetBytes(in: block.indices) }
        try block.withUnsafeMutableBytes { buffer in
            var offset = 0
            while offset < length {
                try check()
                let n = Darwin.read(fd, buffer.baseAddress! + offset, length - offset)
                if n < 0 && errno == EINTR { continue }
                guard n > 0 else { throw TransferFailure.changed }
                offset += n
            }
        }
        hasher.update(data: block)
        try consume(block)
        remaining -= length
    }
    try check()
    var extra: UInt8 = 0
    guard Darwin.read(fd, &extra, 1) == 0 else { throw TransferFailure.changed }
    return Data(hasher.finalize())
}

// At most 64 KiB of local block hashes per selection (4 MiB per batch).
// Beyond 128 MiB of input, only additional hashes go to an anonymous inode.
// Neither the index nor plaintext blocks are sent with the manifest.
private final class TransferBlockIndex {
    private var hashes = Data()
    private var overflow: Int32 = -1

    deinit { if overflow >= 0 { Darwin.close(overflow) } }

    func append(_ block: Data, check: () throws -> Void) throws {
        let digest = Data(SHA256.hash(data: block))
        if hashes.count < 65_536 {
            hashes.append(digest)
            return
        }
        if overflow < 0 {
            overflow = try TransferDirectory("/private/tmp", writable: true).anonymousStage()
        }
        try writeBlock(digest, to: overflow, check: check)
    }

    func verify(_ block: Data, index: Int, check: () throws -> Void) throws {
        let digest = Data(SHA256.hash(data: block))
        let offset = index * digest.count
        if offset < hashes.count {
            guard hashes[offset..<(offset + digest.count)] == digest else { throw TransferFailure.integrity }
        } else {
            try check()
            var expected = Data(count: digest.count)
            let count = expected.withUnsafeMutableBytes {
                pread(overflow, $0.baseAddress, $0.count, off_t(offset - hashes.count))
            }
            guard count == digest.count, expected == digest else { throw TransferFailure.integrity }
        }
    }
}

struct TransferInputs {
    let files: [TransferFile]
    fileprivate let selections: [Selection]

    // Local selection only. No connection or retained file contents.
    init(urls: [URL], check: () throws -> Void = {}) throws {
        guard (1...64).contains(urls.count) else { throw TransferFailure.invalid }
        selections = try urls.map { url in
            try check()
            return try Selection(url)
        }
        files = try selections.map { source in
            let digest = try source.fingerprint(check: check)
            return try TransferFile(path: source.path, size: source.size, digest: digest)
        }
        try TransferFile.validate(files)
    }

    /// One host import, in picker order and then bytewise path order within
    /// each root. Ignore .DS_Store and skip dot/hidden descendants. Only files
    /// have records, so empty directories are omitted and an empty batch fails.
    init(importing urls: [URL], excluding library: URL, check: () throws -> Void) throws {
        try check()
        let scope = try ImportScope(library: TransferDirectory(TransferPaths.local(library, directory: true)))
        var selected: [Selection] = []
        var stack: [ImportCursor] = []
        var volume: dev_t?
        var seen = Set<ino_t>()

        func visit(_ parent: TransferDirectory, name: String, relative: String, directoryOnly: Bool = false) throws {
            let path = (parent.path == "/" ? "" : parent.path) + "/" + name
            try TransferPaths.validate(path)
            try parent.verify()
            let info = try parent.metadata(name)
            guard !directoryOnly || info.st_mode & S_IFMT == S_IFDIR,
                  volume == nil || info.st_dev == volume else { throw TransferFailure.changed }
            let hidden = try scope.inspect(path, info: info)
            if name == ".DS_Store" || (!stack.isEmpty && (name.utf8.first == 46 || hidden)) { return }
            volume = info.st_dev
            if info.st_mode & S_IFMT == S_IFDIR {
                stack.append(try ImportCursor(parent: parent, path: path, relative: relative, snapshot: info))
            } else {
                guard selected.count < 64, seen.insert(info.st_ino).inserted else { throw TransferFailure.invalid }
                selected.append(Selection(path: path, relative: relative, name: name, directory: parent,
                                          snapshot: info, scope: scope))
            }
        }

        for url in urls {
            try check()
            let start = selected.count
            let (parent, name) = TransferPaths.split(try TransferPaths.local(url, directory: true))
            try visit(TransferDirectory(parent), name: name, relative: name, directoryOnly: url.hasDirectoryPath)
            while let cursor = stack.last {
                try check()
                guard let child = try cursor.next() else { stack.removeLast(); continue }
                if child == "." || child == ".." { continue }
                try visit(cursor.directory, name: child, relative: cursor.relative + "/" + child)
            }
            selected[start...].sort { $0.path.utf8.lexicographicallyPrecedes($1.path.utf8) }
        }
        // Finish enumeration and enforce the single-batch bound before opening
        // any file for fingerprinting. The approved list is never expanded later.
        selections = selected
        files = try selected.map { source in
            try TransferFile(path: source.path, size: source.size, digest: source.fingerprint(check: check),
                             relativePath: source.relative)
        }
        try TransferFile.validate(files, importing: true)
    }

    func targets(in destination: String) throws -> [String] {
        try TransferPaths.targets(in: destination, files: files, importing: true)
    }

    func verify(check: () throws -> Void = {}) throws {
        for (source, file) in zip(selections, files) {
            guard try source.verifiedStream(check: check, consume: { _ in }) == file.digest else {
                throw TransferFailure.integrity
            }
        }
    }

    fileprivate struct Selection {
        let path: String
        let relative: String
        private let name: String
        private let directory: TransferDirectory
        private let snapshot: stat
        private let scope: ImportScope?
        private let blocks = TransferBlockIndex()
        var size: UInt64 { UInt64(snapshot.st_size) }

        init(_ url: URL) throws {
            let path = try TransferPaths.local(url, directory: false)
            let (parent, name) = TransferPaths.split(path)
            let directory = try TransferDirectory(parent)
            let info = try directory.metadata(name)
            guard regularFile(info) else { throw TransferFailure.changed }
            self.init(path: path, relative: name, name: name, directory: directory, snapshot: info, scope: nil)
        }

        fileprivate init(path: String, relative: String, name: String, directory: TransferDirectory,
                         snapshot: stat, scope: ImportScope?) {
            self.path = path
            self.relative = relative
            self.name = name
            self.directory = directory
            self.snapshot = snapshot
            self.scope = scope
        }

        func verify(_ descriptor: Int32? = nil) throws {
            try directory.verify()
            var current = stat()
            guard fstatat(directory.fd, name, &current, AT_SYMLINK_NOFOLLOW) == 0,
                  sameVersion(snapshot, current) else { throw TransferFailure.changed }
            if let descriptor {
                guard fstat(descriptor, &current) == 0, sameVersion(snapshot, current)
                else { throw TransferFailure.changed }
            } else if let scope {
                _ = try scope.inspect(path, info: current)
            }
        }

        func fingerprint(check: () throws -> Void) throws -> Data {
            try stream(check: check) { try blocks.append($0, check: check) }
        }

        func verifiedStream(check: () throws -> Void, consume: (Data) throws -> Void) throws -> Data {
            var index = 0
            return try stream(check: check) { block in
                // Verify the exact buffer passed on to consume, even if the
                // volume cannot distinguish two writes by their timestamps.
                try blocks.verify(block, index: index, check: check)
                try consume(block)
                index += 1
            }
        }

        private func stream(check: () throws -> Void, consume: (Data) throws -> Void) throws -> Data {
            try check()
            try verify()
            let fd = openat(directory.fd, name, O_RDONLY | transferOpenFlags)
            guard fd >= 0 else { throw TransferFailure.changed }
            defer { Darwin.close(fd) }
            let digest = try streamFile(fd, size: size, check: {
                try check()
                try verify(fd)
            }, consume: { block in
                try verify(fd)
                try consume(block)
            })
            try verify(fd)
            return digest
        }
    }
}

final class TransferOutput {
    let path: String
    fileprivate let directory: TransferDirectory
    fileprivate let useClone: Bool

    init(directory: URL) throws {
        path = try TransferPaths.local(directory, directory: true)
        self.directory = try TransferDirectory(path, writable: true)
        #if TRANSFER_WIRE_TEST_COPY
        useClone = false // Exercise removable-volume delivery on a synthetic APFS fixture.
        #else
        useClone = self.directory.isAPFS
        #endif
    }

    func targets(for files: [TransferFile]) throws -> [String] {
        try targets(for: files, importing: false)
    }

    fileprivate func targets(for files: [TransferFile], importing: Bool) throws -> [String] {
        let targets = try TransferPaths.targets(in: path, files: files, importing: importing)
        try directory.verify()
        for file in files { try directory.requireAbsent(file.folders.first ?? file.name) }
        return targets
    }
}

private func writeBlock(_ block: Data, to fd: Int32, didWrite: (Int) throws -> Void = { _ in },
                        check: () throws -> Void) throws {
    try block.withUnsafeBytes { buffer in
        var offset = 0
        while offset < buffer.count {
            try check()
            let n = Darwin.write(fd, buffer.baseAddress! + offset, buffer.count - offset)
            if n < 0 && errno == EINTR { continue }
            guard n > 0 else { throw TransferFailure.storage }
            offset += n
            try didWrite(n)
        }
    }
}

private extension TransferDirectory {
    // Unlink the empty mode-zero inode before storing any bytes.
    func anonymousStage() throws -> Int32 {
        guard isAPFS else { throw TransferFailure.storage }
        let parent = fd
        let temp = ".ga-transfer-" + UUID().uuidString
        let fd = openat(parent, temp, O_RDWR | O_CREAT | O_EXCL | transferOpenFlags, 0)
        guard fd >= 0 else { throw TransferFailure.storage }
        var opened = stat(), named = stat()
        guard fstat(fd, &opened) == 0,
              fstatat(parent, temp, &named, AT_SYMLINK_NOFOLLOW) == 0, sameNode(opened, named),
              unlinkat(parent, temp, 0) == 0, fstat(fd, &opened) == 0,
              opened.st_mode & S_IFMT == S_IFREG, opened.st_nlink == 0, opened.st_size == 0 else {
            Darwin.close(fd)
            throw TransferFailure.cleanup
        }
        return fd
    }
}

private extension TransferWire {
    // Only descriptors created by this receive may be reused. Resolve each
    // single component from a pinned parent; never adopt an existing folder.
    func parentDirectory(for file: TransferFile, in root: TransferDirectory,
                         created: inout [String: TransferDirectory],
                         publish: (_ commit: () throws -> Void) throws -> Void,
                         check: () throws -> Void) throws -> TransferDirectory {
        var parent = root
        for name in file.folders {
            try checkpoint(check)
            try requireWaitingPeer()
            try parent.verify()
            let path = parent.path + "/" + name
            if let existing = created[path] {
                try existing.verify()
                parent = existing
                continue
            }
            var child: TransferDirectory?
            try publish {
                try parent.verify()
                try requireWaitingPeer()
                try ensureLive {
                    guard child == nil else { throw TransferFailure.protocolError }
                    guard mkdirat(parent.fd, name, 0o700) == 0 else {
                        throw errno == EEXIST ? TransferFailure.conflict : TransferFailure.storage
                    }
                    let directory = try TransferDirectory(path, writable: true, parent: parent)
                    var opened = stat(), base = stat()
                    guard fstat(directory.fd, &opened) == 0, fstat(parent.fd, &base) == 0,
                          opened.st_dev == base.st_dev, sameNode(opened, try parent.metadata(name))
                    else { throw TransferFailure.changed }
                    child = directory
                }
            }
            guard let child else { throw TransferFailure.storage }
            try child.verify()
            created[path] = child
            parent = child
        }
        return parent
    }

    func store(_ file: TransferFile, in output: TransferOutput,
               created: inout [String: TransferDirectory],
               publish: (_ commit: () throws -> Void) throws -> Void, check: () throws -> Void) throws {
        let root = output.directory
        try checkpoint(check)
        try root.verify()
        if file.folders.isEmpty { try root.requireAbsent(file.name) }
        let staging = output.useClone ? root : try TransferDirectory("/private/tmp", writable: true)
        let fd = try staging.anonymousStage()
        defer { Darwin.close(fd) }
        var hash = SHA256()
        var remaining = Int(file.size)
        while remaining > 0 {
            let length = min(remaining, TransferWire.chunkSize)
            var block = try take(.chunk, length: length...length, check: check)
            defer { block.resetBytes(in: block.indices) }
            hash.update(data: block)
            try writeBlock(block, to: fd) {
                try checkpoint(check)
                try root.verify()
            }
            remaining -= length
        }
        try expect(.endFile, check: check)
        guard Data(hash.finalize()) == file.digest else { throw TransferFailure.integrity }
        try checkpoint(check)
        try requireWaitingPeer()
        var staged = stat()
        guard fchmod(fd, 0o600) == 0, fsync(fd) == 0, fstat(fd, &staged) == 0,
              staged.st_nlink == 0, staged.st_size == file.size else { throw TransferFailure.storage }
        try checkpoint(check)
        try requireWaitingPeer()
        // No directory is published until a complete verified file needs it.
        let directory = try parentDirectory(for: file, in: root, created: &created, publish: publish, check: check)
        if !file.folders.isEmpty {
            try checkpoint(check)
            try requireWaitingPeer()
            try root.verify()
        }
        try directory.verify()
        try directory.requireAbsent(file.name)
        if output.useClone {
            let flags = UInt32(CLONE_NOFOLLOW_ANY | CLONE_NOOWNERCOPY)
            var committed = false
            try publish {
                try verifyImportParent(directory, for: file)
                try ensureLive {
                    guard !committed else { throw TransferFailure.protocolError }
                    guard fclonefileat(fd, directory.fd, file.name, flags) == 0 else {
                        throw errno == EEXIST ? TransferFailure.conflict : TransferFailure.storage
                    }
                    committed = true
                }
            }
            guard committed else { throw TransferFailure.storage }
        } else {
            try copyVerified(fd, file: file, directory: directory, publish: publish, check: check)
        }
        try directory.verify()
        var final = stat()
        guard fstatat(directory.fd, file.name, &final, AT_SYMLINK_NOFOLLOW) == 0,
              regularFile(final), final.st_size == file.size else { throw TransferFailure.storage }
    }

    // A parent can be replaced while waiting for commit. Keep this traversal
    // out of the flat export permit.
    func verifyImportParent(_ directory: TransferDirectory, for file: TransferFile) throws {
        if !file.folders.isEmpty {
            try directory.verify()
            try requireWaitingPeer()
        }
    }

    // Without atomic cloning, create ONLY the approved name after complete
    // verification. Never run check(), copying, or fsync under the permit lock.
    // Unplugging or losing power can leave a partial copy at that name.
    func copyVerified(_ stage: Int32, file: TransferFile, directory: TransferDirectory,
                      publish: (_ commit: () throws -> Void) throws -> Void, check: () throws -> Void) throws {
        guard lseek(stage, 0, SEEK_SET) == 0 else { throw TransferFailure.storage }
        let flags = O_RDWR | O_CREAT | O_EXCL | transferOpenFlags
        let parent = directory.fd
        var target: Int32 = -1
        defer { if target >= 0 { Darwin.close(target) } }

        func matches() -> Bool {
            var opened = stat(), named = stat()
            return fstat(target, &opened) == 0 &&
                fstatat(parent, file.name, &named, AT_SYMLINK_NOFOLLOW) == 0 &&
                sameNode(opened, named) && regularFile(opened)
        }

        do {
            try publish {
                try verifyImportParent(directory, for: file)
                try ensureLive {
                    guard target < 0 else { throw TransferFailure.protocolError }
                    target = openat(parent, file.name, flags, 0o600)
                    guard target >= 0 else {
                        throw errno == EEXIST ? TransferFailure.conflict : TransferFailure.storage
                    }
                }
            }
            guard target >= 0 else { throw TransferFailure.storage }

            var snapshot = stat()
            guard matches(), fstat(target, &snapshot) == 0, snapshot.st_size == 0 else {
                throw TransferFailure.changed
            }
            func verifyTarget() throws {
                try checkpoint(check)
                try requireWaitingPeer()
                try directory.verify()
                var current = stat()
                guard matches(), fstat(target, &current) == 0, sameVersion(snapshot, current)
                else { throw TransferFailure.changed }
            }
            var written: UInt64 = 0
            let digest = try streamFile(stage, size: file.size, check: verifyTarget) { block in
                try writeBlock(block, to: target, didWrite: { count in
                    written += UInt64(count)
                    guard fstat(target, &snapshot) == 0, snapshot.st_size == written else {
                        throw TransferFailure.storage
                    }
                }, check: verifyTarget)
                try emit(.storageProgress, check: check)
            }
            guard digest == file.digest else { throw TransferFailure.integrity }
            try verifyTarget()
            guard fsync(target) == 0, lseek(target, 0, SEEK_SET) == 0 else { throw TransferFailure.storage }
            let stored = try streamFile(target, size: file.size, check: verifyTarget) { _ in
                try emit(.storageProgress, check: check)
            }
            guard stored == file.digest else { throw TransferFailure.integrity }
            try verifyTarget()
        } catch {
            if target >= 0 {
                _ = ftruncate(target, 0)
                // Never unlink a replacement, even on an error path.
                if !matches() || unlinkat(parent, file.name, 0) != 0 {
                    if (error as? TransferFailure) == .timeout { throw TransferFailure.timeout }
                    throw TransferFailure.cleanup
                }
            }
            throw error
        }
    }
}

// GAT2 uses big-endian integers. The header is magic, kind, a shared 64-bit
// sequence number, and a 32-bit payload length. No native struct padding.
private enum TransferFrame: UInt8 {
    case hello = 1, ready, manifest, accepted, chunk, endFile, stored, finish, finished, storageProgress
    // Only host -> guest import. Each record adds one length-prefixed UTF-8
    // source suffix after its absolute path. Flat GAT2 records stay unchanged.
    case importTree = 11

    static let magic: UInt32 = 0x47415432
    static let headerSize = 17
    static let manifestLimit = 1 + 64 * (8 + 32 + 2 + 1023)
}

private struct TransferBytes {
    var data = Data()

    mutating func put<T: FixedWidthInteger>(_ value: T) {
        withUnsafeBytes(of: value.bigEndian) { data.append(contentsOf: $0) }
    }

    mutating func put(_ path: String) {
        put(UInt16(path.utf8.count))
        data.append(contentsOf: path.utf8)
    }

    mutating func put(_ files: [TransferFile], tree: Bool = false) {
        put(UInt8(files.count))
        for file in files {
            put(file.size)
            data.append(file.digest)
            put(file.path)
            if tree { put(file.relativePath) }
        }
    }

    mutating func get<T: FixedWidthInteger>() throws -> T {
        guard data.count >= MemoryLayout<T>.size else { throw TransferFailure.protocolError }
        let value = data.withUnsafeBytes { $0.loadUnaligned(as: T.self) }
        data.removeFirst(MemoryLayout<T>.size)
        return T(bigEndian: value)
    }

    mutating func path() throws -> String {
        let length = Int(try get() as UInt16)
        guard (1...1023).contains(length), length <= data.count,
              let value = String(data: data.prefix(length), encoding: .utf8),
              value.utf8.elementsEqual(data.prefix(length)) else { throw TransferFailure.protocolError }
        data.removeFirst(length)
        return value
    }

    mutating func files(tree: Bool = false) throws -> [TransferFile] {
        let count = Int(try get() as UInt8)
        guard (1...64).contains(count) else { throw TransferFailure.protocolError }
        var result: [TransferFile] = []
        for _ in 0..<count {
            let size: UInt64 = try get()
            guard data.count >= 32 else { throw TransferFailure.protocolError }
            let digest = Data(data.prefix(32))
            data.removeFirst(32)
            let source = try path()
            result.append(try TransferFile(path: source, size: size, digest: digest,
                                           relativePath: tree ? path() : nil))
        }
        guard data.isEmpty, tree == result.contains(where: { !$0.folders.isEmpty })
        else { throw TransferFailure.protocolError }
        try TransferFile.validate(result, importing: tree)
        return result
    }
}

// One request per connection. The caller owns the approval decision and
// must not call the host's send/receive until it has that decision.
final class TransferWire: @unchecked Sendable {
    static let port: UInt32 = 53931
    fileprivate static let chunkSize = 65_536

    private let fd: Int32
    private let lock = NSLock()
    private var busy = false
    private var closed = false

    // Only the worker admitted by perform() accesses the protocol state.
    private var request: (hello: TransferHello, guest: Bool)?
    private var receivedReady = false
    private var sequence: UInt64 = 0
    private let approvalDeadline = ContinuousClock.now + .seconds(180)
    private var waitingForApproval = true
    private var deadline = ContinuousClock.now + .seconds(15)

    init(duplicating descriptor: Int32) throws {
        let copy = fcntl(descriptor, F_DUPFD_CLOEXEC, 0)
        guard copy >= 0 else { throw TransferFailure.disconnected }
        var enabled: Int32 = 1
        guard setsockopt(copy, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size)) == 0
        else { Darwin.close(copy); throw TransferFailure.disconnected }
        fd = copy
    }

    deinit { close() }

    func close() {
        lock.withLock {
            guard !closed else { return }
            closed = true
            // Wake any waiter, but don't recycle the fd under an active syscall.
            _ = shutdown(fd, SHUT_RDWR)
            if !busy { Darwin.close(fd) }
        }
    }

    private func perform<T>(_ operation: () throws -> T) throws -> T {
        try lock.withLock {
            guard !closed && !busy else { throw TransferFailure.disconnected }
            busy = true
        }
        defer {
            lock.withLock {
                busy = false
                if closed { Darwin.close(fd) }
            }
        }
        do { return try operation() }
        catch { close(); throw error }
    }

    // Serialize close against the one namespace operation. The worker never
    // holds this lock across a callback, a socket wait, copying or fsync.
    private func ensureLive(perform commit: () throws -> Void = {}) throws {
        try lock.withLock {
            guard !closed else { throw CancellationError() }
            guard ContinuousClock.now < deadline else { throw TransferFailure.timeout }
            try commit()
        }
    }

    private func checkpoint(_ check: () throws -> Void) throws {
        try ensureLive()
        try check()
        try ensureLive()
    }

    private func progress() {
        let idle = ContinuousClock.now + .seconds(15)
        deadline = waitingForApproval ? min(approvalDeadline, idle) : idle
    }

    private func approved() throws {
        try ensureLive()
        waitingForApproval = false
        progress()
    }

    private func io(_ length: Int, sending: Bool, check: () throws -> Void,
                    _ attempt: (Int, Int) -> Int) throws {
        var offset = 0
        while offset < length {
            try checkpoint(check)
            let n = attempt(offset, length - offset)
            if n > 0 {
                try ensureLive()
                offset += n
                progress()
                continue
            }
            if n < 0 && errno == EINTR { continue }
            guard n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) else {
                throw TransferFailure.disconnected
            }
            var event = pollfd(fd: fd, events: Int16(sending ? POLLOUT : POLLIN), revents: 0)
            let ready = poll(&event, 1, 100)
            if ready < 0 && errno == EINTR { continue }
            guard ready >= 0, ready == 0 || event.revents & event.events != 0
            else { throw TransferFailure.disconnected }
        }
    }

    private func write(_ data: Data, check: () throws -> Void) throws {
        try data.withUnsafeBytes { buffer in
            try io(buffer.count, sending: true, check: check) { offset, count in
                Darwin.send(fd, buffer.baseAddress! + offset, count, MSG_DONTWAIT)
            }
        }
    }

    private func read(_ length: Int, check: () throws -> Void) throws -> Data {
        var data = Data(count: length)
        try data.withUnsafeMutableBytes { buffer in
            try io(length, sending: false, check: check) { offset, count in
                Darwin.recv(fd, buffer.baseAddress! + offset, count, MSG_DONTWAIT)
            }
        }
        return data
    }

    private func emit(_ kind: TransferFrame, _ body: Data = Data(), check: () throws -> Void) throws {
        var header = TransferBytes()
        header.put(TransferFrame.magic)
        header.put(kind.rawValue)
        header.put(sequence)
        header.put(UInt32(body.count))
        try write(header.data, check: check)
        if !body.isEmpty { try write(body, check: check) }
        sequence += 1
    }

    private func readHeader(check: () throws -> Void) throws -> (TransferFrame, Int) {
        var header = TransferBytes(data: try read(TransferFrame.headerSize, check: check))
        guard try header.get() == TransferFrame.magic, let kind = TransferFrame(rawValue: try header.get()),
              try header.get() == sequence else { throw TransferFailure.protocolError }
        let count = Int(try header.get() as UInt32)
        sequence += 1
        return (kind, count)
    }

    private func take(_ kind: TransferFrame, length: ClosedRange<Int>, check: () throws -> Void) throws -> Data {
        let (received, count) = try readHeader(check: check)
        guard received == kind, length.contains(count) else { throw TransferFailure.protocolError }
        return try read(count, check: check)
    }

    // The external-volume path has two passes, writing and reading back.
    // Each completed block permits exactly one progress frame in each pass.
    private func waitForStorage(_ file: TransferFile, check: () throws -> Void) throws {
        let chunk = UInt64(Self.chunkSize)
        let limit = 2 * ((file.size + chunk - 1) / chunk)
        var progress: UInt64 = 0
        while true {
            let (kind, count) = try readHeader(check: check)
            guard count == 0 else { throw TransferFailure.protocolError }
            if kind == .stored && (progress == 0 || progress == limit) { return }
            guard kind == .storageProgress, progress < limit else { throw TransferFailure.protocolError }
            progress += 1
        }
    }

    private func expect(_ kind: TransferFrame, check: () throws -> Void) throws {
        _ = try take(kind, length: 0...0, check: check)
    }

    // At a turn boundary the peer must be waiting, not disconnected or
    // already sending the next file before our acknowledgement.
    private func requireWaitingPeer() throws {
        var event = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        guard poll(&event, 1, 0) == 0 else { throw TransferFailure.disconnected }
    }

    func sendHello(_ hello: TransferHello) throws {
        try perform {
            guard request == nil else { throw TransferFailure.protocolError }
            var bytes = TransferBytes()
            bytes.put(hello.direction.rawValue)
            switch hello.direction {
            case .importToGuest: bytes.put(hello.destination)
            case .exportFromGuest: bytes.put(hello.files)
            }
            try emit(.hello, bytes.data, check: {})
            request = (hello, true)
            deadline = approvalDeadline
        }
    }

    func receiveHello(confirmPeer: Bool = false) throws -> TransferHello {
        try perform {
            guard request == nil else { throw TransferFailure.protocolError }
            var bytes = TransferBytes(data: try take(.hello, length: 1...(1 + TransferFrame.manifestLimit), check: {}))
            guard let direction = TransferDirection(rawValue: try bytes.get()) else {
                throw TransferFailure.protocolError
            }
            let importing = direction == .importToGuest
            let hello = try TransferHello(direction: direction, files: importing ? [] : bytes.files(),
                                          destination: importing ? bytes.path() : "")
            guard bytes.data.isEmpty else { throw TransferFailure.protocolError }
            request = (hello, false)
            if confirmPeer && importing {
                // Consume READY now. Otherwise it can conceal a cancelled
                // receiver while the host is choosing or fingerprinting files.
                try expect(.ready, check: {})
                receivedReady = true
            }
            if confirmPeer { try requireWaitingPeer() }
            deadline = approvalDeadline
            return hello
        }
    }

    func checkRequester() throws {
        try lock.withLock {
            guard !closed, !busy, let request, !request.guest,
                  request.hello.direction == .exportFromGuest || receivedReady else { throw TransferFailure.disconnected }
            guard ContinuousClock.now < approvalDeadline else { throw TransferFailure.timeout }
            try requireWaitingPeer()
        }
    }

    func send(_ inputs: TransferInputs, check: () throws -> Void) throws {
        try perform {
            defer { close() }
            guard let request, request.guest == (request.hello.direction == .exportFromGuest)
            else { throw TransferFailure.protocolError }
            try checkpoint(check)
            if request.guest {
                guard inputs.files == request.hello.files else { throw TransferFailure.invalid }
            } else {
                try approved()
                _ = try inputs.targets(in: request.hello.destination)
            }
            if !receivedReady { try expect(.ready, check: check) }
            if request.guest { try approved() }
            for selection in inputs.selections {
                try checkpoint(check)
                try selection.verify()
            }
            let tree = inputs.files.contains { !$0.folders.isEmpty }
            var manifest = TransferBytes()
            manifest.put(inputs.files, tree: tree)
            try emit(tree ? .importTree : .manifest, manifest.data, check: check)
            try expect(.accepted, check: check)
            for (source, file) in zip(inputs.selections, inputs.files) {
                let digest = try source.verifiedStream(check: {
                    try checkpoint(check)
                    try requireWaitingPeer()
                }, consume: { block in
                    try emit(.chunk, block, check: check)
                })
                guard digest == file.digest else { throw TransferFailure.integrity }
                try emit(.endFile) {
                    try check()
                    try source.verify()
                }
                try waitForStorage(file, check: check)
            }
            try emit(.finish, check: check)
            try expect(.finished, check: check)
        }
    }

    func receive(_ output: TransferOutput, expected: [TransferFile]?,
                 publish: (_ commit: () throws -> Void) throws -> Void = { try $0() },
                 check: () throws -> Void) throws -> [TransferFile] {
        try perform {
            defer { close() }
            guard let request, request.guest == (request.hello.direction == .importToGuest)
            else { throw TransferFailure.protocolError }
            try checkpoint(check)
            if request.guest {
                guard expected == nil, output.path.utf8.elementsEqual(request.hello.destination.utf8)
                else { throw TransferFailure.invalid }
                try output.directory.verify()
            } else {
                try approved()
                guard let expected, expected == request.hello.files else { throw TransferFailure.invalid }
                _ = try output.targets(for: expected)
            }
            try emit(.ready, check: check)
            // For import the guest sends READY before the host opens its panel.
            if request.guest { deadline = approvalDeadline }
            let (kind, count) = try readHeader(check: check)
            let tree = kind == .importTree
            guard kind == .manifest || (request.guest && tree),
                  (1...TransferFrame.manifestLimit).contains(count) else { throw TransferFailure.protocolError }
            var bytes = TransferBytes(data: try read(count, check: check))
            if request.guest { try approved() }
            let files = try bytes.files(tree: tree)
            guard expected == nil || expected == files else { throw TransferFailure.invalid }
            _ = try output.targets(for: files, importing: tree)
            try emit(.accepted, check: check)
            var created: [String: TransferDirectory] = [:]
            for file in files {
                try store(file, in: output, created: &created, publish: publish, check: check)
                try emit(.stored, check: check)
            }
            try expect(.finish, check: check)
            try requireWaitingPeer()
            try emit(.finished, check: check)
            return files
        }
    }
}

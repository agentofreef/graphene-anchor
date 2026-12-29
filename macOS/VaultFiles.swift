import Darwin
import Foundation

struct VaultItem: Identifiable, Hashable {
    static let maxSize = 1_048_576
    static let previewLimit = 65_536
    static let overhead = 28
    static let batchLimit = 4

    let id: Data
    let size: Int
    var name: String { id.vaultHex }
    var shortID: String { String(name.prefix(16)) }
}

struct VaultCleanupFailure: LocalizedError {
    let cause: Error?

    var errorDescription: String? {
        let reason = cause.map { $0 is CancellationError ? "" : $0.localizedDescription + " " } ?? ""
        return reason + "警告：无法确认暂存文件已清理。请检查目标目录（含隐藏项）。"
    }
}

final class VaultDirectory {
    let path: String
    private let descriptor: Int32
    private let isPrivate: Bool
    private static let flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY | O_NONBLOCK | O_CLOEXEC
    private static let changed = LabError("文件或目录已变更、权限异常或含链接，操作已停止。")

    static func validName(_ name: String) -> Bool {
        !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && name != "." && name != ".." &&
        name.utf8.count <= 255 && !name.unicodeScalars.contains {
            "/\\:".unicodeScalars.contains($0) || [.control, .format, .lineSeparator, .paragraphSeparator].contains($0.properties.generalCategory)
        }
    }

    static func library(in root: URL) throws -> VaultDirectory {
        let parent = try VaultDirectory(root, privateMode: true)
        let name = "Vault"
        guard mkdirat(parent.descriptor, name, 0o700) == 0 || errno == EEXIST else {
            throw LabError("无法创建独立保护库。")
        }
        let folder = try VaultDirectory(root.appending(path: name, directoryHint: .isDirectory), privateMode: true)
        try parent.validate()
        return folder
    }

    init(_ url: URL, privateMode: Bool = false) throws {
        guard url.isFileURL, (url.host ?? "").isEmpty || url.host == "localhost",
              url.path.hasPrefix("/"), !url.path.utf8.contains(0) else { throw Self.changed }
        path = url.path
        isPrivate = privateMode
        descriptor = open(path, Self.flags)
        guard descriptor >= 0 else { throw Self.changed }
        try validate()
    }

    deinit { if descriptor >= 0 { close(descriptor) } }

    func validate() throws {
        let current = open(path, Self.flags)
        guard current >= 0 else { throw Self.changed }
        defer { close(current) }
        var before = stat(), now = stat()
        guard fstat(descriptor, &before) == 0, fstat(current, &now) == 0,
              before.st_dev == now.st_dev, before.st_ino == now.st_ino,
              !isPrivate || (now.st_uid == geteuid() && now.st_mode & 0o7777 == 0o700) else { throw Self.changed }
    }

    func exportPath(_ name: String, outside root: URL) throws -> String {
        let target = (path == "/" ? "" : path) + "/" + name
        guard Self.validName(name), target.utf8.count <= 1023,
              target.dropFirst().split(separator: "/", omittingEmptySubsequences: false).allSatisfy({ Self.validName(String($0)) }),
              !target.lowercased().hasPrefix(root.path.lowercased() + "/") else {
            throw LabError("请使用保护库以外的普通文件夹和有效文件名。")
        }
        try requireNew(name)
        return target
    }

    func requireNew(_ name: String) throws {
        try validate()
        var volume = statfs(), folder = stat()
        guard fstatfs(descriptor, &volume) == 0,
              volume.f_flags & UInt32(MNT_LOCAL | MNT_RDONLY | MNT_IGNORE_OWNERSHIP) == UInt32(MNT_LOCAL),
              withUnsafeBytes(of: volume.f_fstypename, { $0.prefix { $0 != 0 }.elementsEqual("apfs".utf8) }),
              fstat(descriptor, &folder) == 0, folder.st_uid == geteuid(), folder.st_mode & 0o022 == 0,
              Self.noAccessGrants(descriptor) else {
            throw LabError("请选择本人所有、未开放写入或额外授权的本地 APFS 文件夹。")
        }
        var attributes = stat()
        guard Self.validName(name), fstatat(descriptor, name, &attributes, AT_SYMLINK_NOFOLLOW) < 0,
              errno == ENOENT else { throw LabError("目标已存在或不可用，不会覆盖。请重新选择。") }
    }

    private static func noAccessGrants(_ file: Int32) -> Bool {
        guard let list = acl_get_fd_np(file, ACL_TYPE_EXTENDED) else { return errno == ENOENT }
        defer { acl_free(UnsafeMutableRawPointer(list)) }
        var cursor = ACL_FIRST_ENTRY.rawValue
        var entry: acl_entry_t?
        while acl_get_entry(list, cursor, &entry) == 0 {
            var tag = ACL_UNDEFINED_TAG
            guard let entry, acl_get_tag_type(entry, &tag) == 0, tag == ACL_EXTENDED_DENY else { return false }
            cursor = ACL_NEXT_ENTRY.rawValue
        }
        return errno == EINVAL
    }

    private func matches(_ name: String, _ file: Int32) -> Bool {
        var opened = stat(), current = stat()
        return fstat(file, &opened) == 0 && fstatat(descriptor, name, &current, AT_SYMLINK_NOFOLLOW) == 0 &&
            current.st_dev == opened.st_dev && current.st_ino == opened.st_ino && current.st_mode & S_IFMT == S_IFREG
    }

    private func regular(_ attributes: stat) -> Bool {
        attributes.st_mode & S_IFMT == S_IFREG && attributes.st_nlink == 1 &&
            (!isPrivate || (attributes.st_uid == geteuid() && attributes.st_mode & 0o7777 == 0o600))
    }

    func list() throws -> [VaultItem] {
        try validate()
        let copy = openat(descriptor, ".", Self.flags)
        guard copy >= 0 else { throw Self.changed }
        guard let directory = fdopendir(copy) else { close(copy); throw Self.changed }
        defer { closedir(directory) }
        var items: [VaultItem] = []
        while true {
            errno = 0
            guard let entry = readdir(directory) else {
                guard errno == 0 else { throw Self.changed }
                break
            }
            let name = withUnsafePointer(to: &entry.pointee.d_name) {
                String(cString: UnsafeRawPointer($0).assumingMemoryBound(to: CChar.self))
            }
            guard name.utf8.count == 32, name.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else { continue }
            var attributes = stat()
            guard fstatat(descriptor, name, &attributes, AT_SYMLINK_NOFOLLOW) == 0, regular(attributes),
                  attributes.st_size > VaultItem.overhead, attributes.st_size <= VaultItem.maxSize + VaultItem.overhead else {
                throw Self.changed
            }
            let bytes = stride(from: 0, to: 32, by: 2).compactMap { UInt8(name.dropFirst($0).prefix(2), radix: 16) }
            items.append(VaultItem(id: Data(bytes), size: Int(attributes.st_size) - VaultItem.overhead))
        }
        try validate()
        return items.sorted { $0.id.lexicographicallyPrecedes($1.id) }
    }

    struct Selection {
        let directory: VaultDirectory
        let name: String
        fileprivate let attributes: stat

        init(_ url: URL) throws {
            let folder = try VaultDirectory(url.deletingLastPathComponent())
            let filename = url.lastPathComponent
            var snapshot = stat()
            guard VaultDirectory.validName(filename),
                  fstatat(folder.descriptor, filename, &snapshot, AT_SYMLINK_NOFOLLOW) == 0,
                  folder.regular(snapshot) else { throw VaultDirectory.changed }
            directory = folder
            name = filename
            attributes = snapshot
        }

        fileprivate func matches(_ opened: stat) -> Bool {
            attributes.st_dev == opened.st_dev && attributes.st_ino == opened.st_ino &&
                attributes.st_size == opened.st_size &&
                attributes.st_ctimespec.tv_sec == opened.st_ctimespec.tv_sec &&
                attributes.st_ctimespec.tv_nsec == opened.st_ctimespec.tv_nsec
        }
    }

    func read(_ name: String, matching selected: Selection? = nil) throws -> Data {
        try validate()
        guard Self.validName(name) else { throw Self.changed }
        let file = openat(descriptor, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard file >= 0 else { throw Self.changed }
        defer { close(file) }
        var attributes = stat()
        let overhead = isPrivate ? VaultItem.overhead : 0
        guard fstat(file, &attributes) == 0, regular(attributes), attributes.st_size > overhead,
              attributes.st_size <= VaultItem.maxSize + overhead else {
            throw LabError("仅支持 1 字节至 1 MiB 的独立普通文件，不支持链接。")
        }
        if let selected {
            guard selected.directory === self, selected.name == name, selected.matches(attributes) else {
                throw Self.changed
            }
        }
        try PhoneMemory.disableCaching(file)
        var data = try PhoneMemory.buffer(count: Int(attributes.st_size))
        do {
            try data.withUnsafeMutableBytes { buffer in
                var offset = 0
                while offset < buffer.count {
                    try Task.checkCancellation()
                    let count = Darwin.read(file, buffer.baseAddress!.advanced(by: offset), buffer.count - offset)
                    guard count > 0 else { throw Self.changed }
                    offset += count
                }
            }
            try validate()
            var after = stat()
            guard matches(name, file), fstat(file, &after) == 0, regular(after), after.st_size == attributes.st_size,
                  after.st_ctimespec.tv_sec == attributes.st_ctimespec.tv_sec,
                  after.st_ctimespec.tv_nsec == attributes.st_ctimespec.tv_nsec else { throw Self.changed }
            return data
        } catch {
            data.resetBytes(in: data.indices)
            throw error
        }
    }

    private func withUnlinkedFile(_ operation: (Int32) throws -> Void) throws {
        let temporary = ".ga-" + UUID().uuidString
        let file = openat(descriptor, temporary, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW_ANY | O_CLOEXEC | O_NONBLOCK, 0)
        guard file >= 0 else { throw LabError("无法独占创建同目录暂存文件。") }
        do {
            var empty = stat()
            guard matches(temporary, file), unlinkat(descriptor, temporary, 0) == 0,
                  fstat(file, &empty) == 0, empty.st_nlink == 0 else { throw VaultCleanupFailure(cause: nil) }
            guard empty.st_uid == geteuid(), empty.st_mode & 0o7777 == 0, empty.st_size == 0,
                  Self.noAccessGrants(file) else { throw Self.changed }
            try operation(file)
        } catch {
            guard close(file) == 0 else { throw VaultCleanupFailure(cause: error) }
            throw error
        }
        guard close(file) == 0 else { throw VaultCleanupFailure(cause: nil) }
    }

    func create(_ name: String, data: Data, check: () throws -> Void,
                publish: (() throws -> Void) throws -> Void, published: () -> Void) throws {
        try requireNew(name)
        try check()
        try withUnlinkedFile { file in
            try data.withUnsafeBytes { buffer in
                var offset = 0
                while offset < buffer.count {
                    try check()
                    let count = write(file, buffer.baseAddress!.advanced(by: offset), min(65_536, buffer.count - offset))
                    guard count > 0 else { throw LabError("暂存写入未完成，已停止。") }
                    offset += count
                }
            }
            try check()
            var staged = stat()
            guard fchmod(file, 0o600) == 0, fsync(file) == 0, fstat(file, &staged) == 0,
                  staged.st_nlink == 0, staged.st_mode & 0o7777 == 0o600, staged.st_size == data.count else {
                throw Self.changed
            }
            try requireNew(name)
            try name.withCString { target in
                try publish {
                    guard fclonefileat(file, descriptor, target, UInt32(CLONE_NOFOLLOW_ANY | CLONE_NOOWNERCOPY)) == 0 else {
                        if errno == EEXIST { throw LabError("目标已存在，不会覆盖。请重新选择。") }
                        throw LabError("无法确认独占发布成功，请核对目标。")
                    }
                }
                published()
            }
            try check()
            try validate()
            var final = stat()
            guard fstatat(descriptor, name, &final, AT_SYMLINK_NOFOLLOW) == 0, regular(final),
                  final.st_uid == geteuid(), final.st_mode & 0o7777 == 0o600, final.st_size == data.count else {
                throw Self.changed
            }
        }
    }
}

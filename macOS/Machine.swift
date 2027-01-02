import Foundation
import Virtualization

struct LabError: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

enum ClockStyle: String, Codable, CaseIterable {
    case system, twelve, twentyFour
}

enum FreezePolicy: String, Codable, CaseIterable {
    case stop, snapshot
}

enum PhoneDiskFormat: String, Codable {
    case ga02 = "GA02", ga04 = "GA04", ga05 = "GA05"

    static let newVolumeDefault: Self = .ga05

    var fileName: String {
        switch self {
        case .ga02: return PhoneStorage.fileName
        case .ga04: return PhoneStorage.localFileName
        case .ga05: return PhoneStorage.sessionFileName
        }
    }

    var fileSize: Int64 {
        switch self {
        case .ga02, .ga04: return PhoneStorage.fileSize
        case .ga05: return PhoneStorage.sessionFileSize
        }
    }

    var createPermission: PhonePermission {
        switch self {
        case .ga02: return .createVolume
        case .ga04: return .createLocal
        case .ga05: return .createSession
        }
    }

    var openPermission: PhonePermission {
        switch self {
        case .ga02: return .openVolume
        case .ga04: return .openLocal
        case .ga05: return .openSession
        }
    }

    var title: String {
        switch self {
        case .ga02: return "GA02 · 手机加解密"
        case .ga04: return "GA04 · Mac 本地加解密"
        case .ga05: return "GA05 · Mac 本地整卷加解密"
        }
    }

    var notice: String {
        let scope = "手机独占卷主密钥。批准后 Mac 可读写整个系统盘。"
        switch self {
        case .ga02: return scope + "手机不交付页密钥，宿主仍可留存明文。"
        case .ga04: return scope + "恶意宿主可留存已交付的页密钥和明文，撤权后仍能解密对应页版本。"
        case .ga05:
            return scope + "同一卷每次获批后，Mac 独立进程都会收到相同的工作密钥。软件每 2 秒在线验证并限制持有时间，密钥本身不会到期。"
                + "密钥一旦泄露，撤权后仍可离线解密整卷的历史和后续版本。"
        }
    }
}

// Only an absent format key identifies an unversioned GA02 record. Explicit null is malformed.
private extension KeyedDecodingContainer {
    func decodeIfPresent(_ type: PhoneDiskFormat.Type, forKey key: Key) throws -> PhoneDiskFormat? {
        guard contains(key) else { return nil }
        return try decode(type, forKey: key)
    }
}

struct MachineSettings: Codable, Equatable {
    var name: String = "我的工作区"
    var sharedNetwork = true
    var timeZoneID: String? = nil
    var clock: ClockStyle = .system
    var networkTime: Bool? = nil
    var passwordCheck: Data? = nil
    var encryptedDisk: Bool? = nil
    var phoneVolumeID: Data? = nil
    var phoneFingerprint: Data? = nil
    private(set) var phoneDiskFormat: PhoneDiskFormat? = nil
    var freezePolicy: FreezePolicy? = nil
    var setup: WorkspaceSetup? = nil
    var cpuCount: Int? = nil
    var memoryGiB: Int? = nil

    var cores: Int { cpuCount ?? MachineStore.guestCPUCount }
    var ramGiB: Int { memoryGiB ?? Int(MachineStore.guestMemoryGiB) }
    var memoryBytes: UInt64 { UInt64(clamping: ramGiB) << 30 }
    var loginName: String { setup == nil ? "lab" : "user" }

    var resourceIssue: String? {
        guard MachineStore.coreOptions.contains(cores), MachineStore.memoryOptions.contains(ramGiB) else {
            return "处理器或内存超出本机支持范围，请调整配置。"
        }
        return nil
    }

    func validateResources() throws {
        if let resourceIssue { throw LabError(resourceIssue) }
    }

    var phoneFormat: PhoneDiskFormat { phoneDiskFormat ?? .ga02 }
    var effectiveFreezePolicy: FreezePolicy { freezePolicy ?? .stop }

    var volumeLabel: String? {
        phoneVolumeID?.prefix(8).map { String(format: "%02X", $0) }.joined()
    }

    func newPhoneVolume(for phone: PhonePin, format: PhoneDiskFormat = .newVolumeDefault) throws -> Self {
        guard format == .newVolumeDefault else {
            throw LabError("新建工作区仅支持 \(PhoneDiskFormat.newVolumeDefault.rawValue)。")
        }
        let volume = try PhoneProof.randomBytes()
        guard volume != phoneVolumeID, volume.contains(where: { $0 != 0 }) else { throw PhoneError.challenge }
        var result = self
        result.encryptedDisk = true
        result.passwordCheck = nil
        result.phoneVolumeID = volume
        result.phoneFingerprint = phone.fingerprint
        result.phoneDiskFormat = format
        return result
    }

    func requireSameDisk(as original: Self) throws {
        guard phoneVolumeID != nil, phoneVolumeID == original.phoneVolumeID,
              phoneFingerprint == original.phoneFingerprint, phoneDiskFormat == original.phoneDiskFormat,
              encryptedDisk == true, passwordCheck == nil else {
            throw LabError("不能通过修改配置更换磁盘身份或格式。")
        }
    }

    func requirePhone(_ phone: PhonePin) throws {
        if phoneVolumeID != nil && phoneFingerprint != phone.fingerprint {
            throw LabError("这不是创建此卷的手机。请重新绑定原手机，不能更换解密设备。")
        }
    }
}

struct MachineStorage {
    let allocatedBytes: Int64
    let capacityBytes: Int64
}

private struct FileIdentity: Equatable {
    let device: dev_t
    let inode: ino_t

    init(_ attributes: stat) {
        device = attributes.st_dev
        inode = attributes.st_ino
    }
}

struct MachineRecord: Identifiable, Equatable {
    let folder: URL
    let settings: MachineSettings
    var problem: String?
    fileprivate var identity: [URL: FileIdentity] = [:]
    var id: URL { folder }
    var isEncrypted: Bool { settings.encryptedDisk == true }
    var isPhoneDisk: Bool { settings.phoneVolumeID != nil }
    var hasSavedSnapshot: Bool { identity[folder.appending(path: PhoneSnapshotArchive.name)] != nil }

    func requireSnapshotIdentity() throws {
        let url = folder.appending(path: PhoneSnapshotArchive.name)
        guard hasSavedSnapshot, try MachineStore.archiveIdentity(in: folder) == identity[url] else {
            throw LabError("快照已改变，请刷新工作区。")
        }
    }

    func removeSavedSnapshot() throws {
        guard let original = identity[folder.appending(path: PhoneSnapshotArchive.name)] else {
            throw PhoneError.order
        }
        try PhoneSnapshotArchive.discard(in: folder, expected: (original.device, original.inode))
    }
    var diskURL: URL {
        folder.appending(path: isPhoneDisk ? settings.phoneFormat.fileName : isEncrypted ? EncryptedDisk.fileName : "Disk.img")
    }

    func sharesDisk(with other: MachineRecord) -> Bool {
        guard let volume = settings.phoneVolumeID, let peer = other.settings.phoneVolumeID,
              volume.count == 32, peer.count == 32, let folderID = identity[folder],
              let diskID = identity[diskURL], let peerFolder = other.identity[other.folder],
              let peerDisk = other.identity[other.diskURL] else { return true }
        return id == other.id || volume == peer || folderID == peerFolder || diskID == peerDisk
    }

    func matches(_ disk: PhoneDisk) -> Bool {
        disk.folder == folder && disk.id == settings.phoneVolumeID && disk.format == settings.phoneFormat
    }

    func authorizationScope() throws -> Data {
        guard identity[folder] != nil, identity[diskURL] != nil, let volume = settings.phoneVolumeID else {
            throw LabError("旧版磁盘没有手机密钥，不能启动。请新建工作区。")
        }
        return volume
    }

    init(folder: URL, settings: MachineSettings, problem: String? = nil) {
        self.folder = folder
        self.settings = settings
        self.problem = problem
    }
}

final class MachineStore {
    static let guestCPUCount: Int = 8
    static let supportedCores = [4, 6, 8, 10, 12, 14, 16]
    static let supportedRAM = [8, 12, 16]
    static var coreOptions: [Int] {
        supportedCores.filter {
            $0 >= VZVirtualMachineConfiguration.minimumAllowedCPUCount &&
            $0 <= VZVirtualMachineConfiguration.maximumAllowedCPUCount
        }
    }
    static var memoryOptions: [Int] {
        supportedRAM.filter {
            (VZVirtualMachineConfiguration.minimumAllowedMemorySize...VZVirtualMachineConfiguration.maximumAllowedMemorySize)
                .contains(UInt64($0) << 30)
        }
    }
    static let guestMemorySize: UInt64 = 16 << 30
    static let guestSnapshotCapacity: UInt64 = guestMemorySize + guestMemorySize / 4
    static let guestMemoryGiB = guestMemorySize >> 30

    struct StagingFolder {
        let url: URL
        let format: PhoneDiskFormat
        fileprivate let identity: FileIdentity
        fileprivate var diskIdentity: FileIdentity?
    }

    static let firstBootMarkerName = "PendingFirstBoot"
    private static let defaultBundleName = "Workspace.bundle"
    private static let settingsName = "Settings.json"
    private static let settingsMarkerName = "SettingsRequired"
    static let machineFiles = ["Disk.img", "AuxiliaryStorage", "HardwareModel", "MachineIdentifier"]

    let root: URL
    let bundle: URL
    private let rootIdentity: FileIdentity
    private let lock: Int32

    convenience init() throws {
        guard VZVirtualMachine.isSupported else { throw LabError("此 Mac 不支持硬件虚拟化。") }
        let support = URL.applicationSupportDirectory
        try FileManager.default.createDirectory(at: support, withIntermediateDirectories: true)
        guard let parent = realpath(support.path, nil) else { throw LabError("无法定位应用支持目录。") }
        defer { free(parent) }
        let root = URL(fileURLWithPath: String(cString: parent), isDirectory: true)
            .appending(path: "GrapheneAnchorLab", directoryHint: .isDirectory)
        try self.init(library: root)
    }

    #if LAB_VOLUME_BACKUP_TESTS
    convenience init(testRoot: URL) throws {
        guard try Self.status(testRoot) == nil else { throw PhoneError.order }
        try self.init(library: testRoot)
    }
    #endif

    private init(library: URL) throws {
        root = library
        bundle = root.appending(path: Self.defaultBundleName, directoryHint: .isDirectory)
        if mkdir(root.path, 0o700) != 0, errno != EEXIST {
            throw LabError("无法创建工作区目录。")
        }
        rootIdentity = FileIdentity(try Self.requireDirectory(root))
        let descriptor = open(root.appending(path: "machine.lock").path,
                              O_CREAT | O_RDWR | O_NOFOLLOW_ANY | O_CLOEXEC | O_NONBLOCK, 0o600)
        guard descriptor >= 0 else { throw LabError("无法打开工作区锁。") }
        var attributes = stat()
        guard fstat(descriptor, &attributes) == 0, Self.isIndependentFile(attributes) else {
            close(descriptor)
            throw LabError("工作区锁必须是独立文件。")
        }
        guard flock(descriptor, LOCK_EX | LOCK_NB) == 0 else {
            close(descriptor)
            throw LabError("测试机正在使用中。请先关闭另一个演示或安装进程。")
        }
        lock = descriptor
    }

    deinit { close(lock) }

    private static func status(_ url: URL) throws -> stat? {
        var attributes = stat()
        let path = url.path
        let item = path.hasSuffix("/") ? String(path.dropLast()) : path
        guard lstat(item, &attributes) == 0 else {
            if errno == ENOENT { return nil }
            throw LabError("无法检查 \(url.lastPathComponent)。")
        }
        return attributes
    }

    private static func openDirectory(_ folder: URL) throws -> Int32 {
        let descriptor = open(folder.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY | O_CLOEXEC | O_NONBLOCK)
        guard descriptor >= 0 else {
            throw LabError("\(folder.lastPathComponent) 必须是独立目录，不能使用链接。")
        }
        return descriptor
    }

    @discardableResult
    private static func requireDirectory(_ folder: URL) throws -> stat {
        let descriptor = try openDirectory(folder)
        defer { close(descriptor) }
        var attributes = stat()
        guard fstat(descriptor, &attributes) == 0 else { throw LabError("无法检查 \(folder.lastPathComponent)。") }
        return attributes
    }

    private static func isIndependentFile(_ attributes: stat) -> Bool {
        attributes.st_mode & S_IFMT == S_IFREG && attributes.st_nlink == 1
    }

    @discardableResult
    static func requireFile(_ url: URL) throws -> stat {
        guard url.isFileURL, (url.host ?? "").isEmpty || url.host == "localhost",
              !url.path.utf8.contains(0), let attributes = try status(url), isIndependentFile(attributes),
              attributes.st_size > 0 else {
            throw LabError("\(url.lastPathComponent) 必须是非空本地文件，不能使用链接。")
        }
        return attributes
    }

    @discardableResult
    private static func requireMachineFiles(at folder: URL) throws -> [URL: FileIdentity] {
        var files: [URL: FileIdentity] = [:]
        for name in machineFiles {
            let url = folder.appending(path: name)
            files[url] = FileIdentity(try requireFile(url))
        }
        return files
    }

    private static func phoneDiskNames(at folder: URL) throws -> [String] {
        try FileManager.default.contentsOfDirectory(atPath: folder.path).filter { $0.lowercased().hasPrefix("system.ga") }
    }

    static func requirePhoneDisk(at folder: URL, format: PhoneDiskFormat) throws -> stat {
        guard try phoneDiskNames(at: folder) == [format.fileName],
              try status(folder.appending(path: EncryptedDisk.fileName)) == nil else {
            throw LabError("系统盘缺失、格式不符或混用，必须仅有 \(format.fileName)。")
        }
        for name in machineFiles where try status(folder.appending(path: name)) != nil {
            throw LabError("手机授权的工作区中不允许存在明文的虚拟机文件。")
        }
        let file = try requireFile(folder.appending(path: format.fileName))
        guard file.st_size == format.fileSize, file.st_uid == geteuid(), file.st_mode & 0o7777 == 0o600 else {
            throw LabError("\(format.fileName) 长度或权限异常。")
        }
        return file
    }

    private static func storageFiles(at folder: URL, encrypted: Bool, phone: PhoneDiskFormat? = nil,
                                     volume: URL?) throws -> [URL: FileIdentity] {
        let image = folder.appending(path: EncryptedDisk.fileName)
        if let phone {
            guard volume == nil, encrypted else { throw LabError("检测到混合磁盘格式，拒绝打开。") }
            let file = try requirePhoneDisk(at: folder, format: phone)
            return [folder.appending(path: phone.fileName): FileIdentity(file)]
        }
        guard try phoneDiskNames(at: folder).isEmpty else { throw LabError("不能将手机授权盘作为旧工作区打开。") }
        if !encrypted {
            guard volume == nil, try status(image) == nil else { throw LabError("加密盘与配置不符，拒绝以旧格式打开。") }
            return try requireMachineFiles(at: folder)
        }
        for name in machineFiles where try status(folder.appending(path: name)) != nil {
            throw LabError("加密工作区内存在外置的虚拟机文件，已阻止操作。")
        }
        let identity = FileIdentity(try requireFile(image))
        if let volume {
            try EncryptedDisk.verifyMount(in: folder, volume: volume)
            try requireMachineFiles(at: volume)
            guard try requireFile(volume.appending(path: "Disk.img")).st_size == EncryptedDisk.capacity else {
                throw LabError("加密系统盘容量异常。")
            }
        } else {
            try EncryptedDisk.requireClosed(image)
            try EncryptedDisk.verifyImage(image)
        }
        return [image: identity]
    }

    private static func readFile(_ url: URL, limit: Int = 1024 * 1024,
                                 privateDirectory: Int32? = nil) throws -> (data: Data, identity: FileIdentity)? {
        guard let entry = try status(url) else { return nil }
        guard isIndependentFile(entry) else { throw LabError("\(url.lastPathComponent) 必须是独立文件。") }
        let flags = O_RDONLY | O_NOFOLLOW_ANY | O_CLOEXEC | O_NONBLOCK
        let descriptor: Int32
        if let privateDirectory {
            descriptor = openat(privateDirectory, url.lastPathComponent, flags)
        } else {
            descriptor = open(url.path, flags)
        }
        guard descriptor >= 0 else {
            throw LabError("无法打开 \(url.lastPathComponent)，请检查权限和文件链接。")
        }
        defer { close(descriptor) }
        var attributes = stat()
        guard fstat(descriptor, &attributes) == 0, isIndependentFile(attributes), attributes.st_size <= limit,
              FileIdentity(attributes) == FileIdentity(entry) else {
            throw LabError("\(url.lastPathComponent) 不是有效的独立文件。")
        }
        if privateDirectory != nil {
            guard attributes.st_uid == geteuid(), attributes.st_mode & 0o7777 == 0o600 else {
                throw LabError("\(url.lastPathComponent) 必须属于当前用户且权限为 0600。")
            }
        }
        let file = FileHandle(fileDescriptor: descriptor, closeOnDealloc: false)
        let data = try file.read(upToCount: limit + 1) ?? Data()
        guard data.count == attributes.st_size else { throw LabError("无法完整读取 \(url.lastPathComponent)。") }
        return (data, FileIdentity(attributes))
    }

    static func snapshotNetworkAddress(in folder: URL) throws -> Data {
        guard let address = try readFile(folder.appending(path: "NetworkMAC"), limit: 17)?.data,
              address.count == 17 else { throw PhoneError.order }
        return address
    }

    private static func hasUUID(_ name: String, prefix: String, suffix: String = "") -> Bool {
        guard name.hasPrefix(prefix), suffix.isEmpty || name.hasSuffix(suffix) else { return false }
        let identifier = String(name.dropFirst(prefix.count).dropLast(suffix.count))
        return identifier.utf8.count == 36 && UUID(uuidString: identifier) != nil
    }

    private static func isBundleName(_ name: String) -> Bool {
        name == defaultBundleName || hasUUID(name, prefix: "Workspace-", suffix: ".bundle")
    }

    @discardableResult
    private func checkFolder(_ folder: URL, temporaryPrefixes: [String] = []) throws -> stat {
        let name = folder.lastPathComponent
        let valid = temporaryPrefixes.isEmpty ? Self.isBundleName(name)
            : temporaryPrefixes.contains { Self.hasUUID(name, prefix: $0) }
        guard valid, folder == root.appending(path: name, directoryHint: .isDirectory) else {
            throw LabError("工作区路径无效。")
        }
        guard FileIdentity(try Self.requireDirectory(root)) == rootIdentity else {
            throw LabError("工作区根目录已更改，请重新打开应用。")
        }
        let directory = try Self.requireDirectory(folder)
        guard directory.st_dev == rootIdentity.device else { throw LabError("工作区不能是挂载点。") }
        return directory
    }

    private static func validated(_ settings: MachineSettings) throws -> MachineSettings {
        guard supportedCores.contains(settings.cores), supportedRAM.contains(settings.ramGiB) else {
            throw LabError("工作区硬件配置无效。")
        }
        var result = settings
        result.name = settings.name.trimmingCharacters(in: .whitespaces)
        guard !result.name.isEmpty, result.name.count <= 64, result.name.utf8.count <= 1024,
              settings.name.rangeOfCharacter(from: CharacterSet.controlCharacters.union(.newlines)) == nil else {
            throw LabError("工作区名称应为 1–64 个字符，不能包含控制字符或换行。")
        }
        if let zone = settings.timeZoneID, zone.isEmpty || TimeZone(identifier: zone) == nil {
            throw LabError("工作区时区无效。")
        }
        if let check = settings.passwordCheck, check.count != 48 {
            throw LabError("工作区密码验证数据无效。")
        }
        if let volume = settings.phoneVolumeID {
            guard volume.count == 32, volume.contains(where: { $0 != 0 }), settings.encryptedDisk == true,
                  (settings.phoneFormat == .ga02 && settings.phoneFingerprint == nil) || settings.phoneFingerprint?.count == 32,
                  settings.passwordCheck == nil else { throw LabError("手机授权盘标识或配置无效。") }
        } else if settings.phoneDiskFormat != nil {
            throw LabError("系统盘格式与卷标识不符。")
        } else if settings.encryptedDisk == true && settings.passwordCheck == nil {
            throw LabError("加密工作区缺少密码验证数据。")
        }
        return result
    }

    private static func settingsMarker(_ url: URL) throws -> FileIdentity? {
        guard let attributes = try status(url) else { return nil }
        guard isIndependentFile(attributes), attributes.st_size == 0 else {
            throw LabError("工作区配置标记无效。")
        }
        return FileIdentity(attributes)
    }

    // A truncated archive must still be visible for explicit deletion. Never
    // treat an unreadable snapshot as permission to boot over its disk.
    fileprivate static func archiveIdentity(in folder: URL) throws -> FileIdentity? {
        guard try PhoneSnapshotArchive.exists(in: folder) else { return nil }
        guard let item = try status(folder.appending(path: PhoneSnapshotArchive.name)),
              isIndependentFile(item), item.st_uid == geteuid() else { throw PhoneError.order }
        return FileIdentity(item)
    }

    private func snapshot(at folder: URL, volume: URL? = nil) throws -> MachineRecord {
        let directory = try checkFolder(folder)
        var identity = [folder: FileIdentity(directory)]
        let marker = folder.appending(path: Self.settingsMarkerName)
        identity[marker] = try Self.settingsMarker(marker)
        let url = folder.appending(path: Self.settingsName)
        let settings: MachineSettings
        if let file = try Self.readFile(url, limit: 64 * 1024) {
            guard let decoded = try? JSONDecoder().decode(MachineSettings.self, from: file.data) else {
                throw LabError("工作区配置损坏，已禁止启动。")
            }
            settings = try Self.validated(decoded)
            identity[url] = file.identity
        } else {
            guard folder == bundle, identity[marker] == nil else { throw LabError("工作区配置缺失，已禁止启动。") }
            settings = MachineSettings()
        }
        let files = try Self.storageFiles(at: folder, encrypted: settings.encryptedDisk == true,
                                          phone: settings.phoneVolumeID == nil ? nil : settings.phoneFormat, volume: volume)
        identity.merge(files) { _, new in new }
        if settings.phoneVolumeID != nil {
            let archive = folder.appending(path: PhoneSnapshotArchive.name)
            identity[archive] = try Self.archiveIdentity(in: folder)
        }
        var record = MachineRecord(folder: folder, settings: settings)
        record.identity = identity
        return record
    }

    private static let phoneFileLock = NSLock()

    private static func pairingDirectory(_ root: URL, expected: FileIdentity? = nil) throws -> Int32 {
        let directory = try Self.openDirectory(root)
        var attributes = stat()
        guard fstat(directory, &attributes) == 0, expected == nil || FileIdentity(attributes) == expected,
              attributes.st_uid == geteuid(), attributes.st_mode & 0o7777 == 0o700 else {
            close(directory)
            throw LabError("配对目录已更改，或不属于当前用户、权限不是 0700。")
        }
        return directory
    }

    private static func writePairingFile(_ data: Data, name: String, in directory: Int32, replace: Bool) throws {
        let temporary = ".\(name).\(UUID().uuidString)"
        let flags = O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW_ANY | O_NONBLOCK
        let descriptor = openat(directory, temporary, flags, 0o600)
        guard descriptor >= 0 else { throw LabError("无法创建 \(name) 临时文件。") }
        defer { unlinkat(directory, temporary, 0) }
        let file = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        try file.write(contentsOf: data)
        try file.synchronize()
        try file.close()
        guard renameatx_np(directory, temporary, directory, name, replace ? 0 : UInt32(RENAME_EXCL)) == 0 else {
            throw LabError("无法安全保存 \(name)，请核对原有资料。")
        }
    }

    static func macSigningReference(create: () throws -> Data) throws -> Data {
        let support = URL.applicationSupportDirectory
        guard let parent = realpath(support.path, nil) else { throw LabError("无法定位应用支持目录。") }
        defer { free(parent) }
        let root = URL(fileURLWithPath: String(cString: parent), isDirectory: true)
            .appending(path: "GrapheneAnchorLab", directoryHint: .isDirectory)
        let directory = try pairingDirectory(root)
        defer { close(directory) }
        let name = "mac-signing.sealed"
        let limit = 16 * 1024
        let url = root.appending(path: name)
        if let file = try readFile(url, limit: limit, privateDirectory: directory) {
            guard !file.data.isEmpty else { throw LabError("Mac 签名引用为空，拒绝替换。") }
            return file.data
        }
        let sealed = try create()
        guard !sealed.isEmpty, sealed.count <= limit else { throw LabError("Mac 签名引用长度无效。") }
        try writePairingFile(sealed, name: name, in: directory, replace: false)
        guard try readFile(url, limit: limit, privateDirectory: directory)?.data == sealed else {
            throw LabError("无法完整保存 Mac 签名引用。")
        }
        return sealed
    }

    func phonePinData() throws -> Data? {
        let directory = try Self.pairingDirectory(root, expected: rootIdentity)
        defer { close(directory) }
        return try Self.readFile(root.appending(path: "phone.pin"), limit: 4096, privateDirectory: directory)?.data
    }

    func phonePin() throws -> PhonePin {
        guard let data = try phonePinData() else {
            throw LabError("请在管理器中绑定 Android 手机；模拟器请运行 ./android/lab pair。")
        }
        return try PhonePin(stored: data)
    }

    func updatePhonePin(_ pin: PhonePin?, replacing previous: Data?) throws {
        try Self.phoneFileLock.withLock {
            let directory = try Self.pairingDirectory(root, expected: rootIdentity)
            defer { close(directory) }
            let current = try Self.readFile(root.appending(path: "phone.pin"), limit: 4096, privateDirectory: directory)
            guard current?.data == previous else { throw LabError("配对资料已更改，请重新打开配对页。") }
            if let pin {
                guard !pin.isSimulator else { throw PhoneError.pairing }
                if let previous { try pin.requireSameDevice(as: PhonePin(stored: previous)) }
                try Self.writePairingFile(pin.stored, name: "phone.pin", in: directory, replace: previous != nil)
            } else {
                guard previous != nil, unlinkat(directory, "phone.pin", 0) == 0 else {
                    throw LabError("无法移除手机配对资料。")
                }
            }
        }
    }

    func machines() throws -> [MachineRecord] {
        try Self.requireDirectory(root)
        let names = try FileManager.default.contentsOfDirectory(atPath: root.path).filter(Self.isBundleName)
        return names.sorted { left, right in
            if right == Self.defaultBundleName { return false }
            return left == Self.defaultBundleName || left < right
        }.map { name in
            let folder = root.appending(path: name, directoryHint: .isDirectory)
            do {
                return try snapshot(at: folder)
            } catch {
                return MachineRecord(folder: folder, settings: MachineSettings(name: name, sharedNetwork: false),
                                     problem: error.localizedDescription)
            }
        }
    }

    func requireCurrent(_ record: MachineRecord, volume: URL? = nil) throws {
        guard record.problem == nil, !record.identity.isEmpty, try snapshot(at: record.folder, volume: volume) == record else {
            throw LabError("工作区异常或已更改，请重新加载。")
        }
    }

    // Cold markers can only be managed on records loaded by snapshot(at:).
    static func requireBackupFolder(_ record: MachineRecord, directory: stat) throws {
        guard record.problem == nil, isBundleName(record.folder.lastPathComponent),
              record.settings.phoneFormat == .ga05, record.settings.phoneVolumeID != nil,
              FileIdentity(directory) == record.identity[record.folder],
              directory.st_uid == geteuid(), directory.st_mode & 0o7777 == 0o700,
              try validated(record.settings) == record.settings else { throw PhoneError.order }
    }

    static func requireColdSource(_ record: MachineRecord, disk: stat, marker: String) throws -> Bool {
        let settings = record.folder.appending(path: settingsName)
        let names = try FileManager.default.contentsOfDirectory(atPath: record.folder.path)
        let allowed = [PhoneStorage.sessionFileName, settingsName, settingsMarkerName, firstBootMarkerName,
                       "NetworkMAC", ".DS_Store", marker]
        guard !record.hasSavedSnapshot, names.allSatisfy(allowed.contains),
              try archiveIdentity(in: record.folder) == nil,
              FileIdentity(disk) == record.identity[record.diskURL],
              FileIdentity(try requirePhoneDisk(at: record.folder, format: .ga05)) == FileIdentity(disk),
              let file = try readFile(settings, limit: 64 * 1024), file.identity == record.identity[settings],
              try validated(JSONDecoder().decode(MachineSettings.self, from: file.data)) == record.settings
        else { throw LabError("系统盘、快照或配置已更改，无法确认工作区已关机。") }
        for name in names {
            guard let item = try status(record.folder.appending(path: name)), isIndependentFile(item),
                  item.st_uid == geteuid() else { throw PhoneError.order }
        }
        let required = record.folder.appending(path: settingsMarkerName)
        guard try settingsMarker(required) == record.identity[required] else { throw PhoneError.order }
        return try settingsMarker(record.folder.appending(path: firstBootMarkerName)) != nil
    }

    func requireBackupRoot(_ directory: stat, pin: PhonePin) throws {
        var current = stat(), held = stat()
        guard FileIdentity(directory) == rootIdentity, fstat(lock, &held) == 0,
              lstat(root.appending(path: "machine.lock").path, &current) == 0,
              Self.isIndependentFile(current), FileIdentity(current) == FileIdentity(held) else {
            throw LabError("工作区根目录或锁已更改。")
        }
        try pin.requireSameDevice(as: phonePin())
    }

    // Do not use the UI's filtered list. A failed install, delete or restore can
    // contain the same volume even if its configuration never made it to disk.
    func restoreNames(excluding volume: Data, staging: URL? = nil) throws -> [String] {
        let unsafe = LabError("已有同卷工作区，或存在损坏、未完成的工作区，无法安全恢复。")
        var names = [String]()
        guard FileIdentity(try Self.requireDirectory(root)) == rootIdentity else { throw unsafe }
        for leaf in try FileManager.default.contentsOfDirectory(atPath: root.path) {
            let folder = root.appending(path: leaf, directoryHint: .isDirectory)
            if folder == staging { continue }
            if Self.isBundleName(leaf) {
                let record: MachineRecord
                do {
                    record = try snapshot(at: folder)
                } catch {
                    throw LabError("无法核对 \(leaf)：\(error.localizedDescription) 请保留原件。仅在确认是未完成的恢复副本后，退出应用并将其移出工作区根目录。")
                }
                guard record.settings.phoneVolumeID != volume else { throw unsafe }
                if record.isPhoneDisk {
                    let settings = try Self.requireFile(folder.appending(path: Self.settingsName))
                    guard settings.st_uid == geteuid(), settings.st_mode & 0o400 != 0 else { throw unsafe }
                }
                names.append(record.settings.name)
            } else if Self.hasUUID(leaf, prefix: "Restore-") {
                throw LabError("发现未完成的恢复目录 \(leaf)。请退出应用，仅将确认未完成的恢复副本移出工作区根目录并保留，再重新恢复。")
            } else if leaf == "Vault" {
                let vault = try Self.requireDirectory(folder)
                guard vault.st_dev == rootIdentity.device, vault.st_uid == geteuid(),
                      vault.st_mode & 0o7777 == 0o700 else { throw unsafe }
                // A directory named Vault must not conceal a renamed bundle.
                for item in try FileManager.default.contentsOfDirectory(atPath: folder.path) {
                    guard item == ".DS_Store" || (item.utf8.count == 32 && item.utf8.allSatisfy({
                        (48...57).contains($0) || (97...102).contains($0)
                    })), let file = try Self.status(folder.appending(path: item)), Self.isIndependentFile(file)
                    else { throw unsafe }
                }
            } else {
                guard ["machine.lock", "phone.pin", "mac-signing.sealed", ".DS_Store"].contains(leaf),
                      let item = try Self.status(root.appending(path: leaf)), Self.isIndependentFile(item)
                else { throw unsafe }
            }
        }
        return names
    }

    func restoreTarget(_ settings: MachineSettings, existing: [String]) throws -> MachineRecord {
        var result = try Self.validated(settings)
        guard result == settings, result.phoneFormat == .ga05, result.phoneVolumeID != nil else {
            throw PhoneError.order
        }
        var index = 1
        while existing.contains(where: { $0.caseInsensitiveCompare(result.name) == .orderedSame }) {
            let suffix = " (\(index))"
            var base = String(settings.name.prefix(64 - suffix.count))
            while base.utf8.count + suffix.utf8.count > 1024 { base.removeLast() }
            result.name = (base.isEmpty ? "工作区" : base) + suffix
            index += 1
        }
        let leaf = "Workspace-\(UUID().uuidString).bundle"
        return MachineRecord(folder: root.appending(path: leaf, directoryHint: .isDirectory), settings: result)
    }

    func restoredRecord(at folder: URL) throws -> MachineRecord { try snapshot(at: folder) }

    // A successful native resume consumes only the snapshot. The mounted
    // disk, settings and directory must still be the same on clean shutdown.
    func stoppedRecord(after original: MachineRecord) throws -> MachineRecord {
        var expected = original
        expected.identity[original.folder.appending(path: PhoneSnapshotArchive.name)] = nil
        try requireCurrent(expected)
        return expected
    }

    func discardSnapshot(_ record: MachineRecord, authorize: () throws -> Void) throws {
        try requireCurrent(record)
        try record.requireSnapshotIdentity()
        try authorize()
        try record.removeSavedSnapshot()
    }

    private static func allocatedBytes(at url: URL, device: dev_t) throws -> Int64 {
        guard let entry = try status(url), entry.st_dev == device,
              entry.st_mode & S_IFMT == S_IFDIR || isIndependentFile(entry) else {
            throw LabError("工作区包含链接、挂载点或无效文件：\(url.lastPathComponent)。")
        }
        var bytes = entry.st_blocks * 512
        if entry.st_mode & S_IFMT == S_IFDIR {
            for child in try FileManager.default.contentsOfDirectory(at: url, includingPropertiesForKeys: []) {
                bytes += try allocatedBytes(at: child, device: device)
            }
        }
        return bytes
    }

    func storage(for record: MachineRecord) throws -> MachineStorage {
        try requireCurrent(record)
        let disk = try Self.requireFile(record.diskURL)
        let bytes = try Self.allocatedBytes(at: record.folder, device: disk.st_dev)
        return MachineStorage(allocatedBytes: bytes, capacityBytes: record.isEncrypted ? EncryptedDisk.capacity : disk.st_size)
    }

    func deletePermanently(_ record: MachineRecord, authorize: () throws -> Void) throws {
        _ = try storage(for: record)
        let parent = try Self.pairingDirectory(root, expected: rootIdentity)
        defer { close(parent) }
        let folder = try Self.openDirectory(record.folder)
        defer { close(folder) }
        let disk = record.diskURL.lastPathComponent
        let descriptor = openat(folder, disk, O_RDONLY | O_EXLOCK | O_NONBLOCK | O_NOFOLLOW_ANY | O_CLOEXEC)
        guard descriptor >= 0 else { throw LabError("无法独占访问系统盘，已取消删除。") }
        defer { close(descriptor) }
        let changed = LabError("工作区或系统盘已更改，已停止删除。")
        var attributes = stat()
        guard fstat(folder, &attributes) == 0, FileIdentity(attributes) == record.identity[record.folder],
              fstat(descriptor, &attributes) == 0, Self.isIndependentFile(attributes),
              FileIdentity(attributes) == record.identity[record.diskURL] else { throw changed }
        try requireCurrent(record)

        let original = record.folder.lastPathComponent
        let name = "Delete-\(UUID().uuidString)"
        let isolated = root.appending(path: name, directoryHint: .isDirectory)
        let flags = UInt32(RENAME_EXCL | RENAME_NOFOLLOW_ANY)
        try authorize()
        guard renameatx_np(parent, original, parent, name, flags) == 0 else {
            throw LabError("无法安全隔离工作区，已取消删除：\(String(cString: strerror(errno)))")
        }

        func isolatedIdentity() -> FileIdentity? {
            var current = stat()
            guard fstatat(parent, name, &current, AT_SYMLINK_NOFOLLOW) == 0 else { return nil }
            return FileIdentity(current)
        }
        let moved = isolatedIdentity()
        func requireIsolated() throws {
            guard moved == record.identity[record.folder],
                  FileIdentity(try checkFolder(isolated, temporaryPrefixes: ["Delete-"])) == moved,
                  fstatat(folder, disk, &attributes, AT_SYMLINK_NOFOLLOW) == 0, Self.isIndependentFile(attributes),
                  FileIdentity(attributes) == record.identity[record.diskURL] else { throw changed }
            if record.isPhoneDisk {
                let file = try Self.requirePhoneDisk(at: isolated, format: record.settings.phoneFormat)
                guard FileIdentity(file) == record.identity[record.diskURL] else { throw changed }
            }
        }
        do {
            try requireIsolated()
            let paths = try FileManager.default.subpathsOfDirectory(atPath: isolated.path)
            let entries = try paths.sorted(by: >).map { path -> (String, FileIdentity, Int32) in
                var item = stat()
                guard fstatat(folder, path, &item, AT_SYMLINK_NOFOLLOW_ANY) == 0, item.st_dev == rootIdentity.device,
                      item.st_mode & S_IFMT == S_IFDIR || Self.isIndependentFile(item) else { throw changed }
                return (path, FileIdentity(item), item.st_mode & S_IFMT == S_IFDIR ? AT_REMOVEDIR : 0)
            }
            try requireIsolated()
            try authorize()
            for (path, identity, kind) in entries {
                guard fstatat(folder, path, &attributes, AT_SYMLINK_NOFOLLOW_ANY) == 0,
                      FileIdentity(attributes) == identity else { throw changed }
                guard unlinkat(folder, path, kind | AT_SYMLINK_NOFOLLOW_ANY) == 0 else {
                    throw LabError("工作区删除未完成：\(String(cString: strerror(errno)))")
                }
            }
            guard isolatedIdentity() == moved, unlinkat(parent, name, AT_REMOVEDIR) == 0 else {
                throw LabError("无法移除隔离目录，工作区可能已部分删除。")
            }
        } catch {
            guard moved != nil, isolatedIdentity() == moved, renameatx_np(parent, name, parent, original, flags) == 0 else {
                var path = [CChar](repeating: 0, count: Int(MAXPATHLEN))
                let retained = moved == record.identity[record.folder] && fcntl(folder, F_GETPATH, &path) == 0
                    ? String(cString: path) : isolated.path
                throw LabError("\(error.localizedDescription) 无法还原至原位置，请检查保留位置：\(retained)")
            }
            throw error
        }
    }

    private func uniqueSettings(_ settings: MachineSettings, excluding folder: URL? = nil) throws -> MachineSettings {
        let result = try Self.validated(settings)
        guard try !machines().contains(where: { record in
            record.folder != folder && record.problem == nil &&
                record.settings.name.caseInsensitiveCompare(result.name) == .orderedSame
        }) else { throw LabError("工作区名称已存在，请换一个名称。") }
        return result
    }

    private func write(_ settings: MachineSettings, for destination: URL, staging: URL? = nil,
                       authorize: () throws -> Void) throws {
        let folder = staging ?? destination
        let data = try JSONEncoder().encode(settings)
        let url = folder.appending(path: Self.settingsName)
        if try Self.status(url) != nil { try Self.requireFile(url) }
        let marker = folder.appending(path: Self.settingsMarkerName)
        let needsMarker = try destination == bundle && Self.settingsMarker(marker) == nil
        try authorize()
        if needsMarker { try Data().write(to: marker, options: .withoutOverwriting) }
        do {
            if needsMarker { try authorize() }
            try data.write(to: url, options: .atomic)
        } catch {
            if needsMarker { unlink(marker.path) }
            throw error
        }
    }

    func save(_ settings: MachineSettings, for record: MachineRecord, authorize: () throws -> Void) throws -> MachineRecord {
        try requireCurrent(record)
        try settings.requireSameDisk(as: record.settings)
        guard !record.hasSavedSnapshot || (settings.cores == record.settings.cores &&
            settings.memoryBytes == record.settings.memoryBytes && settings.setup == record.settings.setup)
        else { throw LabError("请先恢复或删除快照，再修改硬件或初始化设置。") }
        if !record.hasSavedSnapshot { try settings.validateResources() }
        let result = try uniqueSettings(settings, excluding: record.folder)
        try write(result, for: record.folder, authorize: authorize)
        return try snapshot(at: record.folder)
    }

    func installationTarget(_ settings: MachineSettings, defaultOnly: Bool) throws -> MachineRecord {
        guard settings.phoneFormat == .newVolumeDefault, settings.phoneVolumeID != nil, settings.phoneFingerprint != nil else {
            throw LabError("新工作区必须绑定手机并使用 \(PhoneDiskFormat.newVolumeDefault.rawValue)，不支持时不会退回旧格式。")
        }
        try Self.requireDirectory(root)
        let folder: URL
        if try Self.status(bundle) == nil {
            folder = bundle
        } else {
            guard !defaultOnly else { throw LabError("已经安装了测试机，不会覆盖已有环境。") }
            folder = root.appending(path: "Workspace-\(UUID().uuidString).bundle", directoryHint: .isDirectory)
        }
        return MachineRecord(folder: folder, settings: try uniqueSettings(settings))
    }

    func createStagingFolder(format: PhoneDiskFormat) throws -> StagingFolder {
        guard format == .newVolumeDefault else { throw PhoneError.order }
        guard FileIdentity(try Self.requireDirectory(root)) == rootIdentity else {
            throw LabError("工作区根目录已更改，请重新打开应用。")
        }
        let staging = root.appending(path: "Install-\(UUID().uuidString)", directoryHint: .isDirectory)
        guard mkdir(staging.path, 0o700) == 0 else { throw LabError("无法创建临时安装目录。") }
        let directory = try checkFolder(staging, temporaryPrefixes: ["Install-"])
        return StagingFolder(url: staging, format: format, identity: FileIdentity(directory))
    }

    private func requireStagingFolder(_ staging: StagingFolder) throws {
        let current = try checkFolder(staging.url, temporaryPrefixes: ["Install-"])
        guard FileIdentity(current) == staging.identity, current.st_uid == geteuid(),
              current.st_mode & 0o7777 == 0o700 else { throw LabError("临时安装目录已更改，已停止操作。") }
    }

    func identifyInstallationDisk(in staging: inout StagingFolder) throws {
        try requireStagingFolder(staging)
        guard staging.diskIdentity == nil else { throw PhoneError.order }
        staging.diskIdentity = FileIdentity(try Self.requirePhoneDisk(at: staging.url, format: staging.format))
    }

    func requireInstallationDisk(_ staging: StagingFolder) throws {
        try requireStagingFolder(staging)
        let file = try Self.requirePhoneDisk(at: staging.url, format: staging.format)
        guard FileIdentity(file) == staging.diskIdentity else {
            throw LabError("安装的系统盘已更改，未发布工作区。")
        }
    }

    func discardStagingFolder(_ staging: StagingFolder) {
        do {
            try requireStagingFolder(staging)
            let names = try FileManager.default.contentsOfDirectory(atPath: staging.url.path)
            let diskName = staging.format.fileName
            let allowed = [diskName, Self.settingsName, Self.settingsMarkerName, Self.firstBootMarkerName]
            for name in names {
                guard allowed.contains(name), let item = try Self.status(staging.url.appending(path: name)),
                      Self.isIndependentFile(item), item.st_uid == geteuid(),
                      name != diskName || staging.diskIdentity == nil || FileIdentity(item) == staging.diskIdentity
                else { throw LabError("临时安装内容异常，已保留目录。") }
            }
            let directory = try Self.pairingDirectory(staging.url, expected: staging.identity)
            defer { close(directory) }
            for name in names where unlinkat(directory, name, 0) != 0 { throw LabError("无法清理 \(name)。") }
            try requireStagingFolder(staging)
            guard rmdir(staging.url.path) == 0 else { throw LabError("无法移除临时安装目录。") }
        } catch {
            fputs("警告：无法清理临时安装目录：\(error.localizedDescription)\n", stderr)
        }
    }

    func publish(_ record: MachineRecord, from installation: StagingFolder, pendingFirstBoot: Bool, link: PhoneBlockLink) throws {
        try requireInstallationDisk(installation)
        let staging = installation.url
        let format = installation.format
        guard record.settings.phoneFormat == format, link.permission == format.createPermission,
              link.volume == record.settings.phoneVolumeID, link.phoneFingerprint == record.settings.phoneFingerprint else {
            throw LabError("安装的 \(format.rawValue) 系统盘与创建授权不符。")
        }
        let name = record.folder.lastPathComponent
        guard Self.isBundleName(name), record.folder == root.appending(path: name, directoryHint: .isDirectory) else {
            throw LabError("安装路径无效。")
        }
        if pendingFirstBoot {
            try Data().write(to: staging.appending(path: Self.firstBootMarkerName), options: .withoutOverwriting)
        }
        try write(uniqueSettings(record.settings), for: record.folder, staging: staging, authorize: link.check)
        try record.settings.requirePhone(phonePin())
        try requireInstallationDisk(installation)
        guard let saved = try Self.readFile(staging.appending(path: Self.settingsName)),
              try JSONDecoder().decode(MachineSettings.self, from: saved.data) == record.settings else {
            throw LabError("安装的系统盘或配置已更改，未发布工作区。")
        }
        try link.publishInstallation(record.settings) {
            guard renamex_np(staging.path, record.folder.path, UInt32(RENAME_EXCL | RENAME_NOFOLLOW_ANY)) == 0 else {
                throw LabError("无法发布工作区，不会覆盖已有环境：\(String(cString: strerror(errno)))")
            }
        }
    }

    private func pendingFirstBootMarkerPath(at folder: URL) -> String? {
        do {
            try checkFolder(folder)
            let marker = folder.appending(path: Self.firstBootMarkerName, directoryHint: .notDirectory)
            guard let attributes = try Self.status(marker) else { return nil }
            guard Self.isIndependentFile(attributes), attributes.st_size == 0 else {
                throw LabError("首次开机标记无效，已忽略。")
            }
            return marker.path
        } catch {
            fputs("警告：\(error.localizedDescription)\n", stderr)
            return nil
        }
    }

    func hasPendingFirstBoot(at folder: URL) -> Bool { pendingFirstBootMarkerPath(at: folder) != nil }

    func finishFirstBoot(at folder: URL) {
        guard let path = pendingFirstBootMarkerPath(at: folder) else { return }
        if unlink(path) != 0, errno != ENOENT {
            fputs("警告：无法清除首次开机标记。\n", stderr)
        }
    }

    static var supportsQuickSetup: Bool {
        #if LAB_GUEST_PROVISIONING
        if #available(macOS 27.0, *) { return true }
        #endif
        return false
    }

    static func quickStartOptions(password: String, settings: MachineSettings) throws -> VZMacOSVirtualMachineStartOptions {
        #if LAB_GUEST_PROVISIONING
        if #available(macOS 27.0, *) {
            let validationError = LabError("快速设置验证失败，请检查密码后重试。")
            guard !password.isEmpty else { throw validationError }
            let guest = VZMacGuestProvisioningOptions()
            guest.username = settings.loginName
            guest.fullName = settings.setup == nil ? "GrapheneAnchor Lab" : "User"
            guest.password = password
            guest.logsInAutomatically = false
            guest.enablesRemoteLogin = false
            let options = VZMacOSVirtualMachineStartOptions()
            do {
                try options.setGuestProvisioning(guest)
            } catch {
                throw validationError
            }
            return options
        }
        #endif
        throw LabError("当前环境不支持快速设置。")
    }

    func configuration(at folder: URL, sharedNetwork: Bool = false, volume: URL? = nil, phoneDisk: PhoneDisk? = nil,
                       expected: MachineRecord? = nil, installing: MachineSettings? = nil) throws -> VZVirtualMachineConfiguration {
        let resources = expected?.settings ?? installing ?? MachineSettings()
        try resources.validateResources()
        let isBundle = Self.isBundleName(folder.lastPathComponent)
        if let expected, !isBundle || expected.folder != folder {
            throw LabError("工作区路径与已授权的工作区不符。")
        }
        if isBundle {
            let current = try snapshot(at: folder, volume: volume)
            if let expected, current != expected {
                throw LabError("已授权的工作区已更改，请重新加载。")
            }
            let saved = current.settings
            guard let phoneDisk, expected != nil, current.matches(phoneDisk), volume == nil else {
                throw LabError("已连接的系统盘与工作区身份或格式不符。")
            }
            guard !sharedNetwork || saved.sharedNetwork else {
                throw LabError("此工作区已禁用共享网络，请先保存网络设置。")
            }
        } else {
            guard !sharedNetwork else { throw LabError("安装和测量副本不能使用共享网络。") }
            if let phoneDisk {
                try checkFolder(folder, temporaryPrefixes: ["Install-"])
                guard phoneDisk.format == .newVolumeDefault, phoneDisk.folder == folder, volume == nil else {
                    throw LabError("安装必须使用 \(PhoneDiskFormat.newVolumeDefault.rawValue) 系统盘。")
                }
            } else {
                try checkFolder(folder, temporaryPrefixes: ["Probe-"])
                guard volume != nil else { throw LabError("测量必须使用临时加密盘。") }
            }
            _ = try Self.storageFiles(at: folder, encrypted: true, phone: phoneDisk?.format, volume: volume)
        }
        let files = phoneDisk?.platform.folder ?? volume ?? folder
        let diskURL = files.appending(path: "Disk.img")
        let auxiliaryURL = files.appending(path: "AuxiliaryStorage")
        guard let modelData = try Self.readFile(files.appending(path: "HardwareModel"))?.data,
              let identifierData = try Self.readFile(files.appending(path: "MachineIdentifier"))?.data,
              let model = VZMacHardwareModel(dataRepresentation: modelData), model.isSupported,
              let identifier = VZMacMachineIdentifier(dataRepresentation: identifierData),
              FileManager.default.isReadableFile(atPath: auxiliaryURL.path) else {
            throw LabError("测试机的硬件配置无效或与本机不兼容。")
        }
        let platform = VZMacPlatformConfiguration()
        platform.hardwareModel = model
        platform.machineIdentifier = identifier
        platform.auxiliaryStorage = VZMacAuxiliaryStorage(url: auxiliaryURL)
        let graphics = VZMacGraphicsDeviceConfiguration()
        graphics.displays = [VZMacGraphicsDisplayConfiguration(widthInPixels: 1920, heightInPixels: 1200, pixelsPerInch: 144)]
        let disk: VZStorageDeviceAttachment
        if let phoneDisk { disk = phoneDisk.bridge.attachment }
        else { disk = try VZDiskImageStorageDeviceAttachment(url: diskURL, readOnly: false) }
        let config = VZVirtualMachineConfiguration()
        config.platform = platform
        config.bootLoader = VZMacOSBootLoader()
        config.cpuCount = resources.cores
        config.memorySize = resources.memoryBytes
        config.graphicsDevices = [graphics]
        config.storageDevices = [VZVirtioBlockDeviceConfiguration(attachment: disk)]
        if sharedNetwork {
            let network = VZVirtioNetworkDeviceConfiguration()
            let macURL = folder.appending(path: "NetworkMAC")
            if let data = try Self.readFile(macURL, limit: 64)?.data {
                guard let text = String(data: data, encoding: .utf8), let address = VZMACAddress(string: text),
                      address.isLocallyAdministeredAddress, address.isUnicastAddress else {
                    throw LabError("NetworkMAC 无效，必须是包含本地单播 MAC 地址的普通文件。")
                }
                network.macAddress = address
            } else {
                try Data(network.macAddress.string.utf8).write(to: macURL, options: .withoutOverwriting)
            }
            config.networkDevices = [network]
        }
        config.keyboards = [VZMacKeyboardConfiguration()]
        config.pointingDevices = [VZMacTrackpadConfiguration()]
        try config.validate()
        if let expected { try requireCurrent(expected, volume: volume) }
        return config
    }
}

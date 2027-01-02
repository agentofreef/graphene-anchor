import CryptoKit
import Darwin
import Foundation

enum ColdVolume {
    fileprivate static let marker = "CleanShutdown.ga05"

    private static func directory(_ record: MachineRecord) throws -> BackupDirectory {
        let directory = try BackupDirectory(record.folder)
        try MachineStore.requireBackupFolder(record, directory: directory.info)
        return directory
    }

    static func invalidate(_ record: MachineRecord) throws {
        guard record.settings.phoneFormat == .ga05 else { return }
        let directory = try directory(record)
        if let before = try directory.entry(marker) {
            guard before.st_mode & 0o7777 == 0o600, (8...72).contains(before.st_size),
                  unlinkat(directory.fd, marker, 0) == 0 else { throw backupChanged }
            try directory.sync()
        }
        try directory.verify()
        try directory.requireNew(marker)
    }

    private static func message(_ settings: MachineSettings, disk: stat) throws -> Data {
        guard settings.phoneFormat == .ga05, let volume = settings.phoneVolumeID,
              let phone = settings.phoneFingerprint, volume.count == 32, phone.count == 32,
              disk.st_size == BackupPayload.size else { throw backupInvalid }
        var bytes = Data("GrapheneAnchor/GA05/clean-shutdown/v1".utf8) + volume + phone
        for value in [UInt64(truncatingIfNeeded: disk.st_dev), UInt64(disk.st_ino), UInt64(disk.st_gen),
                      UInt64(disk.st_size), UInt64(truncatingIfNeeded: disk.st_mtimespec.tv_sec),
                      UInt64(disk.st_mtimespec.tv_nsec), UInt64(truncatingIfNeeded: disk.st_ctimespec.tv_sec),
                      UInt64(disk.st_ctimespec.tv_nsec)] {
            bytes.append(backupBytes(value))
        }
        return bytes
    }

    // Clean, closed disks only. A live PhoneStorage must retain its own lock.
    static func mark(_ record: MachineRecord, identity: MacIdentity) throws {
        let directory = try directory(record)
        let disk = try BackupFile(directory, PhoneStorage.sessionFileName, exclusive: true)
        try sign(record, identity: identity, disk: disk)
    }

    // guestDidStop + successful persist. The caller holds O_EXLOCK on the
    // original descriptor throughout, and supplies its post-flush fstat.
    static func markPersisted(_ record: MachineRecord, identity: MacIdentity, expected: stat) throws {
        let disk = try BackupFile(directory(record), PhoneStorage.sessionFileName)
        guard sameBackupVersion(expected, disk.stamp) else { throw backupChanged }
        try sign(record, identity: identity, disk: disk)
    }

    private static func sign(_ record: MachineRecord, identity: MacIdentity, disk: BackupFile) throws {
        let directory = disk.directory
        _ = try MachineStore.requireColdSource(record, disk: disk.stamp, marker: marker)
        let signature = try identity.sign(message(record.settings, disk: disk.stamp))
        let temp = try BackupFile(directory, ".clean-\(UUID().uuidString)", creating: true)
        do {
            try temp.handle.write(contentsOf: signature)
            try temp.finish()
            try disk.verify()
            try directory.rename(temp.leaf, to: marker)
        } catch {
            try temp.removeOwned()
            throw error
        }
        try directory.sync()
        _ = try verify(record, disk: disk, identity: identity)
    }

    fileprivate static func stampRestored(_ settings: MachineSettings, disk: BackupFile,
                                          in staging: BackupStaging, identity: MacIdentity) throws {
        let signature = try identity.sign(message(settings, disk: disk.stamp))
        _ = try staging.create(marker, contents: signature)
    }

    fileprivate static func verify(_ record: MachineRecord, disk: BackupFile, identity: MacIdentity) throws -> Bool {
        try MachineStore.requireBackupFolder(record, directory: disk.directory.info)
        let pending = try MachineStore.requireColdSource(record, disk: disk.stamp, marker: marker)
        let file = try BackupFile(disk.directory, marker)
        guard file.stamp.st_mode & 0o7777 == 0o600, (8...72).contains(file.stamp.st_size) else { throw backupInvalid }
        let signature = try P256.Signing.ECDSASignature(derRepresentation: file.read(Int(file.stamp.st_size)))
        let publicKey = try P256.Signing.PublicKey(x963Representation: identity.publicKey)
        guard try publicKey.isValidSignature(signature, for: message(record.settings, disk: disk.stamp)) else {
            throw backupInvalid
        }
        try file.verify()
        try disk.verify()
        return pending
    }

    static func isEligible(_ record: MachineRecord, identity: MacIdentity) -> Bool {
        do {
            let disk = try BackupFile(directory(record), PhoneStorage.sessionFileName, exclusive: true)
            _ = try verify(record, disk: disk, identity: identity)
            return true
        } catch { return false }
    }
}

struct BackupPublicationUnconfirmed: LocalizedError {
    let exporting: Bool

    var errorDescription: String? {
        exporting
            ? "备份已发布，但无法确认目录已同步。请保留原卷并核对导出目录，切勿覆盖已有备份。"
            : "工作区已发布，但无法确认落盘或重新加载结果。请保留备份，重新登录并核对列表，切勿重复恢复或删除工作区。"
    }
}

// GAB1 | context[176] | UInt16 BE sealed length | phone-sealed config | sparse payload.
// Only the caller authenticates the phone's receipt and authorizes delivery.
// Neither a cold marker nor a parsed archive confers permission to open a disk.
final class VolumeBackupPlan {
    let context: Data
    let metadata: Data
    let path: String
    var exporting: Bool { record != nil }

    private let record: MachineRecord?
    private let store: MachineStore
    private let identity: MacIdentity
    private let pin: PhonePin
    private let selection: URL
    private let parent: BackupDirectory
    private let source: stat
    private let lock = NSLock()
    private var used = false

    // The GAB1 envelope is unchanged. Preserve canonical pre-wizard metadata
    // byte-for-byte; a new plan needs a reader that understands all of it.
    struct Config: Codable {
        let settings: MachineSettings
        let pendingFirstBoot: Bool
        private let settingsVersion: Int?

        private static func version(for settings: MachineSettings) -> Int? {
            settings.setup != nil || settings.cpuCount != nil || settings.memoryGiB != nil ? 2 : nil
        }

        init(settings: MachineSettings, pendingFirstBoot: Bool) {
            self.settings = settings
            self.pendingFirstBoot = pendingFirstBoot
            settingsVersion = Self.version(for: settings)
        }

        static func parse(_ data: Data) throws -> Self {
            let decoded = try JSONDecoder().decode(Self.self, from: data)
            guard try decoded.encoded() == data else { throw backupInvalid }
            return decoded
        }

        func encoded() throws -> Data {
            guard settingsVersion == Self.version(for: settings),
                  settings.passwordCheck == nil, settings.phoneFormat == .ga05, settings.encryptedDisk == true
            else { throw backupInvalid }
            let encoder = JSONEncoder()
            encoder.outputFormatting = .sortedKeys
            let bytes = try encoder.encode(self)
            guard (1...4096).contains(bytes.count) else { throw backupInvalid }
            return bytes
        }
    }

    private struct Header: Equatable {
        let context: Data
        let sealed: Data

        var bytes: Data { Data("GAB1".utf8) + context + backupBytes(UInt16(sealed.count)) + sealed }

        static func read(_ file: BackupFile) throws -> Header {
            try file.handle.seek(toOffset: 0)
            guard try file.read(4) == Data("GAB1".utf8) else { throw backupInvalid }
            let context = try file.read(176)
            let count = Int(try file.read(2).withUnsafeBytes { UInt16(bigEndian: $0.loadUnaligned(as: UInt16.self)) })
            guard (29...4124).contains(count) else { throw backupInvalid }
            return Header(context: context, sealed: try file.read(count))
        }
    }

    private init(store: MachineStore, record: MachineRecord?, url: URL, parent: BackupDirectory,
                 source: stat, identity: MacIdentity, pin: PhonePin, context: Data, metadata: Data) {
        self.store = store
        self.record = record
        selection = url
        path = url.path
        self.parent = parent
        self.source = source
        self.identity = identity
        self.pin = pin
        self.context = context
        self.metadata = metadata
    }

    private static func validate(_ context: Data, identity: MacIdentity, pin: PhonePin) throws {
        guard context.count == 176, context[32..<64] == Data(SHA256.hash(data: identity.publicKey)),
              context[64..<96] == pin.fingerprint, context[136..<144] == backupBytes(UInt64(BackupPayload.size))
        else { throw backupInvalid }
        for field in [0..<32, 32..<64, 64..<96, 96..<128, 128..<136, 136..<144, 144..<176] {
            guard context[field].contains(where: { $0 != 0 }) else { throw backupInvalid }
        }
    }

    private static func root(_ store: MachineStore, pin: PhonePin) throws -> BackupDirectory {
        let root = try BackupDirectory(store.root)
        try store.requireBackupRoot(root.info, pin: pin)
        return root
    }

    private static func configuration(_ store: MachineStore, record: MachineRecord, disk: BackupFile,
                                      identity: MacIdentity, pin: PhonePin) throws -> Data {
        try store.requireCurrent(record)
        try record.settings.requirePhone(pin)
        let pending = try ColdVolume.verify(record, disk: disk, identity: identity)
        return try Config(settings: record.settings, pendingFirstBoot: pending).encoded()
    }

    static func forExport(store: MachineStore, record: MachineRecord, destination: URL,
                          identity: MacIdentity, pin: PhonePin, check: () throws -> Void,
                          progress: (Double) -> Void) throws -> VolumeBackupPlan {
        try check()
        let root = try root(store, pin: pin)
        let parent = try BackupDirectory.selected(destination, outside: root)
        try parent.requireNew(destination.lastPathComponent)
        try store.requireCurrent(record)
        guard record.settings.phoneFormat == .ga05, let volume = record.settings.phoneVolumeID else { throw backupInvalid }
        let disk = try BackupFile(BackupDirectory(record.folder), PhoneStorage.sessionFileName, exclusive: true)
        let config = try configuration(store, record: record, disk: disk, identity: identity, pin: pin)
        var context = volume + Data(SHA256.hash(data: identity.publicKey)) + pin.fingerprint
        context.append(try PhoneProof.randomBytes())
        context.append(backupBytes(UInt64(Date().timeIntervalSince1970)))
        context.append(backupBytes(UInt64(BackupPayload.size)))
        context.append(try BackupPayload.pack(disk, check: check, progress: progress))
        try validate(context, identity: identity, pin: pin)
        let plan = VolumeBackupPlan(store: store, record: record, url: destination, parent: parent,
                                    source: disk.stamp, identity: identity, pin: pin, context: context, metadata: config)
        try plan.verifyExport(record, disk: disk)
        return plan
    }

    private func verifyExport(_ record: MachineRecord, disk: BackupFile) throws {
        try verifySelection()
        try parent.requireNew(selection.lastPathComponent)
        guard sameBackupVersion(source, disk.stamp),
              try Self.configuration(store, record: record, disk: disk, identity: identity, pin: pin) == metadata
        else { throw backupChanged }
    }

    static func forRestore(store: MachineStore, source: URL, identity: MacIdentity, pin: PhonePin,
                           check: () throws -> Void, progress: (Double) -> Void) throws -> VolumeBackupPlan {
        try check()
        let root = try root(store, pin: pin)
        let parent = try BackupDirectory.selected(source, outside: root)
        guard !FileManager.default.isUbiquitousItem(at: source) else { throw backupChanged }
        let archive = try BackupFile(parent, source.lastPathComponent)
        let header = try Header.read(archive)
        try validate(header.context, identity: identity, pin: pin)
        _ = try store.restoreNames(excluding: header.context.prefix(32))
        guard try BackupPayload.unpack(archive, check: check, progress: progress) == header.context.suffix(32)
        else { throw backupInvalid }
        let plan = VolumeBackupPlan(store: store, record: nil, url: source, parent: parent,
                                    source: archive.stamp, identity: identity, pin: pin,
                                    context: header.context, metadata: header.sealed)
        try plan.verifySelection()
        _ = try store.restoreNames(excluding: header.context.prefix(32))
        return plan
    }

    private func verifySelection() throws {
        let root = try Self.root(store, pin: pin)
        let current = try BackupDirectory.selected(selection, outside: root)
        guard sameBackupItem(current.info, parent.info),
              exporting || !FileManager.default.isUbiquitousItem(at: selection) else { throw backupChanged }
    }

    func execute(metadata result: Data, check: () throws -> Void, progress: (Double) -> Void,
                 publish: (_ commit: () throws -> Void) throws -> Void) throws -> MachineRecord? {
        try lock.withLock {
            guard !used else { throw PhoneError.order }
            used = true
        }
        try check()
        if let record {
            guard result.count == metadata.count + 28 else { throw backupInvalid }
            try export(record, sealed: result, check: check, progress: progress, publish: publish)
            return nil
        }
        guard !result.isEmpty, result.count + 28 == metadata.count else { throw backupInvalid }
        let config = try Config.parse(result)
        guard config.settings.phoneVolumeID == context.prefix(32),
              config.settings.phoneFingerprint == pin.fingerprint else { throw backupInvalid }
        return try restore(config, check: check, progress: progress, publish: publish)
    }

    private func export(_ record: MachineRecord, sealed: Data, check: () throws -> Void, progress: (Double) -> Void,
                        publish: (_ commit: () throws -> Void) throws -> Void) throws {
        let disk = try BackupFile(BackupDirectory(record.folder), PhoneStorage.sessionFileName, exclusive: true)
        try verifyExport(record, disk: disk)
        let temp = try BackupFile(parent, ".gabackup-\(UUID().uuidString)", creating: true)
        var published = false
        do {
            let header = Header(context: context, sealed: sealed)
            try temp.handle.write(contentsOf: header.bytes)
            guard try BackupPayload.pack(disk, into: temp, check: check, progress: { progress($0 / 2) }) == context.suffix(32)
            else { throw backupChanged }
            try temp.finish()
            guard try Header.read(temp) == header,
                  try BackupPayload.unpack(temp, check: check, progress: { progress(0.5 + $0 / 2) }) == context.suffix(32)
            else { throw backupChanged }
            try check()
            let root = try BackupBoundary(Self.root(store, pin: pin), files: ["machine.lock", "phone.pin"])
            let cold = try BackupBoundary(disk.directory, files: ["Settings.json", ColdVolume.marker,
                                                                  MachineStore.firstBootMarkerName, "SettingsRequired"])
            try verifyExport(record, disk: disk)
            try temp.verify()
            try publish {
                guard !published else { throw PhoneError.order }
                try root.verify()
                try cold.verify()
                try disk.directory.requireNew(PhoneSnapshotArchive.name)
                try disk.verifyEntry()
                try parent.verifyPath()
                try temp.verifyEntry()
                try parent.rename(temp.leaf, to: selection.lastPathComponent)
                published = true
            }
            guard published else { throw PhoneError.order }
            try parent.sync()
        } catch {
            if published { throw BackupPublicationUnconfirmed(exporting: true) }
            try BackupCleanupFailure.cleanUp(after: error) { try temp.removeOwned() }
        }
    }

    private func restore(_ config: Config, check: () throws -> Void, progress: (Double) -> Void,
                         publish: (_ commit: () throws -> Void) throws -> Void) throws -> MachineRecord {
        try verifySelection()
        let archive = try BackupFile(parent, selection.lastPathComponent)
        guard sameBackupVersion(source, archive.stamp),
              try Header.read(archive) == Header(context: context, sealed: metadata) else { throw backupChanged }
        let volume = context.prefix(32)
        let names = try store.restoreNames(excluding: volume)
        let target = try store.restoreTarget(config.settings, existing: names)
        let root = try Self.root(store, pin: pin)
        let staging = try BackupStaging(root)
        do {
            let disk = try staging.create(PhoneStorage.sessionFileName)
            try disk.handle.truncate(atOffset: UInt64(BackupPayload.size))
            guard try BackupPayload.unpack(archive, into: disk, check: check, progress: { progress($0 / 2) }) == context.suffix(32)
            else { throw backupChanged }
            try disk.finish()
            guard try BackupPayload.pack(disk, check: check, progress: { progress(0.5 + $0 / 2) }) == context.suffix(32)
            else { throw backupChanged }
            try check()
            try ColdVolume.stampRestored(target.settings, disk: disk, in: staging, identity: identity)
            if config.pendingFirstBoot {
                _ = try staging.create(MachineStore.firstBootMarkerName, contents: Data())
            }
            try staging.prepareSettings(JSONEncoder().encode(target.settings))
            try check()
            let catalog = try BackupBoundary.catalog(root, excluding: staging.folder.url)
            let boundary = try BackupBoundary(staging.folder, files: [])
            try verifySelection()
            try archive.verify()
            let current = try store.restoreNames(excluding: volume, staging: staging.folder.url)
            guard !current.contains(where: { $0.caseInsensitiveCompare(target.settings.name) == .orderedSame })
            else { throw backupChanged }
            try staging.verify()
            try publish {
                // Revalidate the full scan's inputs, without re-entering authorization.
                for entry in catalog.reversed() { try entry.verify() }
                try parent.verifyPath()
                try archive.verifyEntry()
                try staging.commit(to: target.folder, boundary: boundary)
            }
            guard staging.published else { throw PhoneError.order }
            try staging.folder.sync()
            try root.sync()
            let restored = try store.restoredRecord(at: target.folder)
            try MachineStore.requireBackupFolder(restored, directory: staging.folder.info)
            guard restored.settings == target.settings,
                  try MachineStore.requireColdSource(restored, disk: disk.stamp, marker: ColdVolume.marker)
                    == config.pendingFirstBoot else { throw backupChanged }
            return restored
        } catch {
            if staging.published { throw BackupPublicationUnconfirmed(exporting: false) }
            try BackupCleanupFailure.cleanUp(after: error) { try staging.cancel() }
        }
    }
}

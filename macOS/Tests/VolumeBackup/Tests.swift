import CryptoKit
import Darwin
import Foundation

private func require(_ condition: Bool, line: Int = #line) throws {
    if !condition { throw LabError("Failed at \(line)") }
}

private func rejects<T>(_ operation: () throws -> T, line: Int = #line) throws {
    do { _ = try operation() } catch { return }
    throw LabError("Expected rejection at \(line)")
}

// Fail just the directory flush after an authorized publication.
private var failSync = false
extension BackupDirectory {
    func fsync(_ descriptor: Int32) -> Int32 {
        if failSync { errno = EIO; return -1 }
        return Darwin.fsync(descriptor)
    }
}

// Test executable only. Interrupt exactly between the ciphertext rename and
// atomic settings clone. Production has no callback inside the commit.
private var failClone = false
extension BackupStaging {
    func fclonefileat(_ source: Int32, _ directory: Int32, _ leaf: String, _ flags: UInt32) -> Int32 {
        var item = stat()
        precondition(fstat(source, &item) == 0 && item.st_nlink == 0)
        if CommandLine.arguments.last == "--after-rename" { _exit(72) }
        if failClone {
            errno = ENOSPC
            return -1
        }
        return Darwin.fclonefileat(source, directory, leaf, flags)
    }
}

private final class TestKey: SessionKeySource {
    private let key = SymmetricKey(size: .bits256)
    func check() throws {}
    func withKey(_ use: (SymmetricKey) throws -> Void) throws { try use(key) }
}

// All stores, pins and GA05 ciphertext are generated inside this run's disposable directory.
@main
private struct Tests {
    @MainActor static func main() throws {
        let cleanup = BackupCleanupFailure(cause: LabError("sensitive-name"))
        try require(!cleanup.localizedDescription.contains("sensitive-name"))
        for active in [false, true] {
            let outcome = BackupJob.failure(cleanup, cancelling: true, active: active)
            try require(outcome.phase == .cancelled && outcome.warning == cleanup.localizedDescription)
            try require(outcome.lock == !active)
            let clean = BackupJob.failure(CancellationError(), cancelling: true, active: active)
            try require(clean.phase == .cancelled && clean.warning == nil)
        }
        let denial = BackupJob.failure(PhoneError.order, cancelling: false, active: true)
        try require(denial.lock && denial.phase == .cancelled && denial.warning == nil)
        print("PASS cancelled cleanup warning survives revocation without a path")
        let base = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
        let pin = try PhonePin(bluetooth: PhoneProof.randomBytes() + P256.Signing.PrivateKey().publicKey.x963Representation)
        let identity = MacIdentity.temporary()
        let key = TestKey()
        let message = Data("private guest page".utf8)
        let fm = FileManager.default

        func store(_ name: String) throws -> MachineStore {
            let root = base.appending(path: name, directoryHint: .isDirectory)
            let result = try MachineStore(testRoot: root)
            try result.updatePhonePin(pin, replacing: nil)
            return result
        }

        func install(_ store: MachineStore) throws -> MachineRecord {
            let settings = try MachineSettings(name: "Synthetic workspace", sharedNetwork: false,
                                               clock: .twentyFour, freezePolicy: .snapshot,
                                               setup: WorkspaceSetup(), cpuCount: 4, memoryGiB: 8).newPhoneVolume(for: pin)
            let folder = store.bundle
            try require(mkdir(folder.path, 0o700) == 0)
            try JSONEncoder().encode(settings).write(to: folder.appending(path: "Settings.json"))
            let fd = open(folder.appending(path: PhoneStorage.sessionFileName).path, O_RDWR | O_CREAT | O_EXCL, 0o600)
            try require(fd >= 0 && ftruncate(fd, PhoneStorage.sessionFileSize) == 0)
            let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
            let disk = try SessionDisk(volume: settings.phoneVolumeID!, file: handle, creating: true, source: key)
            _ = try disk.transfer(offset: 0, length: message.count, patch: message)
            _ = try disk.transfer(offset: 1 << 35, length: message.count, patch: message)
            try disk.commit()
            try disk.finalize()
            try handle.close()
            return try store.machines()[0]
        }

        struct LegacyMetadata: Codable {
            let settings: MachineSettings
            let pendingFirstBoot: Bool
        }
        let legacySettings = try MachineSettings().newPhoneVolume(for: pin)
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        let legacy = try encoder.encode(LegacyMetadata(settings: legacySettings, pendingFirstBoot: true))
        let legacyConfig = try VolumeBackupPlan.Config.parse(legacy)
        try require(legacyConfig.settings.cores == 8 && legacyConfig.settings.ramGiB == 16 &&
                    legacyConfig.settings.setup == nil && legacyConfig.settings.loginName == "lab")
        for size in MachineStore.memoryOptions {
            for policy in [FreezePolicy.stop, .snapshot] {
                var configured = legacySettings
                configured.memoryGiB = size
                configured.freezePolicy = policy
                try configured.validateResources()
                try require(configured.memoryBytes == UInt64(size) << 30)
            }
        }
        print("PASS configured guest RAM is independent of freeze policy")
        var updated = legacySettings
        updated.setup = WorkspaceSetup()
        updated.cpuCount = 6
        updated.memoryGiB = 12
        let modern = try VolumeBackupPlan.Config(settings: updated, pendingFirstBoot: true).encoded()
        let modernConfig = try VolumeBackupPlan.Config.parse(modern)
        try require(modernConfig.settings == updated && modernConfig.settings.loginName == "user")
        let missingVersion = try encoder.encode(LegacyMetadata(settings: updated, pendingFirstBoot: true))
        try rejects { try VolumeBackupPlan.Config.parse(missingVersion) }
        let unknown = String(decoding: modern, as: UTF8.self).replacingOccurrences(of: "\"settingsVersion\":2", with: "\"settingsVersion\":3")
        try rejects { try VolumeBackupPlan.Config.parse(Data(unknown.utf8)) }
        updated.cpuCount = 0
        try rejects { try updated.validateResources() }
        updated.cpuCount = 4
        updated.memoryGiB = -1
        try rejects { try updated.validateResources() }
        print("PASS legacy backup metadata, wizard schema, CPU and memory validation")

        let original = try store("source")
        let target = try store("target")
        let root = try BackupDirectory(target.root)
        // A 128 GiB sparse image with every data block near the beginning
        // must not hold the progress meter at zero until the final hole.
        do {
            let image = try BackupFile(BackupDirectory(base), "sparse-progress", creating: true)
            try image.handle.truncate(atOffset: UInt64(PhoneStorage.sessionFileSize))
            try image.handle.seek(toOffset: 0)
            try image.handle.write(contentsOf: Data(repeating: 42, count: 8 << 20))
            try image.finish()
            var points: [Double] = []
            _ = try BackupPayload.pack(image, check: {}, progress: { points.append($0) })
            try require(points.contains(where: { (0.25...0.75).contains($0) }))
            try require(points == points.sorted() && points.last == 1 && points.first! > 0)
            try require(points.filter { $0 == 1 }.count == 1)
            try image.removeOwned()
        }
        let before = try fm.contentsOfDirectory(atPath: target.root.path).sorted()
        var attempted = false
        try rejects {
            try BackupStaging(root, opening: { url in
                attempted = fm.fileExists(atPath: url.path)
                throw CancellationError()
            })
        }
        try require(attempted)
        try require(try fm.contentsOfDirectory(atPath: target.root.path).sorted() == before)
        let displaced = base.appending(path: "failed-init")
        var substituted: URL?
        do {
            _ = try BackupStaging(root, opening: { url in
                try fm.moveItem(at: url, to: displaced)
                try require(mkdir(url.path, 0o700) == 0)
                substituted = url
                throw CancellationError()
            })
            throw PhoneError.order
        } catch is BackupCleanupFailure {}
        try require(try fm.contentsOfDirectory(atPath: substituted!.path).isEmpty)
        try fm.removeItem(at: substituted!)
        try fm.removeItem(at: displaced)
        let record = try install(original)
        let archive = base.appending(path: "test.gabackup")
        func export(_ url: URL = archive) throws -> VolumeBackupPlan {
            try .forExport(store: original, record: record, destination: url, identity: identity,
                           pin: pin, check: {}, progress: { _ in })
        }
        func restore(_ store: MachineStore = target, _ mac: MacIdentity = identity) throws -> VolumeBackupPlan {
            try .forRestore(store: store, source: archive, identity: mac, pin: pin, check: {}, progress: { _ in })
        }

        try require(!ColdVolume.isEligible(record, identity: identity))
        try rejects { try export() }
        try ColdVolume.mark(record, identity: identity)
        try require(ColdVolume.isEligible(record, identity: identity))
        try require(!ColdVolume.isEligible(record, identity: .temporary()))
        try ColdVolume.invalidate(record)
        try require(!ColdVolume.isEligible(record, identity: identity))
        try ColdVolume.mark(record, identity: identity)
        let marker = record.folder.appending(path: "CleanShutdown.ga05")
        var proof = try Data(contentsOf: marker)
        proof[proof.count - 1] ^= 1
        try proof.write(to: marker)
        try require(!ColdVolume.isEligible(record, identity: identity))
        try ColdVolume.invalidate(record)
        try ColdVolume.mark(record, identity: identity)
        try rejects { try ColdVolume.mark(MachineRecord(folder: record.folder, settings: record.settings),
                                          identity: identity) }
        try ColdVolume.invalidate(record)
        let busy = open(record.diskURL.path, O_RDWR | O_EXLOCK | O_NONBLOCK)
        try require(busy >= 0)
        var expected = stat()
        try require(fsync(busy) == 0 && fstat(busy, &expected) == 0)
        var outdated = expected
        outdated.st_ctimespec.tv_nsec ^= 1
        try rejects { try ColdVolume.markPersisted(record, identity: identity, expected: outdated) }
        try rejects { try ColdVolume.mark(record, identity: identity) }
        try ColdVolume.markPersisted(record, identity: identity, expected: expected)
        try require(!ColdVolume.isEligible(record, identity: identity))
        try rejects { try export() }
        close(busy)
        try require(ColdVolume.isEligible(record, identity: identity))
        let snapshot = record.folder.appending(path: PhoneSnapshotArchive.name)
        try Data([1]).write(to: snapshot)
        try require(!ColdVolume.isEligible(record, identity: identity))
        try rejects { try export() }
        try fm.removeItem(at: snapshot)
        try rejects { try export(original.root.appending(path: "inside.gabackup")) }
        let alias = base.appending(path: "alias")
        try fm.createSymbolicLink(at: alias, withDestinationURL: base)
        try rejects { try export(alias.appending(path: "link.gabackup")) }

        try rejects { try export(base.appending(path: "source/../escape.gabackup")) }
        for name in ["bad.zip", "bad.GABACKUP", "bad:.gabackup", "bad\\.gabackup"] {
            try rejects { try export(base.appending(path: name)) }
        }
        try rejects { try VolumeBackupPlan.forExport(store: target, record: record, destination: archive,
                                                     identity: identity, pin: pin, check: {}, progress: { _ in }) }
        let wrong = try PhonePin(bluetooth: PhoneProof.randomBytes() + P256.Signing.PrivateKey().publicKey.x963Representation)
        try rejects { try VolumeBackupPlan.forExport(store: original, record: record, destination: archive,
                                                     identity: identity, pin: wrong, check: {}, progress: { _ in }) }
        let out = try export()
        try require(out.exporting && out.path == archive.path && out.context.count == 176)
        try require(out.context.prefix(32) == record.settings.phoneVolumeID!)
        try require(out.context[32..<64] == Data(SHA256.hash(data: identity.publicKey)))
        try require(out.context[64..<96] == pin.fingerprint)
        try require(out.context[136..<144] == withUnsafeBytes(of: UInt64(138110042112).bigEndian) { Data($0) })
        // Simulate the caller's authenticated transformation only. No live authorization or phone.
        let metadataKey = SymmetricKey(size: .bits256)
        let sealed = try AES.GCM.seal(out.metadata, using: metadataKey, authenticating: out.context).combined!
        func approve(_ plan: VolumeBackupPlan) throws -> Data {
            try AES.GCM.seal(plan.metadata, using: metadataKey, authenticating: plan.context).combined!
        }
        let collision = try export()
        let sentinel = Data([1, 2, 3])
        try rejects {
            try collision.execute(metadata: approve(collision), check: {}, progress: { _ in }, publish: { commit in
                try sentinel.write(to: archive, options: .withoutOverwriting)
                try commit()
            })
        }
        try require(try Data(contentsOf: archive) == sentinel)
        try fm.removeItem(at: archive)
        let cancelled = try export()
        var stop = false
        try rejects {
            try cancelled.execute(metadata: approve(cancelled), check: { if stop { throw CancellationError() } },
                                  progress: { _ in stop = true }, publish: { try $0() })
        }
        try require(stop && !fm.fileExists(atPath: archive.path))
        try require(try fm.contentsOfDirectory(atPath: base.path).allSatisfy { !$0.hasPrefix(".gabackup-") })
        for cloud in ["CloudStorage", "Mobile Documents"] {
            let path = base.appending(path: cloud)
            try require(mkdir(path.path, 0o700) == 0)
            try rejects { try export(path.appending(path: "sync.gabackup")) }
        }
        for replace in [false, true] {
            let boundary = try export()
            var entered = false
            var replacement: URL?
            try rejects {
                try boundary.execute(metadata: approve(boundary), check: { precondition(!entered) },
                                     progress: { _ in precondition(!entered) }, publish: { commit in
                    entered = true
                    if replace {
                        let entries = try fm.contentsOfDirectory(at: base, includingPropertiesForKeys: [])
                        let temp = entries.first { $0.lastPathComponent.hasPrefix(".gabackup-") }!
                        try sentinel.write(to: temp, options: .atomic)
                        replacement = temp
                    } else {
                        try sentinel.write(to: snapshot)
                    }
                    try commit()
                })
            }
            try require(entered && !fm.fileExists(atPath: archive.path))
            let retained = replacement ?? snapshot
            try require(try Data(contentsOf: retained) == sentinel)
            try fm.removeItem(at: retained)
        }
        let uncertain = base.appending(path: "uncertain.gabackup")
        let plan = try export(uncertain)
        do {
            _ = try plan.execute(metadata: approve(plan), check: {}, progress: { _ in }) { commit in
                try commit()
                failSync = true
            }
            throw PhoneError.order
        } catch {
            failSync = false
            try require(fm.fileExists(atPath: uncertain.path))
            try require(error.localizedDescription.contains("已发布"))
            try require(!error.localizedDescription.contains(uncertain.path))
            let active = BackupJob.failure(error, cancelling: false, active: true)
            try require(active.phase == .publishedUnconfirmed && active.phase.terminal && !active.lock)
            let locked = BackupJob.failure(error, cancelling: true, active: false)
            try require(locked.warning == error.localizedDescription && locked.lock)
        }
        let result = try out.execute(metadata: sealed, check: {}, progress: { precondition((0...1).contains($0)) },
                                     publish: { try $0() })
        try require(result == nil)
        try rejects { try out.execute(metadata: sealed, check: {}, progress: { _ in }, publish: { try $0() }) }
        try require(try MachineStore.requireFile(archive).st_size < 2 << 20)
        let bytes = try Data(contentsOf: archive)
        try require(bytes.count < 2 << 20 && bytes.range(of: out.metadata) == nil && bytes.range(of: message) == nil)
        try require(bytes.range(of: pin.material) == nil && bytes.range(of: Data(record.settings.name.utf8)) == nil)
        try rejects { try export() }
        try rejects { try restore(original) }
        try rejects { try restore(target, .temporary()) }

        let payload = 4 + 176 + 2 + sealed.count
        try require(Data(SHA256.hash(data: bytes.dropFirst(payload))) == out.context.suffix(32))
        // Recompute the unkeyed digest so malformed sparse records must fail independently.
        for index in [bytes.subdata(in: payload..<(payload + 4)), Data(repeating: 255, count: 4)] {
            var malformed = bytes
            let next = payload + 65540
            malformed.replaceSubrange(next..<(next + 4), with: index)
            malformed.replaceSubrange(148..<180, with: Data(SHA256.hash(data: malformed.dropFirst(payload))))
            try malformed.write(to: archive)
            try rejects { try restore() }
        }
        var zeroID = bytes
        zeroID.replaceSubrange(100..<132, with: Data(count: 32))
        try zeroID.write(to: archive)
        try rejects { try restore() }
        var changedContext = bytes
        changedContext[100] ^= 1
        try changedContext.write(to: archive)
        let unauthenticated = try restore()
        try rejects { try AES.GCM.open(AES.GCM.SealedBox(combined: unauthenticated.metadata), using: metadataKey,
                                       authenticating: unauthenticated.context) }
        var corrupted = bytes
        corrupted[bytes.count - 1] ^= 1
        for bad in [corrupted, bytes + [0], Data(bytes.dropLast()), Data(bytes.prefix(200))] {
            try bad.write(to: archive)
            try rejects { try restore() }
        }
        try bytes.write(to: archive)
        let vault = target.root.appending(path: "Vault")
        try require(mkdir(vault.path, 0o700) == 0)
        let hiddenSettings = vault.appending(path: "Settings.json")
        try JSONEncoder().encode(record.settings).write(to: hiddenSettings)
        try rejects { try restore() }
        try fm.removeItem(at: hiddenSettings)
        let other = try install(target)
        let settingsURL = other.folder.appending(path: "Settings.json")
        let existingSettings = try Data(contentsOf: settingsURL)
        try fm.removeItem(at: settingsURL)
        try rejects { try restore() }
        try Data("{bad".utf8).write(to: settingsURL)
        try rejects { try restore() }
        try fm.removeItem(at: settingsURL)
        let existingCopy = base.appending(path: "config-copy")
        try existingSettings.write(to: existingCopy)
        try fm.createSymbolicLink(at: settingsURL, withDestinationURL: existingCopy)
        try rejects { try restore() }
        try fm.removeItem(at: settingsURL)
        try existingSettings.write(to: settingsURL)
        try require(chmod(settingsURL.path, 0) == 0)
        try rejects { try restore() }
        try require(chmod(settingsURL.path, 0o600) == 0)
        let intact = try target.machines()[0]
        for name in [".hidden", "Restore-\(UUID())", "Install-\(UUID())", "Workspace-\(UUID()).bundle"] {
            let damaged = target.root.appending(path: name)
            try require(mkdir(damaged.path, 0o700) == 0)
            try rejects { try restore() }
            try fm.removeItem(at: damaged)
        }
        // Model the ciphertext-only UUID left by process death after rename.
        let orphan = target.root.appending(path: "Workspace-\(UUID()).bundle")
        try require(mkdir(orphan.path, 0o700) == 0)
        try sentinel.write(to: orphan.appending(path: PhoneStorage.sessionFileName))
        guard let damaged = try target.machines().first(where: { $0.folder.path == orphan.path }) else {
            throw PhoneError.order
        }
        try require(damaged.problem != nil)
        try rejects { try damaged.authorizationScope() }
        do {
            _ = try restore()
            throw PhoneError.order
        } catch let error as LabError {
            try require(error.message.contains(orphan.lastPathComponent))
        }
        try require(try Data(contentsOf: orphan.appending(path: PhoneStorage.sessionFileName)) == sentinel)
        try fm.removeItem(at: orphan)
        let input = try restore()
        try require(!input.exporting && input.metadata == sealed && input.context == out.context)
        let plain = try AES.GCM.open(AES.GCM.SealedBox(combined: input.metadata), using: metadataKey,
                                     authenticating: input.context)
        if CommandLine.arguments.last == "--interrupt" {
            _ = try input.execute(metadata: plain, check: {}, progress: { _ in }, publish: { _ in _exit(71) })
            throw LabError("Unexpected publication")
        }
        if CommandLine.arguments.last == "--after-rename" {
            _ = try input.execute(metadata: plain, check: {}, progress: { _ in }, publish: { try $0() })
            throw LabError("Expected process interruption")
        }
        let beforeFailure = try fm.contentsOfDirectory(atPath: target.root.path).sorted()
        failClone = true
        try rejects { try restore().execute(metadata: plain, check: {}, progress: { _ in }, publish: { try $0() }) }
        failClone = false
        try require(try fm.contentsOfDirectory(atPath: target.root.path).sorted() == beforeFailure)
        try require(try target.machines() == [intact])
        try rejects { try input.execute(metadata: plain, check: {}, progress: { _ in },
                                        publish: { _ in throw CancellationError() }) }
        try require(try target.machines() == [intact])
        try rejects { try restore().execute(metadata: Data("{}".utf8), check: {}, progress: { _ in },
                                            publish: { try $0() }) }
        let stale = try restore()
        try bytes.write(to: archive, options: .atomic)
        try rejects { try stale.execute(metadata: plain, check: {}, progress: { _ in }, publish: { try $0() }) }
        func activeStage() throws -> URL {
            let entries = try fm.contentsOfDirectory(at: target.root, includingPropertiesForKeys: [])
            guard let stage = entries.first(where: { $0.lastPathComponent.hasPrefix("Restore-") }) else {
                throw PhoneError.order
            }
            return stage
        }
        for scenario in ["duplicate", "rewrite", "replaceStage", "replaceDisk", "archive"] {
            let plan = try restore()
            var entered = false
            let added = target.root.appending(path: "Workspace-\(UUID()).bundle")
            let moved = base.appending(path: "displaced")
            var retained: URL?
            try rejects {
                try plan.execute(metadata: plain, check: { precondition(!entered) },
                                 progress: { _ in precondition(!entered) }, publish: { commit in
                    let stage = try activeStage()
                    try require(!fm.fileExists(atPath: stage.appending(path: "Settings.json").path))
                    switch scenario {
                    case "duplicate":
                        try fm.moveItem(at: record.folder, to: added)
                    case "rewrite":
                        // Same inode, same parent and same byte count.
                        let duplicate = try JSONEncoder().encode(record.settings)
                        let handle = try FileHandle(forWritingTo: settingsURL)
                        try handle.write(contentsOf: duplicate)
                        try handle.truncate(atOffset: UInt64(duplicate.count))
                        try handle.close()
                    case "replaceStage":
                        try fm.moveItem(at: stage, to: moved)
                        try require(mkdir(stage.path, 0o700) == 0)
                        retained = stage.appending(path: "foreign")
                        try sentinel.write(to: retained!)
                    case "replaceDisk":
                        retained = stage.appending(path: PhoneStorage.sessionFileName)
                        try sentinel.write(to: retained!, options: .atomic)
                    default:
                        try bytes.write(to: archive, options: .atomic)
                    }
                    entered = true
                    try commit()
                })
            }
            try require(entered)
            if scenario == "duplicate" { try fm.moveItem(at: added, to: record.folder) }
            if scenario == "rewrite" { try existingSettings.write(to: settingsURL) }
            if let retained {
                try require(try Data(contentsOf: retained) == sentinel)
                try fm.removeItem(at: retained.deletingLastPathComponent())
            }
            if scenario == "replaceStage" { try fm.removeItem(at: moved) }
            try require(try target.machines() == [intact])
        }
        let foreign = "foreign"
        for denied in [false, true] {
            let interrupted = try restore()
            var interruptedFolder: URL?
            do {
                _ = try interrupted.execute(metadata: plain, check: {}, progress: { _ in }, publish: { _ in
                    let entries = try fm.contentsOfDirectory(at: target.root, includingPropertiesForKeys: [])
                    guard let staging = entries.first(where: { $0.lastPathComponent.hasPrefix("Restore-") }) else {
                        throw PhoneError.order
                    }
                    interruptedFolder = staging
                    try sentinel.write(to: staging.appending(path: foreign))
                    if denied { throw PhoneError.order }
                    throw CancellationError()
                })
                throw PhoneError.order
            } catch let failure as BackupCleanupFailure {
                guard let interruptedFolder else { throw failure }
                let outcome = BackupJob.failure(failure, cancelling: false, active: true)
                try require(outcome.phase == .cancelled && outcome.lock == denied && outcome.warning != nil)
                try require(!failure.localizedDescription.contains(interruptedFolder.lastPathComponent))
                try require(failure.localizedDescription.contains("保留"))
            }
            guard let retained = interruptedFolder else { throw PhoneError.order }
            try require(try fm.contentsOfDirectory(atPath: retained.path) == [foreign])
            try require(try Data(contentsOf: retained.appending(path: foreign)) == sentinel)
            try rejects { try restore() }
            try fm.removeItem(at: retained)
        }
        let late = try restore()
        var inserted = false
        let duplicate = target.root.appending(path: ".interrupted")
        try rejects {
            try late.execute(metadata: plain, check: {}, progress: { value in
                if value == 1 { inserted = mkdir(duplicate.path, 0o700) == 0 }
            }, publish: { try $0() })
        }
        try require(inserted)
        try fm.removeItem(at: duplicate)
        try require(try target.machines() == [intact])
        for scenario in ["sync", "missing", "changed"] {
            let destination = try store("post-publication-" + scenario)
            var published: URL?
            let moved = base.appending(path: "held-settings")
            do {
                _ = try restore(destination).execute(metadata: plain, check: {}, progress: { _ in }) { commit in
                    try commit()
                    let folder = try destination.machines()[0].folder
                    published = folder
                    if scenario == "sync" { failSync = true; return }
                    let settings = folder.appending(path: "Settings.json")
                    try fm.moveItem(at: settings, to: moved)
                    if scenario == "changed" {
                        try JSONEncoder().encode(other.settings).write(to: settings)
                    }
                }
                throw PhoneError.order
            } catch {
                failSync = false
                guard let published else { throw error }
                try require(error.localizedDescription.contains("已发布"))
                try require(!error.localizedDescription.contains(published.path))
                let settings = published.appending(path: "Settings.json")
                if scenario == "changed" { try fm.removeItem(at: settings) }
                if scenario != "sync" { try fm.moveItem(at: moved, to: settings) }
                try require(try destination.machines().first?.settings.phoneVolumeID == record.settings.phoneVolumeID)
                try rejects { try restore(destination) }
            }
        }
        print("PASS published export and restore survive sync or reload failure")
        let restored = try restore().execute(metadata: plain, check: {}, progress: { _ in }, publish: { try $0() })!
        try require(restored.settings.phoneVolumeID == record.settings.phoneVolumeID)
        try require(restored.settings.setup == WorkspaceSetup() && restored.settings.cores == 4 && restored.settings.ramGiB == 8)
        try require(restored.settings.name != other.settings.name && restored.settings.clock == .twentyFour)
        try require(ColdVolume.isEligible(restored, identity: identity))
        try require(try target.storage(for: restored).allocatedBytes < 2 << 20)
        try rejects { try restore() }
        try require(try original.machines() == [record])
        let handle = try FileHandle(forUpdating: restored.diskURL)
        let reopened = try SessionDisk(volume: restored.settings.phoneVolumeID!, file: handle,
                                       creating: false, source: key)
        for offset in [UInt64(0), 1 << 35] {
            try require(try reopened.transfer(offset: offset, length: message.count, patch: nil) == message)
        }
        try handle.close()
        let swapped = base.appending(path: "selected")
        try require(mkdir(swapped.path, 0o700) == 0)
        let replaced = try export(swapped.appending(path: "swap.gabackup"))
        try fm.moveItem(at: swapped, to: base.appending(path: "moved"))
        try require(mkdir(swapped.path, 0o700) == 0)
        try rejects { try replaced.execute(metadata: approve(replaced), check: {}, progress: { _ in },
                                           publish: { try $0() }) }
        let changedURL = base.appending(path: "changed.gabackup")
        let changed = try export(changedURL)
        let duringCopy = try export(base.appending(path: "partial.gabackup"))
        let writer = try FileHandle(forUpdating: record.diskURL)
        var changedDuringCopy = false
        try rejects {
            try duringCopy.execute(metadata: approve(duringCopy), check: {}, progress: { value in
                if value > 0, !changedDuringCopy {
                    changedDuringCopy = (try? writer.write(contentsOf: Data([2]))) != nil
                }
            }, publish: { try $0() })
        }
        try require(changedDuringCopy && !fm.fileExists(atPath: duringCopy.path))
        try writer.write(contentsOf: Data([1]))
        try writer.close()
        try require(!ColdVolume.isEligible(record, identity: identity))
        try rejects { try changed.execute(metadata: sealed, check: {}, progress: { _ in }, publish: { try $0() }) }
        try require(!fm.fileExists(atPath: changedURL.path))
        print("GA05 cold backup storage passed")
    }
}

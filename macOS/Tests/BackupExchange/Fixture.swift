#if LAB_VOLUME_BACKUP_TESTS && LAB_INSTALLER
import Darwin
import Foundation

// Interactive test executable only. The runner creates a new private
// directory and supplies the public pin of a disposable loopback emulator.
@main @MainActor
private final class BackupExchange {
    private let root: URL
    private let pin: PhonePin
    private let epoch: UUID
    private let mac: MacIdentity
    private let presence = PhoneAuthorization()
    private let source: MachineStore
    private let target: MachineStore
    private let mode: String
    private let sample = Data("test data for GA05 backup round trip".utf8)
    private var locked = false

    static func main() async {
        do {
            alarm(360)
            try PhoneMemory.prepare()
            try PhonePower.shared.start()
            let fixture = try BackupExchange()
            try await fixture.run()
        } catch {
            fputs("BackupExchange FAIL: \(error.localizedDescription)\n", stderr)
            exit(1)
        }
    }

    init() throws {
        let env = ProcessInfo.processInfo.environment
        var directory = stat()
        guard env["GA_SIMULATOR_MEMORY_SIGNING"] == "1", CommandLine.arguments.count == 3,
              let epoch = PhonePower.shared.currentEpoch else { throw PhoneError.order }
        let path = CommandLine.arguments[1]
        let url = URL(fileURLWithPath: path, isDirectory: true)
        guard path.hasPrefix("/private/tmp/AnchorBackupTest."), url.deletingLastPathComponent().path == "/private/tmp",
              lstat(path, &directory) == 0, directory.st_uid == geteuid(),
              directory.st_mode & (S_IFMT | 0o7777) == S_IFDIR | 0o700,
              try FileManager.default.contentsOfDirectory(atPath: path).isEmpty else { throw PhoneError.order }
        mode = CommandLine.arguments[2]
        guard ["roundtrip", "deny", "timeout", "tamper", "cancel", "parallel"].contains(mode) else { throw PhoneError.order }
        root = url
        self.epoch = epoch
        pin = try PhonePin(FileHandle.standardInput.readDataToEndOfFile())
        mac = try MacIdentity.load(pin: pin)
        guard pin.isSimulator, mac.ephemeral else { throw PhoneError.binding }
        func library(_ name: String, pin: PhonePin) throws -> MachineStore {
            let store = try MachineStore(testRoot: url.appending(path: name, directoryHint: .isDirectory))
            guard FileManager.default.createFile(atPath: store.root.appending(path: "phone.pin").path,
                contents: pin.stored, attributes: [.posixPermissions: 0o600]) else { throw PhoneError.order }
            return store
        }
        source = try library("source", pin: pin)
        target = try library("restore", pin: pin)
    }

    private func log(_ message: String) {
        print(message)
        fflush(stdout)
    }

    private func connect(_ control: PhoneAuthorization, _ permission: PhonePermission, _ scope: Data) async throws {
        try await withCheckedThrowingContinuation { (completion: CheckedContinuation<Void, Error>) in
            var waiting = true
            control.connect(pin: pin, workspace: scope, permission: permission, requiring: epoch, prompt: { [self] code in
                if permission != .presence { log("prompt \(permission.rawValue) \(code)") }
            }, approved: {
                guard waiting else { return }
                waiting = false
                completion.resume()
            }, rejected: { reason in
                guard waiting else { return }
                waiting = false
                completion.resume(throwing: LabError(reason))
            })
        }
    }

    private func create(name: String, sample: Data, defaultOnly: Bool = true) async throws -> MachineRecord {
        let settings = try MachineSettings(name: name, sharedNetwork: false,
                                           clock: .twentyFour, freezePolicy: .snapshot).newPhoneVolume(for: pin)
        let proposed = try source.installationTarget(settings, defaultOnly: defaultOnly)
        guard let volume = settings.phoneVolumeID else { throw PhoneError.order }
        let create = PhoneAuthorization()
        defer { create.queue.sync { create.reset() } }
        try await connect(create, .createSession, volume)
        let link = try create.diskLink(for: volume)
        var staging = try source.createStagingFolder(format: .ga05)
        let storage = try PhoneStorage(folder: staging.url, link: link, creating: true)
        try source.identifyInstallationDisk(in: &staging)
        try storage.write(offset: 0, data: sample)
        try storage.write(offset: 1 << 35, data: sample)
        try storage.flush()
        try storage.finalizeInstallation()
        try source.publish(proposed, from: staging, pendingFirstBoot: false, link: link)
        return try source.restoredRecord(at: proposed.folder)
    }

    private func open(_ record: MachineRecord, with phone: PhoneAuthorization) async throws -> (PhoneBlockLink, PhoneStorage) {
        guard let volume = record.settings.phoneVolumeID else { throw PhoneError.order }
        try await connect(phone, .openSession, volume)
        let link = try phone.diskLink(for: volume)
        try ColdVolume.invalidate(record)
        let image = try PhoneStorage(folder: record.folder, link: link, creating: false)
        image.beginRuntime()
        try phone.workspaceRunning(volume: volume, epoch: epoch)
        return (link, image)
    }

    private func parallel(_ first: MachineRecord) async throws {
        let other = Data(repeating: 0x42, count: sample.count)
        let second = try await create(name: "Disposable parallel B", sample: other, defaultOnly: false)
        guard first.settings.phoneVolumeID != second.settings.phoneVolumeID else { throw PhoneError.order }
        try await Task.sleep(for: .seconds(1.6))

        let a = PhoneAuthorization(), b = PhoneAuthorization()
        defer {
            a.queue.sync { a.reset() }
            b.queue.sync { b.reset() }
        }
        let updatedA = Data(repeating: 0x61, count: sample.count)
        let updatedB = Data(repeating: 0x62, count: sample.count)
        let survivor: (link: PhoneBlockLink, image: PhoneStorage)
        // Approve in UI order. Both connections and file locks must coexist.
        do {
            let (link, image) = try await open(first, with: a)
            survivor = try await open(second, with: b)
            let pidA = try link.localDisk { $0.servicePID }
            let pidB = try survivor.link.localDisk { $0.servicePID }
            guard pidA > 0, pidB > 0, pidA != pidB,
                  try image.read(offset: 0, length: sample.count) == sample,
                  try survivor.image.read(offset: 0, length: other.count) == other else {
                throw LabError("Expected two independent GA05 sessions")
            }
            try image.write(offset: 0, data: updatedA)
            try image.flush()
            guard try image.read(offset: 0, length: updatedA.count) == updatedA,
                  try survivor.image.read(offset: 0, length: other.count) == other else {
                throw LabError("Cross-volume write")
            }
            log("PASS parallel GA05 approvals, separate XPC processes and isolated writes")
            try ColdVolume.markPersisted(source.stoppedRecord(after: first), identity: mac,
                                         expected: image.shutdownStamp())
            a.queue.sync { a.finishVerifiedWorkspace() }
            guard !link.live, !a.queue.sync(execute: { a.isValid }) else { throw PhoneError.order }
        }

        // Outlive the last pre-shutdown proof, then use the surviving disk.
        try await Task.sleep(for: PhoneTiming.period + PhoneTiming.responseLimit)
        guard PhonePower.shared.accepts(epoch), presence.queue.sync(execute: { presence.isValid }),
              b.queue.sync(execute: { b.isValid }), survivor.link.live else {
            throw LabError("Closing A ended B or the login")
        }
        try survivor.image.write(offset: 0, data: updatedB)
        try survivor.image.flush()
        guard try survivor.image.read(offset: 0, length: updatedB.count) == updatedB else { throw PhoneError.order }
        log("PASS verified shutdown of A preserved the login and B through renewal")

        let (link, reopened) = try await open(first, with: a)
        guard try reopened.read(offset: 0, length: updatedA.count) == updatedA,
              try survivor.image.read(offset: 0, length: updatedB.count) == updatedB else {
            throw LabError("Reopened disk contents did not match")
        }
        PhonePower.shared.revoke(ifCurrent: epoch)
        guard !PhonePower.shared.accepts(epoch), !presence.queue.sync(execute: { presence.isValid }),
              !a.queue.sync(execute: { a.isValid }), !b.queue.sync(execute: { b.isValid }),
              !link.live, !survivor.link.live,
              (try? reopened.read(offset: 0, length: 1)) == nil,
              (try? survivor.image.read(offset: 0, length: 1)) == nil else {
            throw LabError("Global revocation left an active disk")
        }
        log("PASS independent reopen of A and global revocation of both disks")
    }

    private func perform(_ action: BackupJob.Action, store: MachineStore, archive: URL,
                         expectRequest: Bool = true) async throws -> BackupJob {
        let job = BackupJob(action: action, url: archive, store: store, pin: pin, epoch: epoch) { [weak self] in
            self?.locked = true
        }
        var finished = false
        var prompted = false
        job.start { finished = true }
        while !finished {
            if case .waiting(let code?) = job.phase, !prompted {
                guard expectRequest else { throw LabError("Conflict requested approval") }
                prompted = true
                log("prompt \(action.exporting ? 17 : 18) \(code)")
                if mode == "cancel" { job.cancel() }
            }
            try await Task.sleep(for: .milliseconds(25))
        }
        guard prompted == expectRequest else { throw LabError("Missing expected approval: \(job.phase)") }
        return job
    }

    private func checkRefusal(_ job: BackupJob) async throws {
        try await Task.sleep(for: .milliseconds(250))
        guard locked, !PhonePower.shared.accepts(epoch), !presence.queue.sync(execute: { presence.isValid }),
              job.phase == .cancelled, try target.machines().isEmpty else { throw LabError("lock not confirmed") }
        log("PASS \(mode) locked the login and no workspace was published")
    }

    private func run() async throws {
        let pairing = PhoneAuthorization()
        try await connect(pairing, .pair, PhoneProof.manualEnrollment)
        pairing.queue.sync { pairing.reset() }
        try await connect(presence, .presence, PhoneProof.randomBytes())
        try presence.monitorBinding(source)
        try presence.libraryReady(epoch: epoch)
        let installed = try await create(name: "Disposable backup source", sample: sample)
        try await Task.sleep(for: .seconds(1.6))
        if mode == "parallel" { return try await parallel(installed) }
        // A finalized disposable disk stands in for a stopped VM.
        try ColdVolume.mark(installed, identity: mac)
        let archive = root.appending(path: "Integration.gabackup", directoryHint: .notDirectory)
        let exported = try await perform(.export(installed), store: source, archive: archive)
        if mode == "deny" || mode == "timeout" || mode == "cancel" {
            guard !FileManager.default.fileExists(atPath: archive.path) else { throw PhoneError.order }
            return try await checkRefusal(exported)
        }
        guard exported.phase == .completed else { throw LabError("Export failed: \(exported.phase)") }
        var bytes = try Data(contentsOf: archive)
        guard bytes.count < 2 << 20, bytes.range(of: Data(installed.settings.name.utf8)) == nil,
              bytes.range(of: sample) == nil else { throw LabError("Unexpected backup contents") }
        log("PASS sparse export, no test plaintext or workspace name in archive")
        let duplicate = try await perform(.restore, store: source, archive: archive, expectRequest: false)
        guard case .failed = duplicate.phase, !locked, try source.machines() == [installed] else {
            throw LabError("Same-volume collision")
        }
        log("PASS duplicate rejected before approval")
        if mode == "tamper" {
            // Change only sealed configuration, leaving the sparse payload intact.
            bytes[182] ^= 1
            try bytes.write(to: archive)
        }
        let restored = try await perform(.restore, store: target, archive: archive)
        if mode == "tamper" { return try await checkRefusal(restored) }
        guard restored.phase == .completed, let record = restored.restored, record.settings == installed.settings,
              !record.hasSavedSnapshot, !locked, ColdVolume.isEligible(record, identity: mac),
              let volume = record.settings.phoneVolumeID else { throw LabError("Invalid restored workspace") }
        log("PASS restored without activation")
        try await Task.sleep(for: .seconds(1))
        let open = PhoneAuthorization()
        defer { open.queue.sync { open.reset() } }
        try await connect(open, .openSession, volume)
        let link = try open.diskLink(for: volume)
        try ColdVolume.invalidate(record)
        let image = try PhoneStorage(folder: record.folder, link: link, creating: false)
        image.beginRuntime()
        guard try image.read(offset: 0, length: sample.count) == sample,
              try image.read(offset: 1 << 35, length: sample.count) == sample else { throw PhoneError.order }
        try image.flush()
        try ColdVolume.markPersisted(target.stoppedRecord(after: record), identity: mac, expected: image.shutdownStamp())
        log("PASS independent open, both GA05 pages matched, clean stamp renewed")
    }
}
#endif

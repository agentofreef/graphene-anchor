import CryptoKit
import Foundation
import Virtualization

final class PhoneDisk {
    let id: Data
    let format: PhoneDiskFormat
    let folder: URL
    let platform: VolatilePlatform
    let bridge: BlockBridge
    private let storage: PhoneStorage
    private let certifyShutdown: ((stat) throws -> Void)?
    private var snapshotRecipient: Curve25519.KeyAgreement.PublicKey?
    private var snapshotRecord: MachineRecord?

    init(in folder: URL, link: PhoneBlockLink, installing model: VZMacHardwareModel? = nil,
         certifyShutdown: ((stat) throws -> Void)? = nil) throws {
        try PhoneMemory.requirePrepared()
        self.folder = folder
        self.certifyShutdown = certifyShutdown
        id = link.volume
        storage = try PhoneStorage(folder: folder, link: link, creating: model != nil)
        format = storage.format
        platform = try VolatilePlatform()
        do {
            if let model {
                try platform.prepare(model: model)
            } else {
                try platform.restore(from: storage)
                storage.beginRuntime()
            }
            try link.check()
            bridge = try BlockBridge(storage: storage, platform: platform,
                                     sessionRuntime: format == .ga05 && model == nil) { [weak storage] message in
                storage?.invalidate()
                fputs("\(message)\n", stderr)
            }
        } catch {
            try platform.close()
            throw error
        }
    }

    var resumeIssue: PhoneStorage.ResumeIssue? {
        issue(requiring: .disconnected)
    }

    func issue(requiring connection: BlockBridge.Connection) -> PhoneStorage.ResumeIssue? {
        do {
            var issue: PhoneStorage.ResumeIssue?
            guard try bridge.whenIdle(requiring: connection, { issue = storage.resumeIssue }) else { return .busy }
            return issue
        } catch { return .coldBootRequired }
    }

    func checkpoint() throws {
        guard try bridge.whenIdle(requiring: .ready, { try storage.checkpoint() }) else { throw PhoneError.order }
    }

    private func snapshotContext(_ record: MachineRecord) throws -> Data {
        let settings = record.settings
        try settings.validateResources()
        var context = try storage.checkpointContext(memorySize: settings.memoryBytes, cores: settings.cores)
        context.append(record.settings.sharedNetwork ? 1 : 0)
        if record.settings.sharedNetwork {
            context.append(try MachineStore.snapshotNetworkAddress(in: folder))
        }
        return context
    }

    // The state file is always staged on a private RAM volume. A persistent
    // snapshot includes the firmware as it was when the VM stopped.
    func prepareSnapshot(for record: MachineRecord, restoringTo destination: URL?,
                         check: () throws -> Void) throws {
        guard record.matches(self), snapshotRecipient == nil, record.hasSavedSnapshot == (destination != nil),
              try PhoneSnapshotArchive.exists(in: folder) == record.hasSavedSnapshot else { throw PhoneError.order }
        try check()
        try platform.reserveSnapshotPage()
        if let destination {
            try record.requireSnapshotIdentity()
            snapshotRecipient = try PhoneSnapshotKey.withRecipient(in: storage, check: check) { privateKey in
                try storage.pinReopenedCheckpoint()
                let context = try snapshotContext(record)
                try platform.withSnapshotAuxiliary(restoring: true) { auxiliary in
                    try PhoneSnapshotArchive.restore(in: folder, state: destination, auxiliary: auxiliary,
                        recipient: privateKey, context: context, check: check)
                }
                try record.requireSnapshotIdentity()
                guard try snapshotContext(record) == context else { throw PhoneError.order }
            }
        } else {
            snapshotRecipient = try PhoneSnapshotKey.provision(in: storage, check: check)
        }
        try check()
        snapshotRecord = record
    }

    func archiveSnapshot(from source: URL, check: () throws -> Void) throws {
        guard let recipient = snapshotRecipient, let record = snapshotRecord, resumeIssue == nil else {
            throw PhoneError.order
        }
        let context = try snapshotContext(record)
        try platform.withSnapshotAuxiliary(restoring: false) { auxiliary in
            try PhoneSnapshotArchive.save(in: folder, state: source, auxiliary: auxiliary,
                recipient: recipient, context: context, check: check)
        }
    }

    func consumeRestoredSnapshot() throws {
        guard let record = snapshotRecord, record.hasSavedSnapshot else { throw PhoneError.order }
        try storage.completeRestore { try record.removeSavedSnapshot() }
    }

    enum RestoreStep { case beforeLoad, attached, resume(until: ContinuousClock.Instant) }

    func verifyRestore(_ step: RestoreStep) throws -> Bool {
        let connection: BlockBridge.Connection
        let deadline: ContinuousClock.Instant?
        switch step {
        case .beforeLoad: connection = .disconnected; deadline = nil
        case .attached: connection = .ready; deadline = nil
        case .resume(let until): connection = .ready; deadline = until
        }
        return try bridge.whenIdle(requiring: connection) {
            try storage.requireRestorable(resumingUntil: deadline)
        }
    }

    func cancelRestore() { storage.cancelRestore() }

    func persist(finalizeInstallation: Bool = false) throws {
        bridge.stop()
        try storage.flush()
        try platform.persist(to: storage)
        if finalizeInstallation { try storage.finalizeInstallation() }
    }

    func confirmGuestShutdown() throws {
        if format == .ga05, let certifyShutdown {
            try certifyShutdown(storage.shutdownStamp())
        }
    }

    func close() throws {
        storage.cancelRestore()
        bridge.stop()
        try platform.close()
    }
}

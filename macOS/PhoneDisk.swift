import Foundation
import Virtualization

final class PhoneDisk {
    let id: Data
    let folder: URL
    let platform: VolatilePlatform
    let bridge: BlockBridge
    private let storage: PhoneStorage

    init(in folder: URL, link: PhoneBlockLink, installing model: VZMacHardwareModel? = nil) throws {
        try PhoneMemory.requirePrepared()
        self.folder = folder
        id = link.volume
        storage = try PhoneStorage(folder: folder, link: link, creating: model != nil)
        platform = try VolatilePlatform()
        do {
            if let model {
                try platform.prepare(model: model)
            } else {
                try platform.restore(from: storage)
                storage.beginRuntime()
            }
            try link.check()
            bridge = try BlockBridge(storage: storage, platform: platform) { [weak storage] message in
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

    enum RestoreStep { case beforeLoad, attached, resume }

    func verifyRestore(_ step: RestoreStep) throws -> Bool {
        try bridge.whenIdle(requiring: step == .beforeLoad ? .disconnected : .ready) {
            try storage.requireRestorable(completing: step == .resume)
        }
    }

    func resume(with link: PhoneBlockLink) throws {
        guard try bridge.whenIdle(requiring: .disconnected, { try storage.resume(with: link) }) else {
            throw LabError("磁盘正忙，本次恢复已取消。")
        }
    }

    func persist(finalizeInstallation: Bool = false) throws {
        bridge.stop()
        try storage.flush()
        try platform.persist(to: storage)
        if finalizeInstallation { try storage.finalizeInstallation() }
    }

    func close() throws {
        bridge.stop()
        try platform.close()
    }
}

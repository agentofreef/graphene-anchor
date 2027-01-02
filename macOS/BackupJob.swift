import Combine
import Foundation

// Own exactly one control channel and one publication. In particular no
// PhoneDisk, PhoneBlockLink or XPC disk ticket is involved in this workflow.
@MainActor
final class BackupJob: ObservableObject {
    enum Action {
        case export(MachineRecord)
        case restore

        var exporting: Bool {
            if case .export = self { return true }
            return false
        }
    }

    enum Phase: Equatable {
        case preparing
        case waiting(String?)
        case transferring
        case cancelling
        case completed
        case publishedUnconfirmed
        case failed(String)
        case cancelled

        var terminal: Bool {
            switch self {
            case .completed, .publishedUnconfirmed, .failed, .cancelled: return true
            default: return false
            }
        }
    }

    let action: Action
    let url: URL
    private let store: MachineStore
    private let pin: PhonePin
    private let epoch: UUID
    private let phone = PhoneAuthorization()
    private let lifetime = BackupLifecycle()
    private let requireLock: @MainActor () -> Void

    @Published private(set) var phase = Phase.preparing
    @Published private(set) var fraction = 0.0
    @Published private(set) var backupDate: Date?
    @Published private(set) var volumeLabel: String?
    private(set) var warning: String?
    private(set) var restored: MachineRecord?
    private var worker: Task<Void, Never>?
    private var started = false
    private var completion: (@MainActor () -> Void)?

    init(action: Action, url: URL, store: MachineStore, pin: PhonePin, epoch: UUID,
         requireLock: @escaping @MainActor () -> Void) {
        self.action = action
        self.url = url
        self.store = store
        self.pin = pin
        self.epoch = epoch
        self.requireLock = requireLock
    }

    func start(completion: @escaping @MainActor () -> Void) {
        guard !started, !phase.terminal else { return }
        started = true
        self.completion = completion
        let progress = progressReporter(for: .preparing)
        worker = Task { [weak self, action, store, pin, epoch, url, lifetime] in
            do {
                let group = PhoneContinuationGroup.shared
                let intent = try group.beginIntent(in: epoch, phone: pin.fingerprint)
                try await group.waitForNormalPresence(intent)
                try lifetime.check(.preparing)
                let plan = try await Task.detached(priority: .userInitiated) {
                    try group.requireFresh(intent)
                    let identity = try MacIdentity.load(pin: pin)
                    func check() throws {
                        try lifetime.check(.preparing)
                        try group.requireNewWork(in: epoch, phone: pin.fingerprint)
                    }
                    try check()
                    guard try store.phonePinData() == pin.stored else { throw PhoneError.pairing }
                    switch action {
                    case .export(let record):
                        return try VolumeBackupPlan.forExport(store: store, record: record, destination: url,
                            identity: identity, pin: pin, check: check, progress: progress)
                    case .restore:
                        return try VolumeBackupPlan.forRestore(store: store, source: url, identity: identity,
                            pin: pin, check: check, progress: progress)
                    }
                }.value
                try lifetime.check(.preparing)
                try self?.request(plan)
            } catch { self?.failed(error) }
        }
    }

    // The storage scan can touch many blocks. Publish at most one change
    // per thousandth, and discard queued callbacks once a stage has ended.
    private func progressReporter(for expected: Phase) -> (Double) -> Void {
        var last = -1
        return { [weak self] value in
            guard value.isFinite else { return }
            let step = Int(max(0, min(1, value)) * 1000)
            guard step > last else { return }
            last = step
            DispatchQueue.main.async { [weak self] in
                guard let self, phase == expected else { return }
                fraction = Double(step) / 1000
            }
        }
    }

    private func request(_ plan: VolumeBackupPlan) throws {
        try PhoneContinuationGroup.shared.requireNewWork(in: epoch, phone: pin.fingerprint)
        guard try store.phonePinData() == pin.stored, plan.exporting == action.exporting,
              plan.context.count == 176, plan.path.utf8.elementsEqual(url.path.utf8) else { throw PhoneError.binding }
        let request = try PhoneBackupManifest(exporting: plan.exporting, context: plan.context, path: plan.path,
            metadata: plan.metadata, identity: MacIdentity.load(pin: pin), pin: pin)
        let seconds = plan.context.dropFirst(128).prefix(8).reduce(UInt64.zero) { ($0 << 8) | UInt64($1) }
        backupDate = Date(timeIntervalSince1970: TimeInterval(seconds))
        volumeLabel = plan.context.prefix(8).map { String(format: "%02X", $0) }.joined()
        try lifetime.request()
        worker = nil
        phase = .waiting(nil)
        phone.connect(pin: pin, workspace: request.digest, permission: request.permission, manifest: request.bytes,
                      requiring: epoch, prompt: { [weak self] code in
            guard let self, case .waiting = phase else { return }
            phase = .waiting(code)
        }, approved: { [weak self] in
            guard let self, case .waiting = phase else { return }
            do {
                try lifetime.authorize()
                let result = try phone.takeBackupMetadata(request, epoch: epoch)
                try phone.requireBackup(request, epoch: epoch)
                transfer(plan, result: result, request: request)
            } catch { loseApproval() }
        }, rejected: { [weak self] _ in
            guard let self, !phase.terminal else { return }
            loseApproval()
        })
    }

    private func transfer(_ plan: VolumeBackupPlan, result: Data, request: PhoneBackupManifest) {
        fraction = 0
        phase = .transferring
        let progress = progressReporter(for: .transferring)
        worker = Task { [weak self, lifetime, store, phone, pin, epoch] in
            do {
                let record = try await Task.detached(priority: .userInitiated) {
                    var metadata = result
                    defer { metadata.wipeBlock() }
                    func check() throws {
                        try lifetime.check(.authorized)
                        try phone.requireBackup(request, epoch: epoch)
                    }
                    try check()
                    return try plan.execute(metadata: metadata, check: check, progress: progress) { commit in
                        try check()
                        guard try store.phonePinData() == pin.stored else { throw PhoneError.pairing }
                        try phone.publishBackup(request, epoch: epoch) { try lifetime.publish(commit) }
                    }
                }.value
                try lifetime.check(.published)
                self?.restored = record
                self?.finish(.completed)
            } catch { self?.failed(error) }
        }
    }

    func cancel() {
        guard !phase.terminal, phase != .cancelling else { return }
        switch lifetime.cancel() {
        case .published: return
        case .cancelledPendingApproval:
            // Once a request is being submitted we cannot infer what the
            // other endpoint has seen. Never keep that login alive.
            phase = .cancelling
            PhonePower.shared.revoke(ifCurrent: epoch)
            requireLock()
            finish(.cancelled)
        case .cancelled:
            phase = .cancelling
            worker?.cancel()
            if worker == nil { finish(.cancelled) }
        }
    }

    private func loseApproval() {
        guard !phase.terminal else { return }
        PhonePower.shared.revoke(ifCurrent: epoch)
        let wasPending = worker == nil
        lifetime.cancel()
        phase = .cancelling
        worker?.cancel()
        requireLock()
        if wasPending { finish(.cancelled) }
    }

    // Only these two path-free messages may survive dismissal or revocation.
    // Classify them before cancellation can replace the terminal phase.
    static func failure(_ error: Error, cancelling: Bool, active: Bool)
        -> (phase: Phase, warning: String?, lock: Bool) {
        let published = error is BackupPublicationUnconfirmed
        let warning = published || error is BackupCleanupFailure ? error.localizedDescription : nil
        let cause = (error as? BackupCleanupFailure)?.cause ?? error
        let denied = (cause as? PhoneError).map { $0 != .continuation } ?? false
        if !active || denied || cancelling || cause is CancellationError {
            return (.cancelled, warning, !active || denied)
        }
        if published { return (.publishedUnconfirmed, warning, false) }
        return (.failed(error.localizedDescription), warning, false)
    }

    private func failed(_ error: Error) {
        guard !phase.terminal else { return }
        let outcome = Self.failure(error, cancelling: phase == .cancelling, active: PhonePower.shared.accepts(epoch))
        warning = outcome.warning
        if outcome.lock {
            PhonePower.shared.revoke(ifCurrent: epoch)
            requireLock()
        }
        finish(outcome.phase)
    }

    private func finish(_ final: Phase) {
        guard !phase.terminal else { return }
        worker = nil
        lifetime.cancel()
        phone.queue.async { [phone] in phone.reset() }
        phase = final
        let callback = completion
        completion = nil
        callback?()
    }
}

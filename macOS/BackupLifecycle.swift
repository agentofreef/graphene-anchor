import Foundation

// One instance per backup. Phone validation runs outside this lock. Only
// the final exclusive rename races with cancellation under the same lock.
final class BackupLifecycle: @unchecked Sendable {
    enum Stage { case preparing, awaitingApproval, authorized, published, cancelled }
    enum Cancellation { case cancelled, cancelledPendingApproval, published }
    struct Invalid: LocalizedError {
        var errorDescription: String? { "本次备份操作已失效。" }
    }

    private let lock = NSLock()
    private var stage = Stage.preparing

    func check(_ expected: Stage) throws {
        try Task.checkCancellation()
        try lock.withLock {
            guard stage == expected else { throw Invalid() }
        }
    }

    func request() throws {
        try lock.withLock {
            guard stage == .preparing else { throw Invalid() }
            stage = .awaitingApproval
        }
    }

    func authorize() throws {
        try lock.withLock {
            guard stage == .awaitingApproval else { throw Invalid() }
            stage = .authorized
        }
    }

    func publish(_ rename: () throws -> Void) throws {
        try lock.withLock {
            guard stage == .authorized else { throw Invalid() }
            stage = .cancelled
            try Task.checkCancellation()
            try rename()
            stage = .published
        }
    }

    @discardableResult
    func cancel() -> Cancellation {
        lock.withLock {
            if stage == .published { return .published }
            defer { stage = .cancelled }
            return stage == .awaitingApproval ? .cancelledPendingApproval : .cancelled
        }
    }
}

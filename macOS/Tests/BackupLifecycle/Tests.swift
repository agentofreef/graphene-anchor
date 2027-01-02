import Foundation

private enum Failure: Error { case unexpected, move, noCommit }

private func expect(_ value: @autoclosure () -> Bool) throws {
    if !value() { throw Failure.unexpected }
}

private func refused(_ action: () throws -> Void) throws {
    do { try action() }
    catch is BackupLifecycle.Invalid { return }
    throw Failure.unexpected
}

@main
private enum Tests {
    static func main() throws {
        let preflight = BackupLifecycle()
        try refused { try preflight.authorize() }
        try refused { try preflight.publish { throw Failure.unexpected } }
        try expect(preflight.cancel() == .cancelled)
        try refused { try preflight.request() }

        let pending = BackupLifecycle()
        try pending.request()
        try refused { try pending.request() }
        try refused { try pending.publish { throw Failure.unexpected } }
        try expect(pending.cancel() == .cancelledPendingApproval)
        try refused { try pending.authorize() }
        try refused { try pending.publish { throw Failure.unexpected } }

        let revoked = BackupLifecycle()
        try revoked.request()
        try revoked.authorize()
        try expect(revoked.cancel() == .cancelled)
        try refused { try revoked.check(.authorized) }
        try refused { try revoked.publish { throw Failure.unexpected } }

        let allowed = BackupLifecycle()
        try allowed.request()
        try allowed.authorize()
        try refused { try allowed.authorize() }
        var writes = 0
        try allowed.publish { writes += 1 }
        try expect(allowed.cancel() == .published)
        try refused { try allowed.publish { writes += 1 } }
        try expect(writes == 1)
        print("PASS only one authorized publication, cancellation and pending approval separated")

        let failed = BackupLifecycle()
        try failed.request()
        try failed.authorize()
        do { try failed.publish { throw Failure.move }; throw Failure.unexpected }
        catch Failure.move {}
        try refused { try failed.publish { throw Failure.unexpected } }
        try expect(failed.cancel() == .cancelled)
        print("PASS failed publication cannot be retried on stale approval")

        for i in 0..<400 {
            let gate = BackupLifecycle()
            try gate.request()
            try gate.authorize()
            let finished = DispatchGroup()
            let counter = Counter()
            finished.enter()
            DispatchQueue.global().async {
                defer { finished.leave() }
                try? gate.publish { counter.publish() }
            }
            if i.isMultiple(of: 2) { Thread.sleep(forTimeInterval: 0.00001) }
            let outcome = gate.cancel()
            guard finished.wait(timeout: .now() + 2) == .success else { throw Failure.unexpected }
            try expect(counter.read() == (outcome == .published ? 1 : 0))
        }
        print("PASS 400 cancellation / publication races")
    }
}

private final class Counter: @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0
    func publish() { lock.withLock { count += 1 } }
    func read() -> Int { lock.withLock { count } }
}

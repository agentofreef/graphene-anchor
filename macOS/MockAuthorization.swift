import Foundation

final class MockAuthorization: RuntimeAuthorization {
    private final class Session {
        static let period = PhoneAuthorization.period
        let timer: DispatchSourceTimer
        var nextChallenge = ContinuousClock.now + Session.period
        var deadline: ContinuousClock.Instant { nextChallenge + PhoneAuthorization.responseLimit }
        var silentSince: ContinuousClock.Instant?

        init(queue: DispatchQueue) {
            timer = DispatchSource.makeTimerSource(flags: .strict, queue: queue)
        }

        func schedule() {
            let target = silentSince == nil ? nextChallenge : deadline
            let delay = max(0, ContinuousClock.now.duration(to: target) / .seconds(1))
            timer.schedule(deadline: .now() + delay)
        }
    }

    let queue = DispatchQueue(label: "lab.probe", qos: .userInteractive)
    private var onLoss: AuthorizationLoss?
    private var session: Session?

    var isValid: Bool { canActivate }

    var canActivate: Bool {
        dispatchPrecondition(condition: .onQueue(queue))
        guard let session else { return false }
        return ContinuousClock.now < session.deadline
    }

    func arm(onLoss: @escaping AuthorizationLoss) -> Bool {
        reset()
        self.onLoss = onLoss
        let session = Session(queue: queue)
        self.session = session
        session.timer.setEventHandler { [weak self, weak session] in
            guard let self, let session, self.session === session else { return }
            let now = ContinuousClock.now
            guard now < session.deadline else {
                self.finish(session, at: now)
                return
            }
            if session.silentSince == nil, now >= session.nextChallenge {
                session.nextChallenge += Session.period
            }
            session.schedule()
        }
        session.schedule()
        session.timer.activate()
        return true
    }

    func whenVerified(_ action: @escaping () -> Void) {
        if canActivate { action() } else { revoke() }
    }

    func simulateSilence() {
        dispatchPrecondition(condition: .onQueue(queue))
        let now = ContinuousClock.now
        guard let session, session.silentSince == nil, now < session.deadline else { return }
        session.silentSince = now
    }

    func revoke() {
        dispatchPrecondition(condition: .onQueue(queue))
        guard let session else { return }
        finish(session, at: ContinuousClock.now)
    }

    func reset() {
        dispatchPrecondition(condition: .onQueue(queue))
        session?.timer.cancel()
        session = nil
        onLoss = nil
    }

    private func finish(_ session: Session, at now: ContinuousClock.Instant) {
        let timeout = session.silentSince == nil ? "验证超时" : "静默失联"
        let cause = now >= session.deadline ? timeout : "手机锁屏"
        let occurredAt = session.silentSince ?? min(now, session.deadline)
        let notify = onLoss
        reset()
        notify?(cause, occurredAt, now)
    }
}

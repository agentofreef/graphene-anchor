import Foundation

// Display only. The short proof deadline and the optional background deadline are independent.
struct PhoneVerificationStatus: Equatable, Sendable {
    enum Presentation: Equatable {
        case online
        case countdown(Int64, warn: Bool)
    }

    private let validUntil: ContinuousClock.Instant
    private let deadline: ContinuousClock.Instant?
    private let revision: Int64
    private let tenth: Duration
    let verifiedSince: ContinuousClock.Instant

    init(validUntil: ContinuousClock.Instant, deadline: ContinuousClock.Instant?, revision: Int64,
         acceptedAt: ContinuousClock.Instant = .now, previous: Self? = nil) {
        self.validUntil = validUntil
        self.deadline = deadline
        self.revision = revision
        verifiedSince = previous?.verifiedSince ?? acceptedAt
        if let previous, previous.revision == revision, previous.deadline == deadline {
            tenth = previous.tenth
        } else if let deadline {
            // The signed offset includes any earlier foreground time. Estimate the selected
            // preset once from the remaining time at the first verified reply of this revision.
            let remaining = deadline - acceptedAt
            let minutes = [5, 10, 20, 30, 60, 120, 180].first { remaining <= .seconds($0 * 60) } ?? 180
            tenth = .seconds(minutes * 6)
        } else {
            tenth = .zero
        }
    }

    func presentation(at now: ContinuousClock.Instant) -> Presentation? {
        guard now < validUntil else { return nil }
        guard let deadline else { return .online }
        let remaining = deadline - now
        guard remaining > .zero else { return nil }
        let (whole, fraction) = remaining.components
        return .countdown(whole + (fraction > 0 ? 1 : 0), warn: remaining <= .seconds(180) || remaining < tenth)
    }
}

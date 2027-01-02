import AppKit

enum GuestSpaceDirection: Equatable {
    case previous, next, overview
}

struct GuestSpaceSwipe {
    private(set) var tracking = false
    private var horizontal: CGFloat = 0
    private var verticalTravel: CGFloat = 0

    mutating func reset() { self = Self() }

    mutating func consume(_ event: NSEvent) -> GuestSpaceDirection? {
        guard event.type == .scrollWheel, event.hasPreciseScrollingDeltas, event.momentumPhase.isEmpty else {
            reset()
            return nil
        }
        switch event.phase {
        case .began:
            reset()
            tracking = true
        case .changed, .ended:
            guard tracking else { return nil }
        case .stationary:
            return nil
        default:
            reset()
            return nil
        }

        // Undo natural scrolling so a physical left swipe is always positive.
        horizontal += event.isDirectionInvertedFromDevice ? -event.scrollingDeltaX : event.scrollingDeltaX
        verticalTravel += abs(event.scrollingDeltaY)
        // Reject a vertical start even if the fingers later turn sideways.
        if verticalTravel >= 16 && verticalTravel > abs(horizontal) {
            reset()
            return nil
        }
        guard event.phase == .ended else { return nil }
        defer { reset() }
        guard abs(horizontal) >= 96, abs(horizontal) >= 2 * verticalTravel else { return nil }
        return horizontal > 0 ? .next : .previous
    }
}

/// Own only gestures which began in the intended surface of this running guest.
struct GuestSpaceGesture {
    enum Surface { case bar, desktop }
    enum Result: Equatable { case pass, consume, move(GuestSpaceDirection) }

    private struct Origin: Equatable {
        let surface: Surface
        let session: UUID
        let focused: Bool
        let modifiers: NSEvent.ModifierFlags
    }

    private var swipe = GuestSpaceSwipe()
    private var origin: Origin?
    private var horizontal = false

    mutating func reset() { self = Self() }

    mutating func handle(_ event: NSEvent, over surface: Surface?, session: UUID, focused: Bool = false) -> Result {
        guard event.type == .scrollWheel, event.hasPreciseScrollingDeltas, let surface else {
            reset()
            return .pass
        }
        if !event.momentumPhase.isEmpty {
            // The user can release Control after lifting their fingers. Keep
            // swallowing only the completed gesture's tail in the same guest.
            guard !swipe.tracking, horizontal, let origin, origin.session == session,
                  origin.surface == surface, origin.focused == focused else {
                reset()
                return .pass
            }
            if event.momentumPhase == .ended || event.momentumPhase == .cancelled { reset() }
            return .consume
        }

        let flags = event.modifierFlags.intersection([.control, .command, .shift, .option, .function])
        let current = Origin(surface: surface, session: session, focused: focused, modifiers: flags)
        if event.phase == .began {
            reset()
            let plain = flags.isEmpty && (surface == .bar || focused)
            guard plain || (surface == .desktop && flags == .control) else { return .pass }
            origin = current
        } else if origin != current || !swipe.tracking {
            reset()
            return .pass
        }
        let direction = swipe.consume(event)
        // A trackpad sequence can start with a zero-delta frame. Wait for movement
        // before taking ownership so a vertical scroll keeps reaching the guest.
        if !horizontal {
            let x = abs(event.scrollingDeltaX)
            let y = abs(event.scrollingDeltaY)
            if x == 0 && y == 0 {
                if !swipe.tracking { reset() }
                return .pass
            }
            guard x > y else { reset(); return .pass }
            horizontal = true
        }
        if event.phase != .ended && !swipe.tracking {
            reset()
            return .pass
        }
        if let direction { return .move(direction) }
        return .consume
    }
}

import AppKit

private final class Scroll: NSEvent {
    var step: Phase = []
    var momentum: Phase = []
    var keys: ModifierFlags = []
    var precise = true
    var x: CGFloat = 0
    var y: CGFloat = 0
    override var type: EventType { .scrollWheel }
    override var phase: Phase { step }
    override var momentumPhase: Phase { momentum }
    override var hasPreciseScrollingDeltas: Bool { precise }
    override var modifierFlags: ModifierFlags { keys }
    override var isDirectionInvertedFromDevice: Bool { true }
    override var scrollingDeltaX: CGFloat { x }
    override var scrollingDeltaY: CGFloat { y }
}

@main struct RoutingTests {
    static func main() {
        var route = GuestSpaceGesture()
        let session = UUID()
        func feed(_ phase: NSEvent.Phase, _ surface: GuestSpaceGesture.Surface?,
                  control: Bool = false, vertical: Bool = false, generation: UUID? = nil,
                  momentum: NSEvent.Phase = [], still: Bool = false, focused: Bool = false,
                  modifiers: NSEvent.ModifierFlags = [], precise: Bool = true,
                  right: Bool = false) -> GuestSpaceGesture.Result {
            let event = Scroll()
            event.step = phase
            event.momentum = momentum
            event.keys = control ? modifiers.union(.control) : modifiers
            event.precise = precise
            event.x = vertical || still ? 0 : (right ? 140 : -140)
            event.y = vertical ? 100 : 0
            return route.handle(event, over: surface, session: generation ?? session, focused: focused)
        }
        precondition(feed(.began, .desktop) == .pass)
        precondition(feed(.ended, .desktop) == .pass)
        precondition(feed(.began, .desktop, control: true, vertical: true) == .pass)
        precondition(feed(.began, .desktop, control: true, still: true) == .pass)
        precondition(feed(.changed, .desktop, control: true, vertical: true) == .pass)
        precondition(feed(.ended, .desktop, control: true, still: true) == .pass)
        precondition(feed([], .desktop, control: true, momentum: .began) == .pass)
        precondition(feed(.began, .bar, still: true) == .pass)
        precondition(feed(.changed, .bar) == .consume)
        precondition(feed(.ended, .bar, still: true) == .move(.next))
        precondition(feed(.began, nil, control: true) == .pass)
        precondition(feed(.began, .bar) == .consume)
        precondition(feed(.ended, .bar) == .move(.next))
        precondition(feed([], .bar, momentum: .began) == .consume)
        precondition(feed([], .bar, momentum: .ended) == .consume)
        precondition(feed(.began, .desktop, control: true) == .consume)
        precondition(feed(.ended, .desktop, control: true) == .move(.next))
        // Releasing Control after lift must not leak the inertial tail to the guest.
        precondition(feed([], .desktop, momentum: .began) == .consume)
        precondition(feed([], .desktop, momentum: .ended) == .consume)
        precondition(feed(.began, .bar) == .consume)
        precondition(feed(.ended, .bar, generation: UUID()) == .pass)
        precondition(feed(.began, .bar) == .consume)
        precondition(feed(.ended, .desktop, control: true) == .pass)
        precondition(feed(.began, .desktop, control: true) == .consume)
        precondition(feed(.ended, .desktop) == .pass)
        precondition(feed(.began, .bar) == .consume)
        route.reset()
        precondition(feed(.ended, .bar) == .pass)

        // Focused desktops accept horizontal movement with or without Control.
        precondition(feed(.began, .desktop, still: true, focused: true) == .pass)
        precondition(feed(.changed, .desktop, focused: true) == .consume)
        precondition(feed(.ended, .desktop, still: true, focused: true) == .move(.next))
        precondition(feed([], .desktop, momentum: .began, focused: true) == .consume)
        precondition(feed([], .desktop, momentum: .ended, focused: true) == .consume)
        precondition(feed(.ended, .desktop, focused: true) == .pass)
        precondition(feed(.began, .desktop, control: true, focused: true, right: true) == .consume)
        precondition(feed(.ended, .desktop, control: true, still: true, focused: true) == .move(.previous))
        precondition(feed(.began, .bar, focused: true) == .consume)
        precondition(feed(.ended, .bar, focused: true) == .move(.next))
        precondition(feed(.began, .bar, control: true, focused: true) == .pass)

        // Leave the guest's vertical, legacy and modified scrolling alone.
        precondition(feed(.began, .desktop, still: true, focused: true) == .pass)
        precondition(feed(.changed, .desktop, vertical: true, focused: true) == .pass)
        precondition(feed(.ended, .desktop, still: true, focused: true) == .pass)
        precondition(feed([], .desktop, momentum: .began, focused: true) == .pass)
        precondition(feed(.began, .desktop, focused: true, precise: false) == .pass)
        precondition(feed([], .desktop, focused: true) == .pass)
        for flags in [NSEvent.ModifierFlags.command, .shift, .option, .function, [.control, .command]] {
            precondition(feed(.began, .desktop, focused: true, modifiers: flags) == .pass)
        }
        precondition(feed(.began, .desktop, focused: true) == .consume)
        precondition(feed(.cancelled, .desktop, focused: true) == .pass)
        precondition(feed(.ended, .desktop, focused: true) == .pass)

        // A valid start cannot be reused after a route or modifier change.
        precondition(feed(.began, .desktop, control: true) == .consume)
        precondition(feed(.ended, .desktop, control: true, focused: true) == .pass)
        precondition(feed(.began, .desktop, control: true, focused: true) == .consume)
        precondition(feed(.ended, .desktop, control: true) == .pass)
        precondition(feed(.began, .desktop, focused: true) == .consume)
        precondition(feed(.changed, .desktop, control: true, focused: true) == .pass)
        precondition(feed(.ended, .desktop, focused: true) == .pass)
        precondition(feed(.began, .desktop, control: true, focused: true) == .consume)
        precondition(feed(.ended, .desktop, focused: true) == .pass)
        precondition(feed(.began, .desktop, focused: true) == .consume)
        precondition(feed(.ended, .bar, focused: true) == .pass)
        precondition(feed(.began, .desktop, focused: true) == .consume)
        precondition(feed(.changed, nil, focused: true) == .pass)
        precondition(feed(.ended, .desktop, focused: true) == .pass)
        precondition(feed(.began, .desktop, focused: true) == .consume)
        precondition(feed(.ended, .desktop, generation: UUID(), focused: true) == .pass)
        precondition(feed(.began, .desktop, focused: true) == .consume)
        precondition(feed(.ended, .desktop, focused: true) == .move(.next))
        precondition(feed([], .desktop, generation: UUID(), momentum: .began, focused: true) == .pass)
        precondition(feed([], .desktop, momentum: .changed, focused: true) == .pass)
        precondition(feed(.began, .desktop, focused: true) == .consume)
        route.reset()
        precondition(feed(.ended, .desktop, focused: true) == .pass)
        print("Guest gesture scope, ordinary scrolling, momentum and generation checks passed.")
    }
}

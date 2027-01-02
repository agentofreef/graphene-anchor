import AppKit

// Local samples only. Nothing is posted to the system or a virtual machine.
private final class ScrollSample: NSEvent {
    var step: Phase = []
    var momentum: Phase = []
    var precise = true
    var inverted = false
    var x: CGFloat = 0
    var y: CGFloat = 0

    override var type: EventType { .scrollWheel }
    override var phase: Phase { step }
    override var momentumPhase: Phase { momentum }
    override var hasPreciseScrollingDeltas: Bool { precise }
    override var isDirectionInvertedFromDevice: Bool { inverted }
    override var scrollingDeltaX: CGFloat { x }
    override var scrollingDeltaY: CGFloat { y }
}

@main struct GuestSpaceSwipeTests {
    static func main() {
        var swipe = GuestSpaceSwipe()
        func feed(_ phase: NSEvent.Phase, _ x: CGFloat = 0, y: CGFloat = 0, inverted: Bool = false,
                  precise: Bool = true, momentum: NSEvent.Phase = []) -> GuestSpaceDirection? {
            let event = ScrollSample()
            event.step = phase
            event.x = x
            event.y = y
            event.inverted = inverted
            event.precise = precise
            event.momentum = momentum
            return swipe.consume(event)
        }

        for inverted in [false, true] {
            let left: CGFloat = inverted ? -1 : 1
            precondition(feed(.mayBegin) == nil)
            precondition(feed(.began, 12 * left, inverted: inverted) == nil)
            precondition(feed(.changed, 160 * left, y: 14, inverted: inverted) == nil)
            precondition(feed(.changed, 200 * left, inverted: inverted) == nil)
            precondition(feed(.ended, inverted: inverted) == .next)
            precondition(feed(.ended, 500) == nil)
            precondition(feed([], 500, momentum: .began) == nil)
            precondition(feed([], 500, momentum: .changed) == nil)
            precondition(feed([], momentum: .ended) == nil)
            // The optional mayBegin is absent. Include movement on both boundary events.
            precondition(feed(.began, -90 * left, inverted: inverted) == nil)
            precondition(feed(.stationary) == nil)
            precondition(feed(.ended, -6 * left, inverted: inverted) == .previous)
        }

        precondition(feed(.began, 95) == nil && feed(.ended) == nil)
        precondition(feed(.began, 130) == nil && feed(.changed, -120) == nil && feed(.ended) == nil)
        precondition(feed(.began, 120, y: 100) == nil && feed(.ended) == nil)
        precondition(feed(.began, 65, y: 40) == nil && feed(.changed, 65, y: -40) == nil && feed(.ended) == nil)
        precondition(feed(.began, 1, y: 40) == nil && feed(.changed, 240) == nil && feed(.ended) == nil)
        precondition(feed(.began, 120) == nil && feed(.cancelled) == nil && feed(.ended) == nil)
        precondition(feed(.began, 120) == nil && feed(.began, 2) == nil && feed(.ended) == nil)
        precondition(feed(.began, 120) == nil)
        swipe.reset()
        precondition(feed(.changed, 120) == nil && feed(.ended) == nil)
        precondition(feed([], 120) == nil && feed(.ended) == nil)
        precondition(feed(.began, 120, precise: false) == nil && feed(.ended) == nil)
        precondition(feed(.began, 120, momentum: .began) == nil && feed(.ended) == nil)
        precondition(feed(.began, 120) == nil && feed(.changed, 30, momentum: .changed) == nil)
        precondition(feed(.ended) == nil)
        print("GuestSpaceSwipe passed")
    }
}

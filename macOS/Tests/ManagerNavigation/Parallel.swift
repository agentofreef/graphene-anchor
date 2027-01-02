import Foundation

private final class Run {
    var screen = ManagerNavigation<ManagerNavigationTests.Record>()
}

extension ManagerNavigationTests {
    static func parallel() {
        let a = Run(), b = Run(), c = Run()
        let one = Record(id: 1, volume: "A"), two = Record(id: 2, volume: "B")
        var guests = GuestSlots(first: a)
        a.screen.unlock()
        a.screen.select(one.id)
        precondition(a.screen.begin(one))
        precondition(a.screen.showDesktop(for: one, live: true, entry: .started))
        precondition(a.screen.browse())
        precondition(!guests.add(a) && guests.add(b) && !guests.add(c))
        b.screen.unlock()
        b.screen.select(two.id)
        precondition(b.screen.begin(two))
        precondition(b.screen.showDesktop(for: two, live: true, entry: .started))
        precondition(b.screen.browse())
        precondition(!guests.focus(c) && guests.focus(a))
        precondition(guests.active === a && guests.other === b)
        precondition(a.screen.showDesktop(for: one, live: true, entry: .userReturn))
        precondition(guests.finish(b) && guests.active === a && guests.other == nil)
        precondition(!guests.finish(b) && !guests.focus(b))
        precondition(a.screen.page == .desktop && a.screen.runtime == one)
        precondition(a.screen.browse() && guests.add(c))
        precondition(guests.finish(c) && guests.active === a && guests.other == nil)
        precondition(guests.add(b))
        precondition(!guests.readyToQuit(startPending: false) { _ in true })
        for run in guests.all { run.screen.lock() }
        precondition(guests.all.allSatisfy { $0.screen.runtime == nil && $0.screen.page == .locked })
        precondition(guests.finish(a) && guests.active === b && !guests.finish(a))
        // A can finish first while B is still cancelling a pending startup.
        precondition(!guests.readyToQuit(startPending: true) { _ in true })
        precondition(!guests.readyToQuit(startPending: false) { _ in false })
        precondition(guests.readyToQuit(startPending: false) { $0 === b })
        let x = GuestHardware(identifier: Data([1]), address: "AA:BB")
        precondition(x.conflicts(with: GuestHardware(identifier: Data([1]), address: nil)))
        precondition(x.conflicts(with: GuestHardware(identifier: Data([2]), address: "aa:bb")))
        precondition(!x.conflicts(with: GuestHardware(identifier: Data([2]), address: nil)))
        print("Parallel guest slots, independent navigation, teardown and admission checks passed")
    }
}

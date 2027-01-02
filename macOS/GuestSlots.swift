import Foundation

// Only the foreground run can own the window. Keep the other instance until
// its disk, temporary volumes and external resources have all been retired.
struct GuestSlots<Run: AnyObject> {
    private(set) var active: Run
    private(set) var other: Run?
    var all: [Run] { if let other { return [active, other] }; return [active] }

    init(first: Run) { active = first }

    mutating func add(_ run: Run) -> Bool {
        guard other == nil, run !== active else { return false }
        other = active
        active = run
        return true
    }

    mutating func focus(_ run: Run) -> Bool {
        if active === run { return true }
        guard other === run else { return false }
        other = active
        active = run
        return true
    }

    // The last empty slot remains available for the manager and installer.
    mutating func finish(_ run: Run) -> Bool {
        guard let survivor = other, run === active || run === survivor else { return false }
        if active === run { active = survivor }
        other = nil
        return true
    }

    func readyToQuit(startPending: Bool, retired: (Run) -> Bool) -> Bool {
        !startPending && other == nil && retired(active)
    }
}

struct GuestHardware {
    let identifier: Data
    let address: String?

    func conflicts(with other: Self) -> Bool {
        identifier == other.identifier || (address != nil && address?.lowercased() == other.address?.lowercased())
    }
}

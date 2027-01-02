import AppKit

@main struct ManagerNavigationTests {
    struct Record: Identifiable, Equatable {
        let id: Int
        let volume: String
    }

    static func main() {
        phoneReports()
        quitOrdering()
        guestKeyboard()
        storageCompletion()
        let a = Record(id: 1, volume: "A")
        let b = Record(id: 2, volume: "B")
        let replacement = Record(id: 1, volume: "C")
        var nav = ManagerNavigation<Record>()
        precondition(nav.page == .locked && !nav.begin(a))
        nav.unlock()
        nav.select(a.id)
        precondition(!nav.begin(b) && nav.begin(a))
        precondition(nav.page == .starting && !nav.browse() && !nav.begin(a))
        nav.select(b.id)
        precondition(nav.selection == a.id && nav.runtime == a)
        precondition(!nav.showDesktop(for: replacement, live: true, entry: .started))
        precondition(nav.showDesktop(for: a, live: true, entry: .started))
        precondition(!nav.showDesktop(for: a, live: true, entry: .started))
        precondition(nav.browse() && !nav.browse())
        nav.select(b.id)
        precondition(nav.page == .library && nav.selection == b.id && nav.runtime == a)
        // A repeated running notification cannot pull the user out of the list.
        precondition(!nav.showDesktop(for: a, live: true, entry: .started))
        precondition(nav.page == .library && nav.selection == b.id)
        precondition(!nav.begin(b) && !nav.showDesktop(for: b, live: true, entry: .userReturn))
        precondition(nav.showDesktop(for: a, live: true, entry: .userReturn))
        precondition(nav.page == .desktop && nav.selection == a.id && nav.runtime == a)
        precondition(nav.browse())
        nav.select(b.id)
        precondition(!nav.showDesktop(for: a, live: false, entry: .userReturn))
        precondition(nav.page == .locked && nav.selection == nil && nav.runtime == nil)
        nav.finish()
        precondition(nav.page == .locked && !nav.showDesktop(for: a, live: true, entry: .started))
        nav.unlock()
        nav.select(a.id)
        precondition(nav.begin(a))
        nav.lock()
        precondition(!nav.showDesktop(for: a, live: true, entry: .started) && nav.runtime == nil)
        nav.unlock()
        nav.select(b.id)
        precondition(nav.begin(b) && nav.showDesktop(for: b, live: true, entry: .started))
        nav.finish()
        precondition(nav.page == .library && nav.selection == b.id && nav.runtime == nil)
        print("ManagerNavigation passed")
    }

    private static func phoneReports() {
        var reports = PhoneReports()
        let phone = Data(repeating: 1, count: 32)
        let other = phone.prefix(31) + Data([2])
        let original = PhoneReports.Login(phone: phone, binding: UUID())
        let replacement = PhoneReports.Login(phone: other, binding: UUID())
        let again = PhoneReports.Login(phone: phone, binding: UUID())
        reports.append("/synthetic/private.txt", phone: phone)
        let presented = reports.first(for: original)!
        precondition(reports.first(for: nil) == nil && reports.first(for: replacement) == nil)
        // Revoke, switch phones, or reauthenticate during confirmation.
        for changed in [nil, replacement, again] {
            reports.acknowledge(presented, current: changed)
            precondition(reports.count == 1)
        }
        reports.append("cleanup", phone: other)
        reports.append("second", phone: phone)
        let own = reports.first(for: replacement)!
        precondition(own.message == "cleanup")
        reports.acknowledge(own, current: replacement)
        precondition(reports.first(for: replacement) == nil)
        let current = reports.first(for: again)!
        precondition(current.message == "/synthetic/private.txt")
        reports.acknowledge(current, current: again)
        reports.acknowledge(current, current: again)
        precondition(reports.first(for: again)?.message == "second" && reports.count == 1)
        print("PASS full phone fingerprint, lock, stale login and repeated acknowledgement")
    }

    private static func quitOrdering() {
        precondition(ManagerQuit.warning(vault: 0, backups: 0) == nil)
        precondition(ManagerQuit.warning(vault: 0, backups: 1)?.contains("备份") == true)
        precondition(ManagerQuit.warning(vault: 1, backups: 0)?.contains("文件") == true)
        let both = ManagerQuit.warning(vault: 1, backups: 1)
        precondition(both?.contains("文件") == true && both?.contains("备份") == true)
        for (allowDelivery, approveShutdown, expected) in [
            (false, true, ["delivery"]),
            (true, false, ["delivery", "confirm"]),
            (true, true, ["delivery", "confirm", "shutdown", "close tools"])
        ] {
            var actions: [String] = []
            let reply = ManagerQuit.request(checkDelivery: {
                actions.append("delivery")
                return allowDelivery
            }, shutdown: {
                actions.append("confirm")
                guard approveShutdown else { return .terminateCancel }
                actions.append("shutdown")
                return .terminateLater
            }, closeTools: { actions.append("close tools") })
            precondition(actions == expected)
            precondition(reply == (allowDelivery && approveShutdown ? .terminateLater : .terminateCancel))
        }
    }

    private static func guestKeyboard() {
        let guest = ManagerShortcuts(guestOwnsInput: true)
        let host = ManagerShortcuts(guestOwnsInput: false)
        precondition(guest.lockEquivalent.isEmpty)
        precondition(host.lockEquivalent == "l")
        precondition(guest.command("L", modifiers: [.shift, .command]) == nil)
        precondition(host.command("L", modifiers: [.shift, .command]) == .lock)
        precondition(guest.command("[", modifiers: [.command, .control]) == .browse)
        precondition(guest.command("[", modifiers: [.command]) == nil)
        precondition(guest.command("[", modifiers: [.command, .option, .control]) == nil)
        precondition(guest.command("]", modifiers: [.command, .control]) == nil)
        precondition(host.command("]", modifiers: [.command, .control]) == .resume)
        precondition(guest.command("\r", modifiers: []) == nil)
    }

    private static func storageCompletion() {
        let a = Record(id: 1, volume: "A")
        let changed = Record(id: 1, volume: "B")
        let binding = UUID()
        let measurement = StorageMeasurement(records: [a], binding: binding)
        func accepts(_ records: [Record], login: UUID, authorized: Bool) -> Bool {
            measurement.accepts(records: records, binding: login, authorized: authorized, checked: records.count)
        }
        // A sheet changes command availability, but none of the measurement inputs.
        precondition(accepts([a], login: binding, authorized: true))
        precondition(!accepts([changed], login: binding, authorized: true))
        precondition(!accepts([a], login: UUID(), authorized: true))
        precondition(!accepts([a], login: binding, authorized: false))
        precondition(!measurement.accepts(records: [a], binding: binding, authorized: true, checked: 0))
        precondition(measurement.accepts(records: [a], binding: binding, authorized: true, checked: 1))
    }
}

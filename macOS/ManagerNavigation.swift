import AppKit

// Main-window presentation only. Returning to an existing desktop never starts
// a machine or grants access. The caller supplies a fresh runtime check.
struct ManagerNavigation<Record: Identifiable & Equatable> {
    enum Page { case locked, library, starting, desktop }

    private(set) var page = Page.locked
    private(set) var selection: Record.ID?
    private(set) var runtime: Record?

    mutating func unlock() {
        guard page == .locked else { return }
        page = .library
    }

    mutating func select(_ id: Record.ID?) {
        guard page == .library else { return }
        selection = id
    }

    mutating func begin(_ record: Record) -> Bool {
        guard page == .library, selection == record.id, runtime == nil else { return false }
        runtime = record
        page = .starting
        return true
    }

    mutating func browse() -> Bool {
        guard page == .desktop, let runtime else { return false }
        selection = runtime.id
        page = .library
        return true
    }

    enum Entry { case started, userReturn }

    mutating func showDesktop(for record: Record, live: Bool, entry: Entry) -> Bool {
        guard page == (entry == .started ? .starting : .library), runtime == record else { return false }
        guard live else {
            lock()
            return false
        }
        selection = record.id
        page = .desktop
        return true
    }

    mutating func finish() {
        guard let runtime else { return }
        selection = runtime.id
        self.runtime = nil
        page = .library
    }

    mutating func lock() { self = Self() }
}

// Presentation only. Desktop.createMachine still checks idleLibrary and the
// phone again before it opens an editor.
enum WorkspaceCreation: Equatable {
    enum Verification { case normal, limited, unavailable }
    case create, running(limited: Bool), limited, verifyPhone, backup, busy

    static func resolve(hasBinding: Bool, running: Bool, backupInProgress: Bool,
                        canSelect: @autoclosure () -> Bool, canManage: @autoclosure () -> Bool,
                        verification: Verification) -> Self {
        guard hasBinding, verification != .unavailable else { return .verifyPhone }
        if running { return .running(limited: verification == .limited) }
        if backupInProgress { return .backup }
        guard canSelect() else { return .busy }
        guard verification == .normal else { return .limited }
        return canManage() ? .create : .busy
    }

    var message: String? {
        switch self {
        case .create: return nil
        case .running(let limited):
            let shutdown = "工作区仍在运行。请回到桌面保存工作，在虚拟机内正常关机后再新建。"
            return limited ? shutdown + "限时后台验证期间，还需在原手机上点「切回在线授权」。" : shutdown
        case .limited: return "限时后台验证期间无法新建工作区。请解锁原手机，点「切回在线授权」。"
        case .verifyPhone: return "无法确认原手机的在线验证。请解锁原手机并重新验证。"
        case .backup: return "正在处理加密备份，请等操作结束后再新建工作区。"
        case .busy: return "工作区管理器正忙，请完成当前操作后再新建工作区。"
        }
    }
}

// Stopping a pending vault authorization can revoke the shared phone epoch.
// Even that cleanup must wait for the user's decision about the running guest.
enum ManagerQuit {
    static func warning(vault: Int, backups: Int) -> String? {
        var pending: [String] = []
        if vault > 0 { pending.append("文件交付") }
        if backups > 0 { pending.append("加密备份") }
        return pending.isEmpty ? nil : "还有" + pending.joined(separator: "和") + "结果未核对"
    }

    static func request(checkDelivery: () -> Bool,
                        shutdown: () -> NSApplication.TerminateReply,
                        closeTools: () -> Void) -> NSApplication.TerminateReply {
        guard checkDelivery() else { return .terminateCancel }
        let reply = shutdown()
        if reply != .terminateCancel { closeTools() }
        return reply
    }
}

struct ManagerShortcuts {
    enum Command { case lock, browse, resume }
    let guestOwnsInput: Bool

    var lockEquivalent: String { guestOwnsInput ? "" : "l" }

    func command(_ key: String?, modifiers: NSEvent.ModifierFlags) -> Command? {
        let flags = modifiers.intersection([.command, .control, .shift, .option])
        switch (flags, key?.lowercased()) {
        case ([.control, .command], "["): return .browse
        case ([.control, .command], "]") where !guestOwnsInput: return .resume
        case ([.shift, .command], "l") where !guestOwnsInput: return .lock
        default: return nil
        }
    }
}

// A read-only result belongs to a login and a particular library snapshot.
// Opening a sheet can block management commands without invalidating either.
struct StorageMeasurement<Record: Equatable> {
    let records: [Record]
    let binding: UUID

    func accepts(records: [Record], binding: UUID, authorized: Bool, checked: Int) -> Bool {
        authorized && self.binding == binding && self.records == records && checked == records.count
    }
}

// Keep interrupted work in memory across locks. A report belongs to the
// originating phone, but each presentation is valid for only one login.
struct PhoneReports {
    struct Login: Equatable {
        let phone: Data
        let binding: UUID
    }

    struct Presentation {
        fileprivate let id: UUID
        fileprivate let login: Login
        let message: String
    }

    private var reports: [(id: UUID, phone: Data, message: String)] = []
    var count: Int { reports.count }

    mutating func append(_ message: String, phone: Data) {
        reports.append((UUID(), phone, message))
    }

    func first(for login: Login?) -> Presentation? {
        guard let login, login.phone.count == 32,
              let report = reports.first(where: { $0.phone == login.phone }) else { return nil }
        return Presentation(id: report.id, login: login, message: report.message)
    }

    mutating func acknowledge(_ report: Presentation, current: Login?) {
        guard current == report.login, first(for: current)?.id == report.id else { return }
        reports.removeAll { $0.id == report.id }
    }
}

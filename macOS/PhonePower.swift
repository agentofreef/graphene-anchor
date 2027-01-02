import Foundation
import IOKit
import IOKit.pwr_mgt

final class PhonePower: @unchecked Sendable {
    static let shared = PhonePower()
    static let maximumWorkspaces = 2

    // One identity per opened data channel, never per URL or per reusable UI slot.
    // Both fields are accessed under PhonePower.lock.
    final class WorkspaceLease {
        fileprivate let id = UUID()
        fileprivate var registered = false
    }
    private static let canSleep: UInt32 = 0xe0000270
    private static let willSleep: UInt32 = 0xe0000280
    private static let willWake: UInt32 = 0xe0000320
    private static let didWake: UInt32 = 0xe0000300
    private let queue = DispatchQueue(label: "lab.power", qos: .userInteractive)
    private let lock = NSLock()
    private let clients = NSHashTable<PhoneAuthorization>.weakObjects()
    private var serial = UUID()
    private var accepting = false
    private var presenceUntil: ContinuousClock.Instant?
    private var workspaceDeadlines: [UUID: ContinuousClock.Instant] = [:]
    private var connection: io_connect_t = 0
    private var port: IONotificationPortRef?
    private var notifier: io_object_t = 0
    private var pending: Int?
    private var inactive: @MainActor () -> Void = {}
    private var isolated: @MainActor () -> Bool = { true }

    private init() {}

    @MainActor func start(inactive: @escaping @MainActor () -> Void = {},
                          isolated: @escaping @MainActor () -> Bool = { true }) throws {
        guard connection == 0 else { throw PhoneError.order }
        self.inactive = inactive
        self.isolated = isolated
        connection = IORegisterForSystemPower(nil, &port, { _, _, message, argument in
            PhonePower.shared.handle(message, Int(bitPattern: argument))
        }, &notifier)
        guard connection != 0, let port else { throw LabError("无法监控主机休眠，已拒绝启用授权。") }
        lock.withLock { accepting = true }
        IONotificationPortSetDispatchQueue(port, queue)
    }

    private var admitting: Bool {
        let now = ContinuousClock.now
        return accepting && (presenceUntil.map { now < $0 } ?? true) &&
            workspaceDeadlines.values.allSatisfy { now < $0 }
    }

    var currentEpoch: UUID? { lock.withLock { admitting ? serial : nil } }

    func join(_ client: PhoneAuthorization, requiring expected: UUID? = nil) -> UUID? {
        lock.withLock {
            guard admitting, expected == nil || expected == serial else { return nil }
            clients.add(client)
            return serial
        }
    }

    func accepts(_ epoch: UUID) -> Bool {
        lock.withLock { admitting && serial == epoch }
    }

    func publish(_ epoch: UUID, until deadline: ContinuousClock.Instant, _ commit: () throws -> Void) throws {
        try lock.withLock {
            guard admitting, serial == epoch, ContinuousClock.now < deadline else { throw PhoneError.order }
            try Task.checkCancellation()
            try commit()
        }
    }

    func bindWorkspace(_ epoch: UUID, lease: WorkspaceLease, until deadline: ContinuousClock.Instant) -> Bool {
        lock.withLock {
            guard serial == epoch, admitting, ContinuousClock.now < deadline else { return false }
            if lease.registered {
                guard workspaceDeadlines[lease.id] != nil else { return false }
            } else {
                guard workspaceDeadlines.count < Self.maximumWorkspaces else { return false }
                lease.registered = true
            }
            workspaceDeadlines[lease.id] = deadline
            return true
        }
    }

    // A late shutdown acknowledgement must never remove an expired deadline
    // and thereby restore a different workspace's authorization.
    func finishWorkspace(_ epoch: UUID, lease: WorkspaceLease) -> Bool {
        lock.withLock {
            guard serial == epoch, admitting else { return false }
            return workspaceDeadlines.removeValue(forKey: lease.id) != nil
        }
    }

    func bindPresence(_ epoch: UUID, until deadline: ContinuousClock.Instant) -> Bool {
        lock.withLock {
            guard serial == epoch, admitting, ContinuousClock.now < deadline else { return false }
            presenceUntil = deadline
            return true
        }
    }

    func revoke(sleeping: Bool? = nil, ifCurrent expected: UUID? = nil) {
        let revoked = lock.withLock { () -> (UUID, [PhoneAuthorization])? in
            guard expected == nil || serial == expected else { return nil }
            if let sleeping { accepting = !sleeping }
            let previous = serial
            presenceUntil = nil
            workspaceDeadlines.removeAll()
            serial = UUID()
            return (previous, clients.allObjects)
        }
        guard let (previous, current) = revoked else { return }
        for client in current { client.queue.async { client.revoke(ifConnectedDuring: previous) } }
    }

    private func handle(_ message: UInt32, _ token: Int) {
        switch message {
        case Self.canSleep:
            IOAllowPowerChange(connection, token)
        case Self.willSleep:
            guard pending == nil else { RuntimeGuard.unconfirmedStop() }
            revoke(sleeping: true)
            pending = token
            DispatchQueue.main.async { [self] in
                inactive()
                waitForIsolation(token)
            }
            queue.asyncAfter(deadline: .now() + .seconds(8)) { [self] in
                if pending == token { RuntimeGuard.unconfirmedStop() }
            }
        case Self.willWake, Self.didWake:
            guard pending == nil else { RuntimeGuard.unconfirmedStop() }
            revoke(sleeping: message != Self.didWake)
            DispatchQueue.main.async { [self] in inactive() }
        default: break
        }
    }

    @MainActor private func waitForIsolation(_ token: Int) {
        if !isolated() {
            DispatchQueue.main.asyncAfter(deadline: .now() + .milliseconds(25)) { [self] in waitForIsolation(token) }
            return
        }
        queue.async { [self] in
            guard pending == token else { return }
            guard IOAllowPowerChange(connection, token) == kIOReturnSuccess else { RuntimeGuard.unconfirmedStop() }
            pending = nil
        }
    }
}

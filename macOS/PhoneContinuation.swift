import Foundation

final class PhoneContinuationGroup: @unchecked Sendable {
    struct Binding: Equatable {
        let epoch: UUID
        let phone: Data
        let mac: Data
    }

    struct PresenceIntent: Sendable {
        fileprivate let header: Data
        fileprivate let generation: UUID
        let after: ContinuousClock.Instant
    }

    static let shared = PhoneContinuationGroup()
    private let lock = NSLock()
    private enum Stage { case pending, established, delegated }
    private struct Member {
        let peer: Binding
        let permission: PhonePermission
        var stage = Stage.pending
        var normalStart: ContinuousClock.Instant?
    }
    private var members: [Data: Member] = [:]
    private var generation = UUID()

    private func continuing(in epoch: UUID) -> Bool {
        members.values.contains { $0.peer.epoch == epoch && $0.stage == .delegated }
    }

    func allowsNewWork(in epoch: UUID) -> Bool {
        lock.withLock { !continuing(in: epoch) }
    }

    private func normalPresence(in epoch: UUID, phone: Data) throws -> Data {
        guard PhonePower.shared.accepts(epoch) else { throw PhoneError.order }
        guard !continuing(in: epoch) else { throw PhoneError.continuation }
        guard let presence = members.first(where: { _, member in
            member.peer.epoch == epoch && member.peer.phone == phone &&
                member.permission == .presence && member.stage == .established
        }) else { throw PhoneError.order }
        return presence.key
    }

    func requireNewWork(in epoch: UUID, phone: Data) throws {
        _ = try lock.withLock { try normalPresence(in: epoch, phone: phone) }
    }

    func beginIntent(in epoch: UUID, phone: Data) throws -> PresenceIntent {
        try lock.withLock {
            let header = try normalPresence(in: epoch, phone: phone)
            return PresenceIntent(header: header, generation: generation, after: .now)
        }
    }

    func recordNormalPresence(header: Data, scheduled: ContinuousClock.Instant) {
        lock.withLock {
            guard let member = members[header], member.permission == .presence,
                  member.stage == .established, !continuing(in: member.peer.epoch) else { return }
            members[header]?.normalStart = scheduled
        }
    }

    func isFresh(_ intent: PresenceIntent, at instant: ContinuousClock.Instant? = nil) throws -> Bool {
        return try lock.withLock {
            guard let member = members[intent.header], member.permission == .presence,
                  PhonePower.shared.accepts(member.peer.epoch) else { throw PhoneError.order }
            guard generation == intent.generation, member.stage == .established,
                  !continuing(in: member.peer.epoch) else { throw PhoneError.continuation }
            try Task.checkCancellation()
            let now = instant ?? .now
            guard now < intent.after + PhoneAuthorization.period + PhoneAuthorization.responseLimit else {
                throw PhoneError.presenceTimeout
            }
            guard let start = member.normalStart, start > intent.after else { return false }
            guard start <= now, now < start + PhoneAuthorization.period else { throw PhoneError.presenceTimeout }
            return true
        }
    }

    func waitForNormalPresence(_ intent: PresenceIntent) async throws {
        while try !isFresh(intent) {
            try await Task.sleep(for: .milliseconds(20))
        }
    }

    func requireFresh(_ intent: PresenceIntent) throws {
        guard try isFresh(intent) else { throw PhoneError.order }
    }

    func admit(_ peer: Binding, header: Data, permission: PhonePermission) throws {
        try lock.withLock {
            guard members[header] == nil, !continuing(in: peer.epoch),
                  PhonePower.shared.accepts(peer.epoch) else { throw PhoneError.order }
            let current = members.filter { $0.value.peer.epoch == peer.epoch }
            guard current.values.allSatisfy({ $0.peer == peer }),
                  permission != .presence || !current.values.contains(where: { $0.permission == .presence })
            else { throw PhoneError.order }
            if permission.isBackup {
                guard canStartBackup(peer) else { throw PhoneError.order }
            } else if current.values.contains(where: { $0.permission.isBackup }) {
                throw PhoneError.order
            }
            if permission.isOpeningDisk || permission.isCreatingDisk {
                // Reserve before asking the phone. A new challenge, format or
                // connection must not open the same volume a second time.
                guard header.count == 165, header.starts(with: Data("GA03".utf8) + Data([permission.rawValue]))
                else { throw PhoneError.order }
                let volume = header.dropFirst(37).prefix(32)
                let disks = current.filter { _, member in
                    member.permission.isOpeningDisk || member.permission.isCreatingDisk
                }
                guard disks.count < PhonePower.maximumWorkspaces,
                      disks.allSatisfy({ other, member in
                          permission.isOpeningDisk && member.permission.isOpeningDisk &&
                              !other.dropFirst(37).prefix(32).elementsEqual(volume)
                      }) else { throw PhoneError.order }
            }
            members[header] = Member(peer: peer, permission: permission)
        }
    }

    // A cold backup shares its epoch only with the established presence.
    // Keeping the backup pending also blocks delegation in update().
    private func canStartBackup(_ peer: Binding) -> Bool {
        let current = members.values.filter { $0.peer.epoch == peer.epoch }
        return current.count == 1 && current.first?.peer == peer &&
            current.first?.permission == .presence && current.first?.stage == .established
    }

    func allowsBackup(_ peer: Binding, header: Data?, permission: PhonePermission) -> Bool {
        lock.withLock {
            guard let header else { return canStartBackup(peer) }
            guard let member = members[header], member.peer == peer, member.permission == permission,
                  !continuing(in: peer.epoch) else { return false }
            return hasPresence(peer)
        }
    }

    private func hasPresence(_ peer: Binding) -> Bool {
        members.values.contains { $0.peer == peer && $0.permission == .presence && $0.stage != .pending }
    }

    func establish(_ peer: Binding, header: Data) throws {
        try lock.withLock {
            guard let member = members[header], member.peer == peer, member.permission.permitsContinuation,
                  !continuing(in: peer.epoch), PhonePower.shared.accepts(peer.epoch),
                  member.permission == .presence || hasPresence(peer) else { throw PhoneError.order }
            members[header]?.stage = .established
        }
    }

    func update(_ peer: Binding, header: Data, continuing: Bool) throws {
        try lock.withLock {
            guard let member = members[header], member.peer == peer else { throw PhoneError.order }
            if continuing {
                guard PhonePower.shared.accepts(peer.epoch), hasPresence(peer),
                      members.values.allSatisfy({ candidate in
                          candidate.peer.epoch != peer.epoch ||
                              (candidate.peer == peer && candidate.stage != .pending)
                      }) else { throw PhoneError.order }
                if member.stage != .delegated { generation = UUID() }
                members[header]?.stage = .delegated
            } else if member.stage == .delegated {
                members[header]?.stage = .established
            }
        }
    }

    // Check the group and remove the member together. A concurrent delegation
    // must not turn a background group change into an independent shutdown.
    @discardableResult func remove(_ peer: Binding, header: Data) -> Bool {
        lock.withLock {
            guard let member = members[header], member.peer == peer else { return false }
            defer { members[header] = nil }
            return member.permission.isOpeningDisk && member.stage == .established &&
                hasPresence(peer) && !continuing(in: peer.epoch)
        }
    }
}

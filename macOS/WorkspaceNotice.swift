import Foundation

struct WorkspaceNotice {
    static let limitExceeded = "已达到系统的虚拟机运行上限。请先关闭其他虚拟机。"
    struct Target: Equatable {
        let workspace: URL
        private let phone: Data
        private let volume: Data

        init?(workspace: URL, phone: Data?, volume: Data?) {
            guard let phone, phone.count == 32, phone.contains(where: { $0 != 0 }),
                  let volume, volume.count == 32, volume.contains(where: { $0 != 0 }) else { return nil }
            self.workspace = workspace
            self.phone = phone
            self.volume = volume
        }
    }

    enum Phase { case starting, restoring, stopped }
    private enum Lifetime { case current, awaitingLogin, delivered }

    let target: Target
    let phase: Phase
    private let reason: String
    private var lifetime: Lifetime = .current

    init(target: Target, phase: Phase, reason: String) {
        self.target = target
        self.phase = phase
        self.reason = reason
    }

    var message: String {
        switch phase {
        case .starting: "启动未完成 · \(reason)"
        case .restoring: "恢复未完成 · \(reason)"
        case .stopped: "上次运行已结束 · \(reason)"
        }
    }

    // Never carry localized errors, paths or approval details across a lock.
    func afterLock() -> Self? {
        guard lifetime != .delivered else { return nil }
        if lifetime == .awaitingLogin { return self }
        let safeReason: String
        switch reason {
        case Self.limitExceeded, "未保留运行进度", "已撤销授权", "手机审批超时", "手机已拒绝、撤销或断开连接":
            safeReason = reason
        default:
            safeReason = phase == .stopped ? "会话已中断，请核对保存状态。" : "操作已中断，请重新申请手机批准。"
        }
        var pending = Self(target: target, phase: phase, reason: safeReason)
        pending.lifetime = .awaitingLogin
        return pending
    }

    func afterLogin(matching target: Target?) -> Self? {
        guard lifetime == .awaitingLogin, self.target == target else { return nil }
        var notice = self
        notice.lifetime = .delivered
        return notice
    }
}

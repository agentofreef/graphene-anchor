import Foundation

@main struct VerificationStatusTests {
    static func main() {
        var restored = WorkspaceNetworkStatus(restoring: true)
        restored.lastFailure = "内部虚拟化错误"
        precondition(restored.checkRunning(attached: true, canActivate: true) == .clear)
        precondition(restored.lastFailure == nil)
        restored.lastFailure = "运行中断开"
        precondition(restored.checkRunning(attached: false, canActivate: true) == .offline("运行中断开"))
        var missing = WorkspaceNetworkStatus(restoring: true)
        missing.lastFailure = "内部虚拟化错误"
        precondition(missing.checkRunning(attached: false, canActivate: true) == .retryNAT)
        precondition(missing.checkRunning(attached: false, canActivate: true) == .offline("内部虚拟化错误"))
        precondition(missing.checkRunning(attached: true, canActivate: true) == .clear)
        var blocked = WorkspaceNetworkStatus(restoring: true)
        precondition(blocked.checkRunning(attached: false, canActivate: false) != .retryNAT)
        var cold = WorkspaceNetworkStatus(restoring: false)
        precondition(cold.checkRunning(attached: false, canActivate: true) != .retryNAT)
        let workspace = URL(fileURLWithPath: "/test/A")
        let other = URL(fileURLWithPath: "/test/B")
        let phone = Data(repeating: 1, count: 32)
        let volume = Data(repeating: 2, count: 32)
        var otherPhone = phone
        var otherVolume = volume
        otherPhone[31] = 3
        otherVolume[31] = 4
        let target = WorkspaceNotice.Target(workspace: workspace, phone: phone, volume: volume)!
        precondition(WorkspaceNotice.Target(workspace: workspace, phone: nil, volume: volume) == nil)
        precondition(WorkspaceNotice.Target(workspace: workspace, phone: phone, volume: volume.prefix(8)) == nil)
        let wrongPhone = WorkspaceNotice.Target(workspace: workspace, phone: otherPhone, volume: volume)
        let wrongVolume = WorkspaceNotice.Target(workspace: workspace, phone: phone, volume: otherVolume)
        let wrongFolder = WorkspaceNotice.Target(workspace: other, phone: phone, volume: volume)
        let limit = WorkspaceNotice(target: target, phase: .starting, reason: WorkspaceNotice.limitExceeded)
        precondition(limit.afterLock()?.afterLogin(matching: target)?.message.contains(WorkspaceNotice.limitExceeded) == true)
        precondition(limit.afterLock()?.afterLogin(matching: wrongVolume) == nil)
        let rejected = WorkspaceNotice(target: target, phase: .starting, reason: "已撤销授权")
        precondition(rejected.message == "启动未完成 · 已撤销授权")
        precondition(rejected.afterLogin(matching: target) == nil)
        for (phase, title) in [(WorkspaceNotice.Phase.starting, "启动未完成"), (.restoring, "恢复未完成"), (.stopped, "上次运行已结束")] {
            let local = WorkspaceNotice(target: target, phase: phase, reason: "/private/fixture/secret")
            let pending = local.afterLock()!
            precondition(!pending.message.contains("secret"))
            for mismatch in [wrongFolder, wrongVolume, wrongPhone, nil] {
                precondition(pending.afterLogin(matching: mismatch) == nil)
            }
            let once = pending.afterLock()?.afterLogin(matching: target)
            precondition(once?.message.hasPrefix(title) == true)
            precondition(once?.afterLogin(matching: target) == nil && once?.afterLock() == nil)
        }
        let previous = WorkspaceNotice(target: target, phase: .stopped, reason: "未保留运行进度")
        let restoredNotice = previous.afterLock()?.afterLogin(matching: target)
        precondition(restoredNotice?.message == "上次运行已结束 · 未保留运行进度")
        let now = ContinuousClock.now
        let valid = now + .seconds(12_000)
        func sample(_ seconds: Int, _ revision: Int64 = 1, prior: PhoneVerificationStatus? = nil) -> PhoneVerificationStatus {
            PhoneVerificationStatus(validUntil: valid, deadline: now + .seconds(seconds),
                                    revision: revision, acceptedAt: now, previous: prior)
        }
        let online = PhoneVerificationStatus(validUntil: valid, deadline: nil, revision: 0)
        precondition(online.presentation(at: now) == .online)
        precondition(online.presentation(at: valid) == nil)
        for minutes in [5, 10, 20, 30, 60, 120, 180] {
            let seconds = minutes * 60
            let deadline = now + .seconds(seconds)
            let window = PhoneVerificationStatus(validUntil: valid, deadline: deadline,
                                                 revision: 1, acceptedAt: now + .milliseconds(2_700))
            let reminder = max(180, seconds / 10)
            let boundary = deadline - .seconds(reminder)
            precondition(window.presentation(at: boundary - .milliseconds(1)) == .countdown(Int64(reminder + 1), warn: false))
            precondition(window.presentation(at: boundary) == .countdown(Int64(reminder), warn: reminder == 180))
            precondition(window.presentation(at: boundary + .milliseconds(1)) == .countdown(Int64(reminder), warn: true))
            precondition(window.presentation(at: deadline - .milliseconds(1)) == .countdown(1, warn: true))
            precondition(window.presentation(at: deadline) == nil)
        }
        let initial = sample(10_800)
        let later = now + .seconds(9_900)
        let continued = PhoneVerificationStatus(validUntil: valid, deadline: now + .seconds(10_800),
                                                revision: 1, acceptedAt: later, previous: initial)
        precondition(continued.presentation(at: later) == .countdown(900, warn: true))
        let renewed = PhoneVerificationStatus(validUntil: valid, deadline: now + .seconds(10_800),
                                              revision: 2, acceptedAt: later, previous: continued)
        precondition(renewed.presentation(at: later) == .countdown(900, warn: false))
        let reset = sample(7_200, 3, prior: sample(120))
        precondition(reset.presentation(at: now) == .countdown(7_200, warn: false))
        let stopped = PhoneVerificationStatus(validUntil: valid, deadline: nil, revision: 3, previous: reset)
        precondition(stopped.presentation(at: now) == .online)
        precondition(stopped.verifiedSince == now)
        let newSession = PhoneVerificationStatus(validUntil: valid, deadline: nil, revision: 0, acceptedAt: later)
        precondition(newSession.verifiedSince == later)
        let lost = PhoneVerificationStatus(validUntil: now, deadline: valid, revision: 4)
        precondition(lost.presentation(at: now) == nil)
        print("Verified foreground, all seven reminder thresholds, renewal, stop, expiry and stale proof.")
    }
}

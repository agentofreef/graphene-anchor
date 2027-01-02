// The framework can report a disconnect while restoring an intentionally
// detached network device. Only the current running device determines the UI.
struct WorkspaceNetworkStatus {
    enum Action: Equatable {
        case clear
        case retryNAT
        case offline(String)
    }

    private var retryOnResume: Bool
    var lastFailure: String?

    init(restoring: Bool) { retryOnResume = restoring }

    mutating func checkRunning(attached: Bool, canActivate: Bool) -> Action {
        defer { retryOnResume = false }
        if attached {
            lastFailure = nil
            return .clear
        }
        if retryOnResume && canActivate { return .retryNAT }
        return .offline(lastFailure ?? "虚拟网卡未连接到本机共享网络。")
    }
}

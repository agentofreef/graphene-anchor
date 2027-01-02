import AppKit
import Darwin

enum SetupClient {
    enum Failure: String, LocalizedError {
        case guest = "请在工作区内打开此工具。"
        case unavailable = "未能读取预设。请让手机保持前台验证，再重试。"
        case changed = "预设已更改，请重新读取并核对。"
        var errorDescription: String? { rawValue }
    }

    static var isGuest: Bool {
        var model = [CChar](repeating: 0, count: 128)
        var size = model.count
        return getuid() != 0 && getuid() == geteuid() &&
            sysctlbyname("hw.model", &model, &size, nil, 0) == 0 &&
            size > 1 && size <= model.count && model[size - 1] == 0 &&
            GuestDeveloperTools.isGuestModel(String(cString: model))
    }

    @MainActor static func openPrivacyProfile() -> String {
        let workspace = NSWorkspace.shared
        guard isGuest, let url = Bundle.main.url(forResource: "PrivacyDefaults", withExtension: "mobileconfig"),
              let handler = workspace.urlForApplication(toOpen: url),
              ["/System/Library/CoreServices/ProfileHelper.app", "/System/Applications/System Settings.app"]
                .contains(handler.resolvingSymlinksInPath().path), workspace.open(url) else {
            return "未能打开描述文件。请手动检查隐私设置。"
        }
        return "已请求打开本地配置，尚未确认生效。请在「系统设置 → 通用 → 设备管理」核对这三项限制，再决定是否安装。"
    }

    static func load() async throws -> SetupOffer {
        guard isGuest else { throw Failure.guest }
        return try await Task.detached {
            do {
                return try GuestSocket.withHost(port: SetupOffer.port, check: Task.checkCancellation) { fd in
                    try read(from: fd)
                }
            } catch { throw Failure.unavailable }
        }.value
    }

    static func read(from fd: Int32) throws -> SetupOffer {
        var bytes = Data()
        let deadline = ContinuousClock.now + .seconds(3)
        // An extra byte or lack of an EOF makes the offer invalid.
        var buffer = [UInt8](repeating: 0, count: SetupOffer.size + 1)
        while ContinuousClock.now < deadline {
            var waiter = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let result = poll(&waiter, 1, 100)
            if result == 0 || (result < 0 && errno == EINTR) { continue }
            guard result > 0 else { break }
            let n = recv(fd, &buffer, buffer.count, MSG_DONTWAIT)
            if n == 0, let offer = SetupOffer(packet: bytes) { return offer }
            if n < 0, errno == EINTR || errno == EAGAIN { continue }
            guard n > 0, bytes.count + n <= SetupOffer.size else { break }
            bytes.append(contentsOf: buffer.prefix(n))
        }
        throw Failure.unavailable
    }

    // The only privileged operation is a local rename. Neither the host nor
    // its configuration supplies a computer name or any part of this command.
    static func validName(_ name: String) -> Bool {
        name.wholeMatch(of: #/[A-Za-z][A-Za-z0-9-]{0,29}[A-Za-z0-9]/#) != nil
    }

    @MainActor static func rename(_ name: String) -> String {
        guard isGuest, validName(name) else { return "未更改电脑名称。" }
        let command = """
        set -e; case $(/usr/sbin/sysctl -n hw.model) in VirtualMac*) ;; *) exit 1 ;; esac; \
        for key in ComputerName LocalHostName HostName; do \
        /usr/sbin/scutil --set $key '\(name)'; \
        test "$(/usr/sbin/scutil --get $key)" = '\(name)'; done
        """
        let source = "do shell script \"" + command.replacingOccurrences(of: "\"", with: "\\\"") +
            "\" with administrator privileges"
        var error: NSDictionary?
        guard let script = NSAppleScript(source: source), script.executeAndReturnError(&error).stringValue != nil,
              error == nil else { return "未确认名称设置完成，请在「系统设置 → 通用 → 关于本机」核对。" }
        return "电脑名称与本地主机名已设为 \(name)。"
    }
}

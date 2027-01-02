import AppKit
import SystemConfiguration

@MainActor
enum GuestDock {
    private static let setup = "local.grapheneanchor.WorkspaceSetup"
    private static let reviewed = "dockSetupReviewed"
    private static let dock = "com.apple.dock"
    private static let changes: [String: Any] = [
        "persistent-apps": [Any](), "persistent-others": [Any](), "show-recents": false
    ]

    static var shouldOfferByDefault: Bool { shouldOffer(in: system) }

    static func apply(enabled: Bool) -> String? { apply(enabled: enabled, in: system) }

    // The same current-user domain works for the setup app and the standalone installer.
    struct Environment {
        let allowed: () -> Bool
        let read: (String, [String]) -> [String: Any]?
        let forced: (String, String) -> Bool
        let write: (String, [String: Any]) -> Bool
        let refresh: () -> Bool
    }

    static func eligible(model: String, user: uid_t, effective: uid_t, console: uid_t) -> Bool {
        user != 0 && user == effective && user == console &&
            model.range(of: #"\AVirtualMac[0-9]+,[0-9]+\z"#, options: .regularExpression) != nil
    }

    static func shouldOffer(in environment: Environment) -> Bool {
        guard environment.allowed(), !environment.forced(setup, reviewed),
              let values = environment.read(setup, [reviewed]) else { return false }
        return values[reviewed] == nil
    }

    static func apply(enabled: Bool, in environment: Environment) -> String? {
        guard environment.allowed() else { return enabled ? "请在客机当前登录用户下设置程序坞。" : nil }
        func markReviewed() -> Bool {
            guard let values = environment.read(setup, [reviewed]) else { return false }
            if values[reviewed] != nil { return true }
            return !environment.forced(setup, reviewed) && environment.write(setup, [reviewed: true]) &&
                environment.read(setup, [reviewed])?[reviewed] as? Bool == true
        }
        guard enabled else {
            return markReviewed() ? nil : "已保留原程序坞，未记住本次选择。"
        }

        let keys = Array(changes.keys)
        let restricted = ["contents-immutable", "static-only"]
        guard !(keys + restricted).contains(where: { environment.forced(dock, $0) })
        else { return "程序坞由管理员管理，已跳过。" }
        func minimal(_ values: [String: Any]) -> Bool {
            (values["persistent-apps"] as? [Any])?.isEmpty == true &&
                (values["persistent-others"] as? [Any])?.isEmpty == true && values["show-recents"] as? Bool == false
        }
        guard let current = environment.read(dock, keys + restricted) else { return "无法读取程序坞设置。" }
        guard !restricted.contains(where: { current[$0] as? Bool == true }) else { return "程序坞已锁定，已跳过。" }
        let changed = !minimal(current)
        if changed {
            guard environment.write(dock, changes), let saved = environment.read(dock, keys), minimal(saved)
            else { return "未能确认程序坞设置，请重试。" }
        }
        let remembered = markReviewed()
        let refreshed = !changed || environment.refresh()
        if !remembered { return "已保存程序坞设置，未记住本次选择。" }
        if !refreshed { return "已保存程序坞设置，请重新登录客机。" }
        return changed ? "已保存程序坞设置。" : "程序坞已精简，无需更改。"
    }

    private static func eligibleUser() -> Bool {
        var model = [CChar](repeating: 0, count: 128)
        var size = model.count
        var console: uid_t = 0
        guard getuid() != 0, getuid() == geteuid(),
              sysctlbyname("hw.model", &model, &size, nil, 0) == 0,
              size > 1, size <= model.count, model[size - 1] == 0,
              !model.prefix(size - 1).contains(0),
              SCDynamicStoreCopyConsoleUser(nil, &console, nil) != nil else { return false }
        return eligible(model: String(cString: model), user: getuid(), effective: geteuid(), console: console)
    }

    private static let system = Environment(
        allowed: eligibleUser,
        read: { domain, keys in
            guard CFPreferencesSynchronize(domain as CFString, kCFPreferencesCurrentUser, kCFPreferencesAnyHost)
            else { return nil }
            return CFPreferencesCopyMultiple(keys as CFArray, domain as CFString,
                                             kCFPreferencesCurrentUser, kCFPreferencesAnyHost) as? [String: Any]
        },
        forced: { CFPreferencesAppValueIsForced($1 as CFString, $0 as CFString) },
        write: { domain, values in
            guard eligibleUser() else { return false }
            CFPreferencesSetMultiple(values as CFDictionary, nil, domain as CFString,
                                     kCFPreferencesCurrentUser, kCFPreferencesAnyHost)
            return CFPreferencesSynchronize(domain as CFString, kCFPreferencesCurrentUser, kCFPreferencesAnyHost)
        },
        refresh: {
            guard eligibleUser() else { return false }
            let matches = NSRunningApplication.runningApplications(withBundleIdentifier: dock).filter { app in
                let pid = app.processIdentifier
                guard pid > 1, app.executableURL?.path == "/System/Library/CoreServices/Dock.app/Contents/MacOS/Dock"
                else { return false }
                var mib = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
                var info = kinfo_proc()
                var size = MemoryLayout.size(ofValue: info)
                return sysctl(&mib, 4, &info, &size, nil, 0) == 0 && size == MemoryLayout.size(ofValue: info) &&
                    info.kp_eproc.e_ucred.cr_uid == getuid() && info.kp_eproc.e_pcred.p_ruid == getuid()
            }
            guard matches.count == 1, let app = matches.first, !app.isTerminated else { return false }
            return app.terminate()
        }
    )
}

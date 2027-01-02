import AppKit

// Never invoke a live personalization operation, even in a VirtualMac.
@main @MainActor
enum Tests {
    typealias Guest = GuestPersonalization
    typealias Source = Guest.Source

    static func main() throws {
        if CommandLine.arguments.contains("--missing-logo") {
            precondition((try? Guest.renderWallpaper()) == nil)
            return
        }
        precondition(Guest.isGuestModel("VirtualMac2,1"))
        for model in ["", "Mac99,1", "MacBookPro18,1", "xVirtualMac", "virtualmac"] {
            precondition(!Guest.isGuestModel(model))
        }
        checkDock()
        checkInputs()
        try checkWallpaper()
        print("PASS — 模型限制、模拟程序坞设置与重试、模拟添加、只读 TIS 查询、壁纸渲染")
    }

    static func checkDock() {
        let setup = "local.grapheneanchor.WorkspaceSetup"
        let dock = "com.apple.dock"
        var model = "VirtualMac2,1"
        var user: uid_t = 501
        var effective: uid_t = 501
        var console: uid_t = 501
        var forced = Set<String>()
        var blocked = Set<String>()
        var canRead = true
        var applyWrites = true
        var reads = 0
        var writes = [String]()
        var refreshes = 0
        var canRefresh = true
        let original: [String: Any] = [
            "persistent-apps": ["Mail"], "persistent-others": ["Downloads"], "show-recents": true,
            "tilesize": 64, "autohide": true, "static-apps": ["Managed"]
        ]
        var preferences: [String: [String: Any]] = [dock: original]
        let store = GuestDock.Environment(
            allowed: { GuestDock.eligible(model: model, user: user, effective: effective, console: console) },
            read: { domain, keys in
                reads += 1
                precondition(domain == setup || domain == dock)
                guard canRead else { return nil }
                return (preferences[domain] ?? [:]).filter { keys.contains($0.key) }
            },
            forced: { _, key in forced.contains(key) },
            write: { domain, values in
                writes.append(domain)
                if domain == dock {
                    precondition(Set(values.keys) == ["persistent-apps", "persistent-others", "show-recents"])
                } else {
                    precondition(domain == setup && values.count == 1)
                }
                guard !blocked.contains(domain) else { return false }
                if applyWrites { preferences[domain, default: [:]].merge(values) { _, new in new } }
                return true
            },
            refresh: { refreshes += 1; return canRefresh }
        )
        func offer() -> Bool { GuestDock.shouldOffer(in: store) }
        func apply(_ enabled: Bool) -> String? { GuestDock.apply(enabled: enabled, in: store) }
        for invalid in ["", "VirtualMac", "VirtualMacX,Y", "VirtualMac2,1\n", "Mac15,1", "XVirtualMac1,1"] {
            model = invalid
            precondition(!offer() && apply(true) != nil && apply(false) == nil)
        }
        model = "VirtualMac2,1"
        user = 0
        effective = 0
        console = 0
        precondition(!offer() && apply(true) != nil)
        user = 501
        console = user
        precondition(!offer() && apply(true) != nil)
        effective = user
        console = 502
        precondition(!offer() && apply(true) != nil)
        precondition(reads == 0 && writes.isEmpty && refreshes == 0)
        console = user
        precondition(offer() && apply(false) == nil && !offer())
        precondition(writes == [setup] && refreshes == 0 && NSDictionary(dictionary: preferences[dock]!).isEqual(to: original))
        preferences[setup] = nil
        writes.removeAll()
        canRead = false
        precondition(!offer() && apply(true) != nil && writes.isEmpty)
        canRead = true
        for key in ["persistent-apps", "persistent-others", "show-recents", "contents-immutable", "static-only"] {
            forced = [key]
            precondition(apply(true) != nil && writes.isEmpty && refreshes == 0)
        }
        forced = []
        preferences[dock]?["contents-immutable"] = true
        precondition(apply(true)?.contains("已锁定") == true && writes.isEmpty && refreshes == 0)
        preferences[dock] = original
        blocked = [dock]
        precondition(apply(true) != nil && refreshes == 0 && offer())
        blocked = []
        applyWrites = false
        precondition(apply(true) != nil && refreshes == 0 && offer())
        applyWrites = true
        writes.removeAll()
        precondition(apply(true) != nil && !offer())
        let result = preferences[dock]!
        precondition((result["persistent-apps"] as? [Any])?.isEmpty == true)
        precondition((result["persistent-others"] as? [Any])?.isEmpty == true)
        precondition(result["show-recents"] as? Bool == false)
        precondition(result["tilesize"] as? Int == 64 && result["autohide"] as? Bool == true)
        precondition(result["static-apps"] as? [String] == ["Managed"])
        precondition(writes == [dock, setup] && refreshes == 1)
        writes.removeAll()
        precondition(apply(true) != nil && refreshes == 1 && writes.isEmpty)
        preferences[dock] = original
        precondition(!offer() && apply(false) == nil && refreshes == 1 && writes.isEmpty)
        preferences[setup] = nil
        canRefresh = false
        precondition(apply(true)?.contains("重新登录") == true && refreshes == 2 && !offer())
        preferences[setup] = nil
        blocked = [setup]
        precondition(apply(false)?.contains("已保留原程序坞") == true && refreshes == 2 && offer())
        precondition(apply(true)?.contains("未记住") == true && refreshes == 2 && offer())
    }

    static func checkInputs() {
        let keys = ["abc", "pinyin", "shuangpin", "wubi", "zhuyin", "cangjie",
                    "japanese", "korean", "british", "us"]
        precondition(Set(Guest.choices.keys) == Set(keys))
        for key in keys {
            let choice = Guest.choices[key]!
            let sources = Guest.readSources(choice)
            let found = sources[choice.id] != nil && (choice.parent.map { sources[$0] != nil } ?? true)
            print("TIS", key, choice.id, found ? "可查询" : "本机未找到")
        }

        let pinyin = "com.apple.inputmethod.SCIM.ITABC"
        let parent = "com.apple.inputmethod.SCIM"
        let wubi = "com.apple.inputmethod.SCIM.WBX"
        let abc = "com.apple.keylayout.ABC"
        let off = Source(enabled: false, canEnable: true, canSelect: true)
        let on = Source(enabled: true, canEnable: true, canSelect: true)
        var state = [abc: on, parent: off, pinyin: off, wubi: off]
        var calls = [String]()
        func run(_ keys: [String], status: OSStatus = 0, update: Bool = true,
                 extraMode: String? = nil) -> [String] {
            calls = []
            return Guest.addInputs(keys, read: { choice in
                state.filter { item in
                    guard let method = choice.parent else { return item.key == choice.id }
                    return item.key == method || item.key.hasPrefix(method + ".")
                }
            }, enable: { id in
                calls.append(id)
                if update && status == 0 { state[id] = on }
                if let extraMode { state[extraMode] = on }
                return status
            })
        }
        let results = run(["abc", "pinyin", "pinyin", "wubi", "us", "xyz"])
        precondition(calls == [parent, pinyin, wubi])
        precondition(results.count == 5 && results[0].contains("已启用"))
        precondition(results[1].contains("已添加") && results[2].contains("已添加"))
        precondition(results[3].contains("未找到") && results[4].contains("不支持"))
        state[parent] = off
        precondition(run(["pinyin"])[0].contains("未勾选") && calls.isEmpty)
        state[wubi] = off
        precondition(run(["pinyin"])[0].contains("已添加") && calls == [parent])
        precondition(run(["wubi"], status: -50)[0].contains("-50") && calls == [wubi])
        precondition(run(["wubi"], update: false)[0].contains("未确认"))
        state[wubi] = Source(enabled: false, canEnable: false, canSelect: false)
        precondition(run(["wubi"])[0].contains("无法启用") && calls.isEmpty)
        state[parent] = off
        precondition(run(["pinyin"], status: -50)[0].contains("-50") && calls == [parent])
        precondition(run(["pinyin"], update: false)[0].contains("未确认") && calls == [parent])
        precondition(run(["pinyin"], extraMode: wubi)[0].contains("同时启用") && calls == [parent])
        state[pinyin] = Source(enabled: true, canEnable: true, canSelect: false)
        precondition(run(["pinyin"])[0].contains("未确认") && calls.isEmpty)
        state[parent] = nil
        precondition(run(["pinyin"])[0].contains("未找到") && calls.isEmpty)
    }

    static func checkWallpaper() throws {
        let data = try Guest.renderWallpaper()
        let url = URL(fileURLWithPath: CommandLine.arguments[1])
        try data.write(to: url, options: .withoutOverwriting)
        let image = NSBitmapImageRep(data: data)!
        let w = image.pixelsWide, h = image.pixelsHigh
        precondition(w == 3840 && h == 2160)
        var bands = [ClosedRange<Int>]()
        var left = w, right = 0
        for y in stride(from: 0, to: h, by: 4) {
            var bright = false
            for x in stride(from: 0, to: w, by: 4) {
                let color = image.colorAt(x: x, y: y)!.usingColorSpace(.sRGB)!
                precondition(color.alphaComponent == 1)
                if abs(x - w/2) > w/10 || abs(y - h/2) > h/10 {
                    precondition(color.redComponent == 0 && color.greenComponent == 0 && color.blueComponent == 0)
                }
                if min(color.redComponent, color.greenComponent, color.blueComponent) > 0.9 {
                    bright = true
                    left = min(left, x)
                    right = max(right, x)
                }
            }
            if bright {
                if let previous = bands.last, previous.upperBound == y - 4 {
                    bands[bands.count - 1] = previous.lowerBound...y
                } else {
                    bands.append(y...y)
                }
            }
        }
        precondition(bands.count == 2 && bands[0].count > 140 && bands[1].count > 28)
        precondition(abs(left + right - w) < 12)
        precondition(abs(bands[0].lowerBound + bands[1].upperBound - h) < 24)
    }
}

import AppKit

// Never call apply, even when the tests themselves run inside a VirtualMac.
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
        checkInputs()
        try checkWallpaper()
        print("PASS — 模型限制、模拟添加、只读 TIS 查询、壁纸渲染")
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

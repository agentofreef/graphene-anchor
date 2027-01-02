import AppKit
import Carbon.HIToolbox
import Darwin

@MainActor
enum GuestPersonalization {
    static func apply(inputs: [String], wallpaper: Bool) -> [String] {
        var model = [CChar](repeating: 0, count: 256)
        var size = model.count
        guard sysctlbyname("hw.model", &model, &size, nil, 0) == 0,
              size > 1, size <= model.count, model[size - 1] == 0,
              isGuestModel(String(cString: model)) else {
            let reason = "：未确认是 VirtualMac 客机，已跳过。"
            return unique(inputs).map { (choices[$0]?.name ?? "未知输入源") + reason }
                + (wallpaper ? ["壁纸" + reason] : [])
        }

        var results = addInputs(inputs, read: readSources) { id in
            let matches = sources(matching: kTISPropertyInputSourceID, value: id)
            guard matches.count == 1, let source = matches.first else { return OSStatus(paramErr) }
            return TISEnableInputSource(source)
        }
        if wallpaper { results += setWallpaper() }
        return results
    }

    static func isGuestModel(_ model: String) -> Bool {
        model.hasPrefix("VirtualMac")
    }

    private static func unique(_ inputs: [String]) -> [String] {
        var seen = Set<String>()
        return inputs.filter { seen.insert($0).inserted }
    }

    struct Choice {
        let name: String
        let id: String
        let parent: String?

        init(_ name: String, _ id: String, _ method: String? = nil) {
            self.name = name
            parent = method.map { "com.apple.inputmethod.\($0)" }
            self.id = (parent ?? "com.apple.keylayout") + "." + id
        }
    }

    static let choices: [String: Choice] = [
        "abc": Choice("ABC", "ABC"),
        "pinyin": Choice("简体拼音", "ITABC", "SCIM"),
        "shuangpin": Choice("简体双拼", "Shuangpin", "SCIM"),
        "wubi": Choice("简体五笔", "WBX", "SCIM"),
        "zhuyin": Choice("繁体注音", "Zhuyin", "TCIM"),
        "cangjie": Choice("繁体仓颉", "Cangjie", "TCIM"),
        "japanese": Choice("日语（罗马字）", "Japanese", "Kotoeri.RomajiTyping"),
        "korean": Choice("韩语（两套式）", "2SetKorean", "Korean"),
        "british": Choice("英式键盘", "British"),
        "us": Choice("美式键盘", "US")
    ]

    struct Source {
        let enabled: Bool
        let canEnable: Bool
        let canSelect: Bool
    }

    private static func sources(matching key: CFString, value: String) -> [TISInputSource] {
        let filter = [key as String: value] as CFDictionary
        return TISCreateInputSourceList(filter, true)?.takeRetainedValue() as? [TISInputSource] ?? []
    }

    static func readSources(_ choice: Choice) -> [String: Source] {
        let matches = choice.parent.map { sources(matching: kTISPropertyBundleID, value: $0) }
            ?? sources(matching: kTISPropertyInputSourceID, value: choice.id)
        var result = [String: Source]()
        for source in matches {
            func property(_ key: CFString) -> AnyObject? {
                guard let raw = TISGetInputSourceProperty(source, key) else { return nil }
                return Unmanaged<AnyObject>.fromOpaque(raw).takeUnretainedValue()
            }
            guard let id = property(kTISPropertyInputSourceID) as? String,
                  result[id] == nil,
                  let enabled = property(kTISPropertyInputSourceIsEnabled) as? Bool else { return [:] }
            result[id] = Source(enabled: enabled,
                                canEnable: property(kTISPropertyInputSourceIsEnableCapable) as? Bool ?? false,
                                canSelect: property(kTISPropertyInputSourceIsSelectCapable) as? Bool ?? false)
        }
        return result
    }

    static func addInputs(_ inputs: [String], read: (Choice) -> [String: Source],
                          enable: (String) -> OSStatus) -> [String] {
        let requested = Set(inputs.compactMap { choices[$0]?.id })
        return unique(inputs).map { key in
            guard let choice = choices[key] else { return "不支持此输入源。" }
            let label = choice.name + "："
            var current = read(choice)
            guard current[choice.id] != nil else { return label + "未找到输入源。" }
            var added = false

            // TextInputSources.h: an enabled mode can be dormant while its parent is off.
            if let parent = choice.parent {
                guard let method = current[parent] else { return label + "未找到所属输入法。" }
                if !method.enabled {
                    func hasUnrequestedMode() -> Bool {
                        current.contains { $0.key != parent && $0.value.enabled && !requested.contains($0.key) }
                    }
                    guard !hasUnrequestedMode() else {
                        return label + "可能同时启用未勾选的模式，已跳过。"
                    }
                    guard method.canEnable else { return label + "无法启用所属输入法。" }
                    let status = enable(parent)
                    guard status == noErr else { return label + "所属输入法启用失败（\(status)）。" }
                    added = true
                    current = read(choice)
                    guard current[parent]?.enabled == true else { return label + "未确认所属输入法已启用。" }
                    if hasUnrequestedMode() {
                        return label + "系统同时启用了未勾选的模式，请在键盘设置中核对。"
                    }
                }
            }
            let prefix = label + (added ? "已启用所属输入法，" : "")
            guard let source = current[choice.id] else { return prefix + "未找到输入源。" }
            if !source.enabled {
                guard source.canEnable else { return prefix + "无法启用此模式。" }
                let status = enable(choice.id)
                guard status == noErr else { return prefix + "启用失败（\(status)）。" }
                added = true
                current = read(choice)
            }
            guard current[choice.id]?.enabled == true, current[choice.id]?.canSelect == true,
                  choice.parent.map({ current[$0]?.enabled == true }) ?? true else {
                return prefix + "未确认输入源可用。"
            }
            return label + (added ? "已添加。" : "已启用，无需添加。")
        }
    }

    private enum WallpaperError: String, LocalizedError {
        case logo = "无法读取 AnchorMark.svg。"
        case render = "无法生成壁纸图像。"
        var errorDescription: String? { rawValue }
    }

    static func renderWallpaper() throws -> Data {
        guard let url = Bundle.main.url(forResource: "AnchorMark", withExtension: "svg"),
              let logo = NSImage(contentsOf: url), logo.isValid else { throw WallpaperError.logo }
        guard let bitmap = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: 3840, pixelsHigh: 2160,
                                            bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true,
                                            isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0),
              let context = NSGraphicsContext(bitmapImageRep: bitmap) else { throw WallpaperError.render }
        NSGraphicsContext.saveGraphicsState()
        defer { NSGraphicsContext.restoreGraphicsState() }
        NSGraphicsContext.current = context
        NSColor.black.setFill()
        NSRect(origin: .zero, size: bitmap.size).fill()
        let center = NSPoint(x: bitmap.size.width / 2, y: bitmap.size.height / 2)
        logo.draw(in: NSRect(x: center.x - 108, y: center.y - 66, width: 216, height: 216))
        let name = NSAttributedString(string: "GrapheneAnchor", attributes: [
            .font: NSFont.systemFont(ofSize: 46, weight: .medium), .foregroundColor: NSColor.white
        ])
        name.draw(at: NSPoint(x: (center.x - name.size().width / 2).rounded(), y: center.y - 142))
        guard let png = bitmap.representation(using: .png, properties: [:]) else { throw WallpaperError.render }
        return png
    }

    private static func setWallpaper() -> [String] {
        let screens = NSScreen.screens
        guard !screens.isEmpty else { return ["壁纸：未找到客机屏幕。"] }
        do {
            let png = try renderWallpaper()
            let folder = URL.applicationSupportDirectory.appending(path: "GrapheneAnchor/GuestTransfer")
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            let url = folder.appending(path: "GrapheneAnchor.png")
            try png.write(to: url, options: .atomic)
            let workspace = NSWorkspace.shared
            return screens.enumerated().map { index, screen in
                let label = "屏幕 \(index + 1)（\(screen.localizedName)）壁纸："
                do {
                    try workspace.setDesktopImageURL(url, for: screen, options: [
                        .imageScaling: NSImageScaling.scaleProportionallyUpOrDown.rawValue,
                        .allowClipping: false, .fillColor: NSColor.black
                    ])
                    guard workspace.desktopImageURL(for: screen)?.resolvingSymlinksInPath() == url.resolvingSymlinksInPath()
                    else { return label + "已提交，未确认生效。" }
                    return label + "已设置。"
                } catch {
                    return label + "设置失败，\(error.localizedDescription)"
                }
            }
        } catch {
            return ["壁纸：准备失败，\(error.localizedDescription)"]
        }
    }
}

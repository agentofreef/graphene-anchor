import Darwin
import Foundation

// The offline kit ships this precompiled so its first step needs no compiler.
@main @MainActor
struct InitializeDock {
    static func main() {
        let arguments = Array(CommandLine.arguments.dropFirst())
        let requested = arguments == ["--dock-only"]
        guard arguments.isEmpty || requested else { exit(2) }
        guard requested || GuestDock.shouldOfferByDefault else { return }
        print("精简程序坞，移除固定项目并隐藏最近使用的应用。保留访达、废纸篓和正在运行的应用。")
        while true {
            print("按回车确认，输入 n 跳过  ", terminator: "")
            fflush(stdout)
            guard let line = readLine() else { exit(1) }
            let enabled: Bool
            switch line.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
            case "", "y", "yes": enabled = true
            case "n", "no": enabled = false
            default: continue
            }
            if let result = GuestDock.apply(enabled: enabled) { print(result) }
            else { print("已保留原程序坞。") }
            return
        }
    }
}

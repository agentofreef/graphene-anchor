import Foundation

// Bit numbers are part of both the settings and the guest contract. Never reuse a bit.
// No user strings, command lines, paths, workspace names or credentials cross this channel.
struct WorkspaceSetup: Codable, Equatable, Sendable {
    enum Input: Int, CaseIterable, Sendable {
        case abc = 0, pinyin = 1, shuangpin = 2, wubi = 3, zhuyin = 4, cangjie = 5
        case japanese = 6, korean = 7, british = 8, us = 9

        var id: String { String(describing: self) }
        var name: String {
            switch self {
            case .abc: "ABC"
            case .pinyin: "简体拼音"
            case .shuangpin: "简体双拼"
            case .wubi: "五笔"
            case .zhuyin: "繁体注音"
            case .cangjie: "繁体仓颉"
            case .japanese: "日语 · 罗马字"
            case .korean: "韩语 · 2 套式"
            case .british: "英国英语"
            case .us: "美国英语"
            }
        }
    }

    enum Tool: Int, CaseIterable, Sendable {
        case zed = 10, git = 11, gh = 12, rust = 13, go = 14, uv = 15, node = 16
        case pnpm = 17, jq = 18, ripgrep = 19, fd = 20, fzf = 21, tmux = 22, wget = 23, cmake = 24

        var id: String { String(describing: self) }
        var name: String {
            switch self {
            case .zed: "Zed"
            case .git: "Git"
            case .gh: "GitHub CLI"
            case .rust: "Rust · Cargo"
            case .go: "Go"
            case .uv: "uv · Python"
            case .node: "Node.js · npm"
            case .cmake: "CMake"
            default: id
            }
        }
    }

    static let developer: Set<Tool> = [.zed, .git, .gh, .rust, .go, .uv, .node, .jq, .ripgrep]
    var inputs: Set<Input>
    var tools: Set<Tool>
    var wallpaper: Bool
    var orderedInputs: [Input] { Input.allCases.filter(inputs.contains) }
    var orderedTools: [Tool] { Tool.allCases.filter(tools.contains) }

    init(inputs: Set<Input> = [.abc, .pinyin], tools: Set<Tool> = developer, wallpaper: Bool = true) {
        self.inputs = inputs
        self.tools = tools
        self.wallpaper = wallpaper
    }

    fileprivate var flags: UInt32 {
        var result: UInt32 = wallpaper ? (1 << 25) : 0
        for input in inputs { result |= 1 << input.rawValue }
        for tool in tools { result |= 1 << tool.rawValue }
        return result
    }

    fileprivate init?(flags: UInt32) {
        self.init(inputs: Set(Input.allCases.filter { flags & (1 << $0.rawValue) != 0 }),
                  tools: Set(Tool.allCases.filter { flags & (1 << $0.rawValue) != 0 }),
                  wallpaper: flags & (1 << 25) != 0)
        guard self.flags == flags else { return nil }
    }

    init(from decoder: Decoder) throws {
        let box = try decoder.singleValueContainer()
        guard let result = try Self(flags: box.decode(UInt32.self)) else {
            throw DecodingError.dataCorruptedError(in: box, debugDescription: "工作区设置包含未知选项。")
        }
        self = result
    }

    func encode(to encoder: Encoder) throws {
        var box = encoder.singleValueContainer()
        try box.encode(flags)
    }
}

struct SetupOffer: Equatable, Sendable {
    static let port: UInt32 = 53932
    static let size = 8
    private static let header = Data("GAS1".utf8)
    private static let networkBit: UInt32 = 1 << 26
    let plan: WorkspaceSetup
    let network: Bool

    init(plan: WorkspaceSetup, network: Bool) {
        self.plan = plan
        self.network = network
    }

    var packet: Data {
        let word = plan.flags | (network ? Self.networkBit : 0)
        return Self.header + withUnsafeBytes(of: word.bigEndian) { Data($0) }
    }

    init?(packet: Data) {
        guard packet.count == Self.size, packet.starts(with: Self.header) else { return nil }
        let word = packet.suffix(4).reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        guard let plan = WorkspaceSetup(flags: word & ~Self.networkBit) else { return nil }
        self.init(plan: plan, network: word & Self.networkBit != 0)
    }
}

// Shared by the assistant and the actual RAM reservation. Availability is
// transient, so check it only when starting and never as a catalog filter.
enum SnapshotBudget {
    static func capacity(for memory: UInt64) -> UInt64 {
        memory + max(memory / 4, 128 << 20)
    }

    static func minimumPhysical(for memory: UInt64) -> UInt64 {
        memory + capacity(for: memory) + (8 << 30)
    }

    static func minimumAvailable(for memory: UInt64) -> UInt64 {
        memory + capacity(for: memory) + (4 << 30)
    }
}

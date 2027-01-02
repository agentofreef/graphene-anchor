import Foundation

@main struct SetupTests {
    static func main() throws {
        for (memory, minimum) in [(8,26),(12,35),(16,44)] {
            let size = UInt64(memory) << 30
            precondition(SnapshotBudget.minimumPhysical(for: size) == UInt64(minimum) << 30)
            precondition(SnapshotBudget.minimumAvailable(for: size) == UInt64(minimum - 4) << 30)
        }
        let plan = WorkspaceSetup()
        precondition(plan.wallpaper && plan.inputs == [.abc, .pinyin])
        precondition(plan.tools.isSuperset(of: [.zed, .git, .rust, .go, .uv, .node]))
        precondition(!WorkspaceSetup.Tool.allCases.contains { $0.id.lowercased().contains("docker") })
        var custom = plan
        custom.tools = [.zed]
        custom.inputs = [.abc, .japanese, .shuangpin]
        custom.wallpaper = false
        let encoder = JSONEncoder()
        for value in [plan, custom, WorkspaceSetup(inputs: [], tools: [], wallpaper: false),
                      WorkspaceSetup(inputs: Set(WorkspaceSetup.Input.allCases), tools: Set(WorkspaceSetup.Tool.allCases))] {
            let encoded = try encoder.encode(value)
            let decoded = try JSONDecoder().decode(WorkspaceSetup.self, from: encoded)
            precondition(decoded == value)
            let second = try encoder.encode(decoded)
            precondition(second == encoded)
            for network in [true, false] {
                let offer = SetupOffer(plan: value, network: network)
                let data = offer.packet
                precondition(SetupOffer(packet: data) == offer)
                for i in 0..<data.count { precondition(SetupOffer(packet: data.prefix(i)) == nil) }
                precondition(SetupOffer(packet: data + Data([0])) == nil)
                var damaged = data
                damaged[0] ^= 1
                precondition(SetupOffer(packet: damaged) == nil)
                damaged = data
                damaged[4] |= 0x80
                precondition(SetupOffer(packet: damaged) == nil)
            }
        }
        precondition((try? JSONDecoder().decode(WorkspaceSetup.self, from: Data("4294967295".utf8))) == nil)
        print("SetupWizard presets, legacy-safe IDs, canonical settings and bounded offers passed")
    }
}

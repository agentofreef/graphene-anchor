import Foundation
import Darwin

@main struct ClientTests {
    static func main() throws {
        for name in ["Mac", "Home-Mac", "Studio-7"] {
            precondition(SetupClient.validName(name))
        }
        for name in ["", "Ma\nc", "Mac\n", "-Mac", "Mac-", "Mac'", "Mac;ls", "$(test)", "Mac local", "Mac.local",
                     "Mac\" & \"", String(repeating: "A", count: 32)] {
            precondition(!SetupClient.validName(name))
        }

        func exchange(_ data: Data) throws -> SetupOffer {
            var sockets: [Int32] = [-1, -1]
            precondition(socketpair(AF_UNIX, SOCK_STREAM, 0, &sockets) == 0)
            defer { sockets.forEach { close($0) } }
            for byte in data {
                var b = byte
                precondition(write(sockets[0], &b, 1) == 1)
            }
            precondition(shutdown(sockets[0], SHUT_WR) == 0)
            return try SetupClient.read(from: sockets[1])
        }
        let offer = SetupOffer(plan: WorkspaceSetup(), network: true)
        let read = try exchange(offer.packet)
        precondition(read == offer)
        precondition((try? exchange(offer.packet + Data([0]))) == nil)
        precondition((try? exchange(offer.packet.prefix(7))) == nil)
        let profile = try Data(contentsOf: URL(fileURLWithPath: "../../GuestTransfer/PrivacyDefaults.plist"))
        let info = try PropertyListSerialization.propertyList(from: profile, format: nil) as! [String: Any]
        precondition(info["PayloadRemovalDisallowed"] as? Bool == false && info["PayloadType"] as? String == "Configuration")
        let payloads = info["PayloadContent"] as! [[String: Any]]
        precondition(payloads.count == 1 && payloads[0]["PayloadType"] as? String == "com.apple.applicationaccess")
        let policy = payloads[0].filter { !$0.key.hasPrefix("Payload") }
        precondition(policy.count == 3)
        for key in ["allowDiagnosticSubmission", "allowAirDrop", "allowApplePersonalizedAdvertising"] {
            precondition(policy[key] as? Bool == false)
        }
        for selection in WorkspaceSetup.Tool.allCases {
            _ = try GuestDeveloperTools.command([selection.id])
        }
        print("PASS guest name, offer framing, removable local profile and developer tool IDs")
    }
}

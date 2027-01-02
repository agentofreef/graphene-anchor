import Foundation

@main enum VersionTests {
    static func main() {
        precondition(AppVersion.label == CommandLine.arguments[1])
        print("PASS", AppVersion.label)
    }
}

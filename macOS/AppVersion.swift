import SwiftUI

enum AppVersion {
    static let label: String = {
        let bundle = Bundle.main
        guard let version = bundle.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String, !version.isEmpty,
              let build = bundle.object(forInfoDictionaryKey: "CFBundleVersion") as? String, !build.isEmpty else {
            return "版本未知"
        }
        return "v\(version) (\(build))"
    }()
}

struct AppVersionLabel: View {
    var body: some View {
        Text(verbatim: AppVersion.label)
            .font(.caption).monospacedDigit().foregroundStyle(.secondary)
            .fixedSize()
            .accessibilityLabel("应用版本")
            .accessibilityValue(Text(verbatim: AppVersion.label))
            .accessibilityIdentifier("app-version")
    }
}

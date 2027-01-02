// Run with xcrun swift. Never signs, installs, launches or modifies an app.
import CryptoKit
import Foundation
import Security

private let usb = "com.apple.developer.accessory-access.usb"
private let applicationID = "com.apple.application-identifier"
private let teamID = "com.apple.developer.team-identifier"
private let bundleID = "local.grapheneanchor.GrapheneAnchorLab"

private struct Failure: Error {
    let message: String
    init(_ message: String) { self.message = message }
}

private func boolean(_ value: Any?) -> Bool? {
    guard let value, CFGetTypeID(value as CFTypeRef) == CFBooleanGetTypeID() else { return nil }
    return value as? Bool
}

private func commonName(_ certificate: SecCertificate) -> String {
    var name: CFString?
    guard SecCertificateCopyCommonName(certificate, &name) == errSecSuccess else { return "" }
    return name as String? ?? ""
}

// Verify the original CMS bytes offline before using the plist for diagnostics.
// Only macOS can authorize the resulting app against the signed DER profile.
func decodeProfile(_ data: Data) throws -> [String: Any] {
    var decoder: CMSDecoder?, trust: SecTrust?, signer: SecCertificate?, roots: CFArray?
    var status = CMSSignerStatus.unsigned
    var count = 0
    var content: CFData?
    guard !data.isEmpty, CMSDecoderCreate(&decoder) == errSecSuccess, let decoder,
          data.withUnsafeBytes({ CMSDecoderUpdateMessage(decoder, $0.baseAddress!, $0.count) }) == errSecSuccess,
          CMSDecoderFinalizeMessage(decoder) == errSecSuccess,
          CMSDecoderGetNumSigners(decoder, &count) == errSecSuccess, count == 1,
          CMSDecoderCopySignerStatus(decoder, 0, SecPolicyCreateBasicX509(), false,
                                     &status, &trust, nil) == errSecSuccess, status == .valid, let trust,
          CMSDecoderCopySignerCert(decoder, 0, &signer) == errSecSuccess, let signer,
          commonName(signer).hasSuffix("Provisioning Profile Signing"),
          SecTrustCopyAnchorCertificates(&roots) == errSecSuccess, let roots = roots as? [SecCertificate]
    else { throw Failure("无法验证描述文件的 CMS 签名。请使用 Apple 签发的原始描述文件。") }
    let apple = roots.filter { ["Apple Root CA", "Apple Root CA - G2", "Apple Root CA - G3"].contains(commonName($0)) }
    guard !apple.isEmpty, SecTrustSetNetworkFetchAllowed(trust, false) == errSecSuccess,
          SecTrustSetAnchorCertificates(trust, apple as CFArray) == errSecSuccess,
          SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess,
          SecTrustEvaluateWithError(trust, nil),
          CMSDecoderCopyContent(decoder, &content) == errSecSuccess, let content,
          let fields = try PropertyListSerialization.propertyList(from: content as Data, format: nil) as? [String: Any]
    else { throw Failure("无法在本机验证 Apple 描述文件的签发链或内容。") }
    return fields
}

struct SigningProfile {
    let identity: String
    private let team: String
    private let app: String
    var requirement: String {
        "anchor apple generic and certificate leaf = H\"\(identity)\" and certificate leaf[subject.OU] = \"\(team)\""
    }

    // The identity selector used by security find-identity and codesign.
    static func fingerprint(_ certificate: Data) -> String {
        Insecure.SHA1.hash(data: certificate).map { String(format: "%02X", $0) }.joined()
    }

    init(_ fields: [String: Any], mac: String, identities: Set<String>, now: Date = Date()) throws {
        guard fields["Platform"] as? [String] == ["OSX"],
              (fields["DER-Encoded-Profile"] as? Data)?.isEmpty == false,
              boolean(fields["ProvisionsAllDevices"] ?? false) == false,
              let devices = fields["ProvisionedDevices"] as? [String], !mac.isEmpty,
              devices.contains(where: { $0.caseInsensitiveCompare(mac) == .orderedSame })
        else { throw Failure("需要包含本机 Provisioning UDID 的 Mac App Development 描述文件。") }
        guard let start = fields["CreationDate"] as? Date, let end = fields["ExpirationDate"] as? Date,
              start <= now, now < end else { throw Failure("描述文件已过期或尚未生效。") }
        guard let entitlements = fields["Entitlements"] as? [String: Any], boolean(entitlements[usb]) == true
        else { throw Failure("描述文件未授权 Claim USB Accessory。请为此 App ID 启用后重新生成。") }
        func validID(_ id: String) -> Bool {
            id.range(of: #"\A[A-Z0-9]{10}\z"#, options: .regularExpression) != nil
        }
        guard let team = entitlements[teamID] as? String, validID(team),
              fields["TeamIdentifier"] as? [String] == [team],
              let prefixes = fields["ApplicationIdentifierPrefix"] as? [String], prefixes.count == 1,
              validID(prefixes[0]),
              let app = entitlements[applicationID] as? String, app == prefixes[0] + "." + bundleID
        else { throw Failure("团队或 App ID 不匹配。需要 \(bundleID) 的专用描述文件。") }
        let certificates = fields["DeveloperCertificates"] as? [Data] ?? []
        let matches = identities.intersection(certificates.map(Self.fingerprint))
        guard matches.count == 1, let identity = matches.first
        else { throw Failure("描述文件须匹配本机唯一一个有效的 Apple Development 签名身份。") }
        self.team = team
        self.app = app
        self.identity = identity
    }

    func hostEntitlements(_ base: [String: Any]) throws -> [String: Any] {
        let required = ["com.apple.security.virtualization", "com.apple.security.network.client",
                        "com.apple.security.network.server"]
        guard base.count == required.count, required.allSatisfy({ boolean(base[$0]) == true })
        else { throw Failure("主应用基础权限已变化，停止准备签名。") }
        // The profile is an allowlist. Never import its other entitlements.
        var result = base
        result[usb] = true
        result[teamID] = team
        result[applicationID] = app
        return result
    }

    func checkHost(_ grants: [String: Any]) throws {
        var base = grants
        guard boolean(base.removeValue(forKey: usb)) == true, base.removeValue(forKey: teamID) as? String == team,
              base.removeValue(forKey: applicationID) as? String == app
        else { throw Failure("主应用签名中的权限、团队或 App ID 与描述文件不一致。") }
        _ = try hostEntitlements(base)
    }

    func prepare(_ original: Data, base: [String: Any], in directory: URL) throws {
        let host = try hostEntitlements(base)
        let signer = ["identity": identity, "requirement": requirement]
        let output = directory.deletingLastPathComponent().resolvingSymlinksInPath()
            .appendingPathComponent(directory.lastPathComponent)
        guard !output.pathComponents.contains(where: { $0.lowercased().hasSuffix(".app") }),
              mkdir(output.path, 0o700) == 0 else { throw Failure("请提供应用包外全新的签名暂存目录。") }
        func write(_ data: Data, _ name: String) throws {
            try data.write(to: output.appendingPathComponent(name), options: .withoutOverwriting)
        }
        try write(original, "embedded.provisionprofile")
        try write(PropertyListSerialization.data(fromPropertyList: host, format: .xml, options: 0), "host.entitlements")
        try write(PropertyListSerialization.data(fromPropertyList: signer, format: .xml, options: 0), "signer.plist")
    }
}

// Keep all command output in memory. Never relay names, identifiers or paths.
private func run(_ path: String, _ arguments: [String], readError: Bool = false) throws -> Data {
    let task = Process(), pipe = Pipe()
    task.executableURL = URL(fileURLWithPath: path)
    task.arguments = arguments
    task.standardInput = FileHandle.nullDevice
    task.standardError = readError ? pipe : FileHandle.nullDevice
    task.standardOutput = readError ? FileHandle.nullDevice : pipe
    try task.run()
    let data = pipe.fileHandleForReading.readDataToEndOfFile()
    task.waitUntilExit()
    guard task.terminationStatus == 0 else { throw Failure("本机工具检查失败，请检查文件和 Xcode 安装。") }
    return data
}

private func developmentIdentities() throws -> Set<String> {
    let output = try run("/usr/bin/security", ["find-identity", "-v", "-p", "codesigning"])
    return Set(String(decoding: output, as: UTF8.self).split(separator: "\n").compactMap { line in
        let parts = line.split(separator: " ", maxSplits: 2)
        guard parts.count == 3, parts[2].hasPrefix("\"Apple Development: "),
              parts[1].count == 40, parts[1].allSatisfy(\.isHexDigit) else { return nil }
        return parts[1].uppercased()
    })
}

private func provisioningUDID() throws -> String {
    let data = try run("/usr/sbin/system_profiler", ["SPHardwareDataType", "-xml"])
    guard let report = try PropertyListSerialization.propertyList(from: data, format: nil) as? [[String: Any]],
          let items = report.first?["_items"] as? [[String: Any]],
          let udid = items.first?["provisioning_UDID"] as? String, !udid.isEmpty
    else { throw Failure("无法确认此 Mac 的 Provisioning UDID。") }
    return udid
}

private func readFile(_ path: String) throws -> Data {
    let url = URL(fileURLWithPath: path)
    let info = try url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
    guard info.isRegularFile == true, info.isSymbolicLink == false
    else { throw Failure("需要普通文件，拒绝符号链接。") }
    return try Data(contentsOf: url)
}

private func status(_ app: URL) throws {
    guard FileManager.default.fileExists(atPath: app.appendingPathComponent("Contents/Info.plist").path)
    else { throw Failure("未找到应用。请用 usb-status 指定要检查的 .app 路径。") }
    let identities = try developmentIdentities()
    print("本机有效 Apple Development 身份 \(identities.count) 个。")
    let profile = app.appendingPathComponent("Contents/embedded.provisionprofile")
    let present = FileManager.default.fileExists(atPath: profile.path)
    let details = try run("/usr/bin/codesign", ["-dvv", app.path], readError: true)
    let flags = String(decoding: details, as: UTF8.self).split(separator: "\n").first { $0.hasPrefix("CodeDirectory ") }
    if flags?.contains("adhoc") == true { print("当前应用为本机临时签名。") }
    let data = try run("/usr/bin/codesign", ["-d", "--entitlements", "-", "--xml", app.path])
    let grants = try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] ?? [:]
    let claimed = boolean(grants[usb]) == true
    print("主应用签名中的 Claim USB Accessory \(claimed ? "已声明" : "缺失")，内嵌描述文件\(present ? "存在" : "缺失")。")
    guard claimed && present else { throw Failure("USB 直通不可用。请检查 Mac App Development 描述文件并构建签名版。") }
    guard flags?.contains(" flags=0x10000(runtime) ") == true
    else { throw Failure("需要启用 Hardened Runtime 的开发签名。") }
    let signing = try SigningProfile(decodeProfile(readFile(profile.path)), mac: provisioningUDID(), identities: identities)
    try signing.checkHost(grants)
    let requirement = signing.requirement + " and identifier \"\(bundleID)\" and info[CFBundleIdentifier] = \"\(bundleID)\""
        + " and info[CFBundleExecutable] = \"GrapheneAnchorLab\""
        + " and info[GrapheneAnchorLabBuilder] = \"macOS/lab\" and ! (info[GrapheneAnchorLabCLI] exists)"
    _ = try run("/usr/bin/codesign", ["--verify", "--deep", "--strict", "-R=" + requirement, app.path])
    print("开发签名预检通过。运行时授权及外设连接仍需单独验证。")
}

private func main(_ args: [String]) throws {
    guard #available(macOS 27.0, *) else { throw Failure("USB 直通需要 macOS 27 或更高版本。") }
    #if !canImport(AccessoryAccess)
    throw Failure("请使用包含 AccessoryAccess 的 macOS 27 或更高版本 SDK。")
    #else
    if args.isEmpty || (args.first == "status" && args.count <= 2) {
        let app = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("GrapheneAnchor Lab.app")
        return try status(args.count == 2 ? URL(fileURLWithPath: args[1]) : app)
    }
    guard (args.first == "check" && args.count == 2) || (args.first == "prepare" && args.count == 4)
    else { throw Failure("用法：USBSigning.swift [status [APP] | check PROFILE | prepare PROFILE BASE_PLIST NEW_DIR]") }
    let original = try readFile(args[1])
    let signing = try SigningProfile(decodeProfile(original), mac: provisioningUDID(), identities: developmentIdentities())
    if args.first == "prepare" {
        guard let base = try PropertyListSerialization.propertyList(from: readFile(args[2]), format: nil) as? [String: Any]
        else { throw Failure("主应用基础权限文件无效。") }
        try signing.prepare(original, base: base, in: URL(fileURLWithPath: args[3]))
    }
    print("开发描述文件与本机签名身份匹配。尚未签名或运行应用。")
    #endif
}

#if !USB_SIGNING_TESTS
umask(0o077)
do {
    try main(Array(CommandLine.arguments.dropFirst()))
} catch {
    fflush(stdout)
    fputs(((error as? Failure)?.message ?? "无法读取或写入签名文件，请核对文件和权限。") + "\n", stderr)
    exit(1)
}
#endif

import Foundation

// Synthetic policy inputs only. No real keychain, profile, provisioning UDID or app.
let now = Date(timeIntervalSince1970: 1_700_000_000)
let team = "EXAMPLE123"
let prefix = "PREFIX1234"
let certificate = Data("test certificate".utf8)
let other = Data("other".utf8)
let development = SigningProfile.fingerprint(certificate)
let identities = Set([development, SigningProfile.fingerprint(other)])
let expectedID = prefix + ".local.grapheneanchor.GrapheneAnchorLab"
let grants: [String: Any] = [
    "com.apple.application-identifier": expectedID,
    "com.apple.developer.team-identifier": team,
    "com.apple.developer.accessory-access.usb": true,
    "com.apple.security.get-task-allow": true,
    "com.apple.security.cs.disable-library-validation": true
]
let fields: [String: Any] = [
    "Platform": ["OSX"], "ProvisionedDevices": ["TEST-MAC"], "TeamIdentifier": [team],
    "ApplicationIdentifierPrefix": [prefix], "Entitlements": grants, "DeveloperCertificates": [certificate],
    "CreationDate": now.addingTimeInterval(-10), "ExpirationDate": now.addingTimeInterval(10),
    "DER-Encoded-Profile": Data([1])
]
let base: [String: Any] = [
    "com.apple.security.virtualization": true, "com.apple.security.network.client": true,
    "com.apple.security.network.server": true
]
func candidate(_ changes: [String: Any] = [:]) -> SigningProfile? {
    try? SigningProfile(fields.merging(changes) { _, new in new }, mac: "TEST-MAC", identities: identities, now: now)
}

let signing = candidate()!
precondition(candidate(["ProvisionsAllDevices": false]) != nil)
precondition((try? SigningProfile(fields, mac: "TEST-MAC", identities: [], now: now)) == nil)
let host = try signing.hostEntitlements(base)
precondition(host.count == 6 && signing.identity == development)
precondition(host["com.apple.application-identifier"] as? String == expectedID)
precondition(host["com.apple.developer.team-identifier"] as? String == team)
precondition(host["com.apple.developer.accessory-access.usb"] as? Bool == true)
precondition(host["com.apple.security.get-task-allow"] == nil)
precondition(host["com.apple.security.cs.disable-library-validation"] == nil)
try signing.checkHost(host)
for key in ["com.apple.developer.team-identifier", "com.apple.application-identifier",
            "com.apple.developer.accessory-access.usb", "com.apple.security.get-task-allow"] {
    var bad = host
    bad[key] = "wrong"
    precondition((try? signing.checkHost(bad)) == nil)
}
for change in [
    ["Platform": ["iOS"]], ["ProvisionedDevices": ["OTHER"]], ["ProvisionsAllDevices": true],
    ["ProvisionsAllDevices": 0], ["ProvisionsAllDevices": "false"],
    ["TeamIdentifier": ["WRONG12345"]], ["ApplicationIdentifierPrefix": ["OTHER12345"]],
    ["ExpirationDate": now], ["CreationDate": now.addingTimeInterval(1)], ["DER-Encoded-Profile": Data()],
    ["DeveloperCertificates": [Data()]], ["DeveloperCertificates": [certificate, other]]
] as [[String: Any]] {
    precondition(candidate(change) == nil)
}
for value in [false, 1, "true", [true], NSNull()] as [Any] {
    var bad = grants
    bad["com.apple.developer.accessory-access.usb"] = value
    precondition(candidate(["Entitlements": bad]) == nil)
}
for key in grants.keys where key.hasPrefix("com.apple.developer.") || key == "com.apple.application-identifier" {
    var bad = grants
    bad[key] = nil
    precondition(candidate(["Entitlements": bad]) == nil)
}
for id in [prefix + ".*", prefix + ".local.grapheneanchor.InstallLab", expectedID + ".other"] {
    var bad = grants
    bad["com.apple.application-identifier"] = id
    precondition(candidate(["Entitlements": bad]) == nil)
}
var changed = base
changed["com.apple.security.get-task-allow"] = true
precondition((try? signing.hostEntitlements(changed)) == nil)
changed = base
changed["com.apple.security.virtualization"] = 1
precondition((try? signing.hostEntitlements(changed)) == nil)
precondition((try? signing.hostEntitlements([:])) == nil)
let unsigned = try PropertyListSerialization.data(fromPropertyList: fields, format: .xml, options: 0)
precondition((try? decodeProfile(unsigned)) == nil)

// Exercise staging with a marker in place of the CMS envelope. No executable or signing operation.
let scratch = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
let output = scratch.appendingPathComponent("prepared")
let marker = Data("opaque fixture".utf8)
try signing.prepare(marker, base: base, in: output)
precondition((try? signing.prepare(Data(), base: base, in: output)) == nil)
let saved = try Data(contentsOf: output.appendingPathComponent("embedded.provisionprofile"))
precondition(saved == marker)
let prepared = try readFile(output.appendingPathComponent("host.entitlements").path)
try signing.checkHost(PropertyListSerialization.propertyList(from: prepared, format: nil) as! [String: Any])
let signer = try readFile(output.appendingPathComponent("signer.plist").path)
let selection = try PropertyListSerialization.propertyList(from: signer, format: nil) as! [String: String]
precondition(selection["identity"] == development && selection["requirement"] == signing.requirement)
_ = try run("/usr/bin/csreq", ["-r=" + signing.requirement])
let link = scratch.appendingPathComponent("link")
try FileManager.default.createSymbolicLink(at: link, withDestinationURL: output.appendingPathComponent("signer.plist"))
precondition((try? readFile(link.path)) == nil)
precondition((try? signing.prepare(marker, base: base, in: scratch.appendingPathComponent("fixture.app"))) == nil)
print("Verified offline USB development profile selection and exact host entitlements.")

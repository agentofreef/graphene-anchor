import Combine
import CoreLocation
import CoreWLAN
import Foundation
import Network
import SystemConfiguration

@MainActor
final class PairingNetworkInfo: ObservableObject {
    @Published private(set) var address: String?
    @Published private(set) var mac: String?
    @Published private(set) var wifi: String?
    @Published private(set) var name = "Mac"
    @Published private(set) var canRequestWiFiAccess = false
    @Published private(set) var wireless = false

    private let locationManager = CLLocationManager()
    private var observation: Task<Void, Never>?

    func start() {
        guard observation == nil else { return }
        observation = Task { [weak self] in
            while !Task.isCancelled, self != nil {
                let includeSSID = self?.locationManager.authorizationStatus == .authorized
                let snapshot = await Task.detached(priority: .utility) {
                    PairingSnapshot.read(includeSSID: includeSSID)
                }.value
                guard !Task.isCancelled else { return }
                self?.publish(snapshot)
                try? await Task.sleep(for: .seconds(2))
            }
        }
    }

    func stop() {
        observation?.cancel()
        observation = nil
        publish(PairingSnapshot())
    }

    func requestWiFiAccess() {
        guard observation != nil, locationManager.authorizationStatus == .notDetermined else { return }
        locationManager.requestWhenInUseAuthorization()
    }

    private func publish(_ snapshot: PairingSnapshot) {
        let canRequest = snapshot.wireless && locationManager.authorizationStatus == .notDetermined
        if canRequestWiFiAccess != canRequest { canRequestWiFiAccess = canRequest }
        if wireless != snapshot.wireless { wireless = snapshot.wireless }
        let ssid = locationManager.authorizationStatus == .authorized ? snapshot.wifi : nil
        if name != snapshot.name { name = snapshot.name }
        if mac != snapshot.mac { mac = snapshot.mac }
        if wifi != ssid { wifi = ssid }
        if address != snapshot.address { address = snapshot.address }
    }
}

private struct PairingSnapshot: Sendable {
    var name = "Mac"
    var address: String?
    var mac: String?
    var wifi: String?
    var wireless = false

    static func read(includeSSID: Bool) -> Self {
        var snapshot = Self()
        snapshot.name = displayName(SCDynamicStoreCopyComputerName(nil, nil) as String?) ?? "Mac"
        guard let link = PairingLink.current() else { return snapshot }
        snapshot.wireless = link.wireless
        snapshot.address = link.address
        snapshot.mac = link.address.flatMap(MacInfoCollector.macAddress(for:)) ?? link.hardwareAddress
        if link.wireless && includeSSID {
            let interface = CWWiFiClient.shared().interface(withName: link.device)
            snapshot.wifi = displayName(interface?.ssid())
        }
        return snapshot
    }

    private static func displayName(_ value: String?) -> String? {
        guard let value, !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              value.rangeOfCharacter(from: .controlCharacters.union(.newlines)) == nil else { return nil }
        return value
    }
}

private struct PairingLink {
    let device: String
    let wireless: Bool
    let address: String?
    var hardwareAddress: String?

    static func current() -> Self? {
        guard let interfaces = SCNetworkInterfaceCopyAll() as? [SCNetworkInterface] else { return nil }
        var devices = [String: String]()
        for interface in interfaces {
            guard let device = SCNetworkInterfaceGetBSDName(interface) as String? else { continue }
            devices[device] = SCNetworkInterfaceGetInterfaceType(interface) as String?
        }
        let patterns = [kSCEntNetLink, kSCEntNetIPv4].map { entity in
            SCDynamicStoreKeyCreateNetworkInterfaceEntity(nil, kSCDynamicStoreDomainState, "en[0-9]+" as CFString, entity)
        }
        guard let state = SCDynamicStoreCopyMultiple(nil, nil, patterns as CFArray) as? [String: [String: Any]] else {
            return nil
        }
        guard var selected = select(devices: devices, state: state) else { return nil }
        if let interface = interfaces.first(where: { SCNetworkInterfaceGetBSDName($0) as String? == selected.device }),
           let supplied = SCNetworkInterfaceGetHardwareAddressString(interface) as String? {
            let bytes = supplied.split(separator: ":").compactMap { UInt8($0, radix: 16) }
            if bytes.count == 6, bytes[0] & 1 == 0, !bytes.allSatisfy({ $0 == 0 }),
               bytes != [2, 0, 0, 0, 0, 0] {
                selected.hardwareAddress = bytes.map { String(format: "%02x", $0) }.joined(separator: ":")
            }
        }
        return selected
    }

    static func select(devices: [String: String], state: [String: [String: Any]]) -> Self? {
        var wireless: Self?
        var wired: Self?
        for device in devices.keys.sorted() {
            guard device.wholeMatch(of: #/en[0-9]+/#) != nil else { continue }
            let prefix = "State:/Network/Interface/\(device)"
            guard state["\(prefix)/Link"]?["Active"] as? Bool == true else { continue }
            let addresses = state["\(prefix)/IPv4"]?["Addresses"] as? [String] ?? []
            let address = addresses.first { PhonePin.privateIPv4($0) != nil }
            if devices[device] == kSCNetworkInterfaceTypeIEEE80211 as String {
                wireless = Self(device: device, wireless: true, address: address)
                if address != nil { return wireless }
            } else if devices[device] == kSCNetworkInterfaceTypeEthernet as String, wired == nil, let address {
                wired = Self(device: device, wireless: false, address: address)
            }
        }
        return wired ?? wireless
    }
}

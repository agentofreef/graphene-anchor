import Combine
import Foundation
import Security
import Virtualization
import os
#if canImport(AccessoryAccess)
import AccessoryAccess
import IOKit
import IOKit.usb
#endif

enum WorkspaceUSBEntitlement {
    static var current: Bool {
        guard let task = SecTaskCreateFromSelf(nil) else { return false }
        return granted(SecTaskCopyValueForEntitlement(
            task, "com.apple.developer.accessory-access.usb" as CFString, nil))
    }

    static func granted(_ value: CFTypeRef?) -> Bool {
        guard let value, CFGetTypeID(value) == CFBooleanGetTypeID() else { return false }
        return CFEqual(value, kCFBooleanTrue)
    }
}

protocol WorkspaceUSBSource: Sendable {
    var descriptor: WorkspaceUSBDescriptor { get }
}

struct WorkspaceUSBDescriptor: Equatable, Sendable {
    let registryID: UInt64
    let product: String?
    let device: Data
    let configuration: Data?

    fileprivate enum Kind { case peripheral, filesOnly, unknown }

    fileprivate var name: String {
        // Keep the Android approval fields unambiguous even with untrusted string descriptors.
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-_+.()"))
        let words = (product ?? "").unicodeScalars.split { !allowed.contains($0) }
        let clean = words.map(String.init).joined(separator: " ")
        return String(clean.unicodeScalars.prefix(28)).trimmingCharacters(in: .whitespaces)
    }

    fileprivate var identifiers: String {
        guard device.count == 18 else { return "VID ???? PID ????" }
        let bytes = Array(device)
        return String(format: "VID %04X PID %04X", Self.word(bytes, 8), Self.word(bytes, 10))
    }

    private static func word(_ bytes: [UInt8], _ offset: Int) -> Int {
        Int(bytes[offset]) | Int(bytes[offset + 1]) << 8
    }

    // USBSpec.h class codes. PTP/MTP imaging and mass storage require batch
    // approval. Vendor-defined, reserved and hub functions are ambiguous.
    private static func function(_ code: UInt8) -> Kind {
        switch code {
        case 6, 8: return .filesOnly
        case 1, 2, 3, 5, 7, 10, 11, 13, 14, 15, 16, 17, 0xe0: return .peripheral
        default: return .unknown
        }
    }

    fileprivate var kind: Kind {
        guard device.count == 18 else { return .unknown }
        let d = Array(device)
        guard d[0] == 18, d[1] == 1 else { return .unknown }
        if Self.function(d[4]) == .filesOnly { return .filesOnly }
        // AAUSBAccessory only exposes the selected configuration. A guest
        // could select another one if the device advertised more than one.
        let usesAssociations = d[4] == 0xef && d[5] == 2 && d[6] == 1
        guard registryID != 0, [8, 9, 16, 32, 64].contains(d[7]),
              (1..<0xffff).contains(Self.word(d, 8)),
              (1..<0xffff).contains(Self.word(d, 10)), d[17] == 1,
              d[4] == 0 || usesAssociations || Self.function(d[4]) == .peripheral,
              let configuration, (9...65535).contains(configuration.count) else { return .unknown }
        let bytes = Array(configuration)
        guard bytes[0] == 9, bytes[1] == 2, Self.word(bytes, 2) == bytes.count,
              bytes[4] > 0, bytes[5] != 0, bytes[7] & 0x9f == 0x80 else { return .unknown }

        // Walk every interface, alternate setting and interface association
        // using the packed layouts in AppleUSBDefinitions.h (USB 2.0 §9.6).
        var offset = 9
        var defaults = Set<UInt8>()
        var settings = Set<Int>()
        var endpoints = Set<UInt8>()
        var associated = Set<UInt8>()
        var remaining = 0
        while offset < bytes.count {
            let length = Int(bytes[offset])
            guard length >= 2, length <= bytes.count - offset else { return .unknown }
            switch bytes[offset + 1] {
            case 4: // Interface
                guard length == 9, remaining == 0 else { return .unknown }
                let number = bytes[offset + 2], alternate = bytes[offset + 3]
                let kind = Self.function(bytes[offset + 5])
                guard kind == .peripheral else { return kind }
                guard number < bytes[4],
                      settings.insert(Self.word(bytes, offset + 2)).inserted else { return .unknown }
                if alternate == 0 { defaults.insert(number) }
                guard defaults.contains(number) else { return .unknown }
                remaining = Int(bytes[offset + 4])
                endpoints.removeAll(keepingCapacity: true)
            case 5: // Endpoint (audio endpoints can have two extra bytes)
                guard length == 7 || length == 9, remaining > 0 else { return .unknown }
                let address = bytes[offset + 2]
                guard address & 0x70 == 0, address & 0x0f != 0,
                      endpoints.insert(address).inserted else { return .unknown }
                remaining -= 1
            case 11: // Interface association
                guard length == 8, remaining == 0 else { return .unknown }
                let kind = Self.function(bytes[offset + 4])
                guard kind == .peripheral else { return kind }
                let first = bytes[offset + 2], count = bytes[offset + 3]
                guard count > 0, Int(first) + Int(count) <= Int(bytes[4]) else { return .unknown }
                for number in first..<(first + count) {
                    guard !defaults.contains(number), associated.insert(number).inserted else { return .unknown }
                }
            case 0x21, 0x24, 0x25: // Class-specific
                guard !defaults.isEmpty, length >= 3 else { return .unknown }
            case 0x30, 0x31: // SuperSpeed endpoint companions
                guard !endpoints.isEmpty, length == (bytes[offset + 1] == 0x30 ? 6 : 8) else { return .unknown }
            default:
                return .unknown
            }
            offset += length
        }
        guard remaining == 0, defaults.count == Int(bytes[4]),
              !usesAssociations || !associated.isEmpty else { return .unknown }
        return .peripheral
    }
}

final class WorkspaceUSBChoice: Identifiable, @unchecked Sendable {
    let id = UUID()
    let title: String
    let approvalLabel: String
    fileprivate let source: any WorkspaceUSBSource
    fileprivate let identity: WorkspaceUSBDescriptor
    private let peripheral: Bool
    private let changed: @MainActor @Sendable () -> Void

    // Listener callbacks, stop() and the VM queue can invalidate the same
    // instance. A disconnected instance can never become live again.
    private let lock = NSLock()
    private var live = true
    private var removal: (DispatchQueue, DispatchWorkItem)?
    var connected: Bool { lock.withLock { live } }
    var eligible: Bool { peripheral && connected }

    init(_ source: any WorkspaceUSBSource, changed: @escaping @MainActor @Sendable () -> Void = {}) {
        self.source = source
        self.changed = changed
        identity = source.descriptor
        let name = identity.name
        let kind = identity.kind
        peripheral = kind == .peripheral && name.rangeOfCharacter(from: .alphanumerics) != nil
        let product = name.isEmpty ? "未知设备" : name
        let summary = "USB \(product) · \(identity.identifiers)"
        approvalLabel = "\(summary) · 实例 \(id.uuidString)"
        if peripheral {
            title = "\(summary) · \(id.uuidString.prefix(8))"
        } else if kind == .filesOnly {
            title = "\(summary) · 存储或影像设备，请通过文件入口逐批授权"
        } else {
            title = "\(summary) · 无法确认非存储设备，禁止直通"
        }
    }

    fileprivate func verify() -> Bool {
        guard eligible else { return false }
        guard source.descriptor == identity else {
            invalidate()
            return false
        }
        return connected
    }

    fileprivate func bind(on queue: DispatchQueue, removal work: DispatchWorkItem) -> Bool {
        lock.withLock {
            guard live, peripheral, removal == nil else { return false }
            removal = (queue, work)
            return true
        }
    }

    fileprivate func unbind() {
        lock.withLock { removal = nil }
    }

    fileprivate func invalidate() {
        lock.lock()
        guard live else { lock.unlock(); return }
        live = false
        let pending = removal
        removal = nil
        lock.unlock()
        if let (queue, work) = pending { queue.async(execute: work) }
        DispatchQueue.main.async(execute: changed)
    }
}

// One inventory per registration. A live event wins over a late initial snapshot.
final class WorkspaceUSBInventory: Sendable {
    private struct State {
        var registered = false
        var stopped = false
        var touched = Set<UInt64>()
        var devices: [UInt64: WorkspaceUSBChoice] = [:]
    }

    private let state = OSAllocatedUnfairLock(initialState: State())
    private let changed: @MainActor @Sendable () -> Void

    init(changed: @escaping @MainActor @Sendable () -> Void) {
        self.changed = changed
    }

    var choices: [WorkspaceUSBChoice] {
        state.withLock { $0.registered ? Array($0.devices.values) : [] }
            .filter(\.connected).sorted { $0.title < $1.title }
    }

    func registered(_ initial: [any WorkspaceUSBSource]) -> Bool {
        guard !state.withLock({ $0.stopped }) else { return false }
        let choices = initial.map { WorkspaceUSBChoice($0, changed: changed) }
        let active = state.withLock { state in
            guard !state.stopped else { return false }
            for choice in choices where !state.touched.contains(choice.identity.registryID) {
                state.devices[choice.identity.registryID] = choice
            }
            state.touched.removeAll()
            state.registered = true
            return true
        }
        if active { DispatchQueue.main.async(execute: changed) }
        return active
    }

    func connect(_ source: any WorkspaceUSBSource) {
        guard !state.withLock({ $0.stopped }) else { return }
        let choice = WorkspaceUSBChoice(source, changed: changed)
        update(choice.identity.registryID, to: choice)
    }

    func disconnect(_ registryID: UInt64) {
        update(registryID, to: nil)
    }

    private func update(_ registryID: UInt64, to choice: WorkspaceUSBChoice?) {
        state.withLock { state in
            guard !state.stopped else { return }
            if !state.registered { state.touched.insert(registryID) }
            state.devices[registryID]?.invalidate()
            state.devices[registryID] = choice
            if state.registered { DispatchQueue.main.async(execute: changed) }
        }
    }

    // Return true only when the caller owns an installed listener. If registration
    // finishes after stop, its completion is responsible for unregistering it.
    func stop() -> Bool {
        state.withLock { state in
            guard !state.stopped else { return false }
            state.stopped = true
            for choice in state.devices.values { choice.invalidate() }
            state.devices.removeAll()
            return state.registered
        }
    }
}

@MainActor final class WorkspaceUSB: ObservableObject {
    @Published private(set) var choices: [WorkspaceUSBChoice] = []
    @Published private(set) var issue: String?
    var disconnected: ((UUID) -> Void)?
    private var inventory: WorkspaceUSBInventory?
    private var unregister: (@Sendable () -> Void)?

    func start() {
        guard inventory == nil else { return }
        guard #available(macOS 27.0, *) else {
            issue = "USB 直通不可用。请升级到 macOS 27 或更高版本。"
            return
        }
        #if canImport(AccessoryAccess)
        guard WorkspaceUSBEntitlement.current else {
            issue = "USB 直通不可用。当前签名缺少 Claim USB Accessory。请用含此权限的描述文件构建签名版。"
            return
        }
        issue = nil
        let inventory = WorkspaceUSBInventory { [weak self] in self?.refresh() }
        self.inventory = inventory
        let listener = USBListener(inventory)
        unregister = { listener.unregister() }
        listener.register { [weak self] in
            guard let self, self.inventory === inventory else { return }
            self.stop()
            self.issue = "USB 直通不可用。macOS 未能启动外设监听。请重开应用，若仍失败请核对签名和描述文件。"
        }
        #else
        issue = "USB 直通不可用。请用 macOS 27 或更高版本的 SDK 重新构建。"
        #endif
    }

    func stop() {
        if inventory?.stop() == true { unregister?() }
        inventory = nil
        unregister = nil
        issue = nil
        refresh()
    }

    deinit {
        if inventory?.stop() == true { unregister?() }
    }

    private func refresh() {
        // Compare published snapshots. A disconnect may race the main queue's read.
        let next = inventory?.choices ?? []
        let ids = next.map(\.id)
        guard ids != choices.map(\.id) else { return }
        let removed = Set(choices.map(\.id)).subtracting(ids)
        choices = next
        for id in removed { disconnected?(id) }
    }
}

#if canImport(AccessoryAccess)
@available(macOS 27.0, *)
private struct USBAccessorySource: WorkspaceUSBSource {
    let accessory: AAUSBAccessory

    var descriptor: WorkspaceUSBDescriptor {
        let id = accessory.registryID
        return WorkspaceUSBDescriptor(registryID: id, product: productName(id),
                                      device: accessory.deviceDescriptorData,
                                      configuration: accessory.configurationDescriptorData)
    }

    // Only read the product string of the exact service reported by AccessoryAccess.
    // Never open, claim or enumerate devices through IOKit.
    private func productName(_ id: UInt64) -> String? {
        guard id != 0, let match = IORegistryEntryIDMatching(id) else { return nil }
        let service = IOServiceGetMatchingService(kIOMainPortDefault, match)
        guard service != IO_OBJECT_NULL else { return nil }
        defer { IOObjectRelease(service) }
        return IORegistryEntryCreateCFProperty(service, kUSBProductString as CFString, nil, 0)?
            .takeRetainedValue() as? String
    }
}

@available(macOS 27.0, *)
private final class USBListener: NSObject, AAUSBAccessoryListener {
    let inventory: WorkspaceUSBInventory

    init(_ inventory: WorkspaceUSBInventory) {
        self.inventory = inventory
    }

    func register(failed: @escaping @MainActor @Sendable () -> Void) {
        AAUSBAccessoryManager.shared.registerListener(self, matchingCriteria: []) { [self] initial, error in
            if error != nil {
                DispatchQueue.main.async(execute: failed)
            } else if !inventory.registered(initial.map(USBAccessorySource.init)) {
                unregister()
            }
        }
    }

    func unregister() {
        AAUSBAccessoryManager.shared.unregisterListener(self) {}
    }

    func usbAccessoryDidConnect(_ accessory: AAUSBAccessory) {
        inventory.connect(USBAccessorySource(accessory: accessory))
    }

    func usbAccessoryDidDisconnect(_ accessory: AAUSBAccessory) {
        inventory.disconnect(accessory.registryID)
    }
}
#endif

// All link operations, including callbacks, run on the machine's serial queue.
protocol WorkspaceUSBLink: AnyObject {
    var attached: Bool { get }
    func attach(_ completion: @escaping (Bool) -> Void)
    func detach(_ completion: @escaping () -> Void)
}

final class WorkspaceUSBPort {
    private final class Connection {
        enum Phase { case attaching, attached, detaching }
        let choice: WorkspaceUSBChoice
        let link: any WorkspaceUSBLink
        let queue: DispatchQueue
        var phase = Phase.attaching
        var waiters: [(Bool) -> Void] = []

        init(_ choice: WorkspaceUSBChoice, _ link: any WorkspaceUSBLink, _ queue: DispatchQueue) {
            self.choice = choice
            self.link = link
            self.queue = queue
        }
    }

    private var current: Connection?
    private var queue: DispatchQueue?

    // The caller owns this serial queue. When omitted, bind to the first VM's queue.
    init(queue: DispatchQueue? = nil) {
        self.queue = queue
    }

    var busy: Bool {
        if let queue { dispatchPrecondition(condition: .onQueue(queue)) }
        return current != nil
    }

    func attach(_ choice: WorkspaceUSBChoice, to machine: VZVirtualMachine,
                allowed: @escaping () -> Bool, completion: @escaping (Bool) -> Void) {
        #if canImport(AccessoryAccess)
        if #available(macOS 27.0, *) {
            dispatchPrecondition(condition: .onQueue(machine.queue))
            if queue == nil { queue = machine.queue }
            guard !busy, WorkspaceUSBEntitlement.current, choice.verify(),
                  let link = USBPassthrough(choice, machine) else { return completion(false) }
            attach(choice, using: link, allowed: allowed, completion: completion)
            return
        }
        #endif
        completion(false)
    }

    func attach(_ choice: WorkspaceUSBChoice, using link: any WorkspaceUSBLink,
                allowed: @escaping () -> Bool, completion: @escaping (Bool) -> Void) {
        guard let queue, !busy, choice.eligible else { return completion(false) }
        let connection = Connection(choice, link, queue)
        let removed = DispatchWorkItem { [weak self, weak connection] in
            guard let self, let connection, self.current === connection else { return }
            self.detach { _ in }
        }
        guard choice.bind(on: queue, removal: removed) else { return completion(false) }
        current = connection
        guard allowed(), choice.verify(), connection.waiters.isEmpty else {
            finish(connection)
            return completion(false)
        }
        link.attach { [self] success in
            guard current === connection, connection.phase == .attaching else { return }
            let approved = allowed()
            connection.phase = .attached
            if success && link.attached && approved && choice.verify() && connection.waiters.isEmpty {
                completion(true)
            } else {
                // A late success belongs to this instance only. Keep the port
                // busy until VZ confirms that the guest no longer has it.
                detach { _ in completion(false) }
            }
        }
    }

    func detach(completion: @escaping (Bool) -> Void) {
        if let queue { dispatchPrecondition(condition: .onQueue(queue)) }
        guard let connection = current else { return completion(true) }
        connection.waiters.append(completion)
        // A pending attach must settle before detach can mean "no guest access".
        guard connection.phase == .attached else { return }
        guard connection.link.attached else { return finish(connection) }
        connection.phase = .detaching
        connection.link.detach { [self] in
            guard current === connection, connection.phase == .detaching else { return }
            finish(connection)
        }
    }

    private func finish(_ connection: Connection) {
        let detached = !connection.link.attached
        if detached {
            connection.choice.unbind()
            current = nil
        } else {
            // Never free the slot on a failed detach. Report failure to the
            // VM owner immediately and keep trying while it owns this port.
            connection.phase = .attached
            let retry = DispatchWorkItem { [weak self, weak connection] in
                guard let self, let connection, self.current === connection else { return }
                self.detach { _ in }
            }
            connection.queue.asyncAfter(deadline: .now() + .seconds(1), execute: retry)
        }
        let waiters = connection.waiters
        connection.waiters.removeAll()
        for waiter in waiters { waiter(detached) }
    }
}

#if canImport(AccessoryAccess)
@available(macOS 27.0, *)
private final class USBPassthrough: NSObject, WorkspaceUSBLink, VZUSBController.Delegate {
    private let choice: WorkspaceUSBChoice
    private let controller: VZUSBController
    private let device: VZUSBPassthroughDevice

    init?(_ choice: WorkspaceUSBChoice, _ machine: VZVirtualMachine) {
        guard let source = choice.source as? USBAccessorySource, machine.state == .running,
              let controller = machine.usbControllers.first,
              let device = try? VZUSBPassthroughDevice(
                configuration: VZUSBPassthroughDeviceConfiguration(device: source.accessory)) else { return nil }
        self.choice = choice
        self.controller = controller
        self.device = device
    }

    private var listed: Bool { controller.usbDevices.contains { $0 === device } }
    var attached: Bool { device.usbController != nil || listed }

    func attach(_ completion: @escaping (Bool) -> Void) {
        if controller.delegate == nil { controller.delegate = self }
        controller.attach(device: device) { [self] error in
            completion(error == nil && device.usbController === controller && listed)
        }
    }

    func detach(_ completion: @escaping () -> Void) {
        controller.detach(device: device) { _ in completion() }
    }

    func usbController(_ controller: VZUSBController, usbPassthroughDeviceDidDisconnect device: VZUSBPassthroughDevice) {
        guard self.controller === controller, self.device === device else { return }
        choice.invalidate()
    }
}
#endif

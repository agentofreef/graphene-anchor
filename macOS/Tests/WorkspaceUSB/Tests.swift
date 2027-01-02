import Foundation
import os

private let device: [UInt8] = [18, 1, 0, 2, 0, 0, 0, 64, 0x34, 0x12, 0xcd, 0xab, 0, 1, 1, 2, 0, 1]
private let hid: [UInt8] = [9, 4, 0, 0, 1, 3, 1, 1, 0, 9, 0x21, 0x11, 1, 0, 1, 0x22, 32, 0,
                            7, 5, 0x81, 3, 8, 0, 10]
private let disk: [UInt8] = [9, 4, 0, 0, 2, 8, 6, 0x50, 0, 7, 5, 0x82, 2, 64, 0, 0, 7, 5, 2, 2, 64, 0, 0]
private let ptp: [UInt8] = [9, 4, 0, 0, 2, 6, 1, 1, 0, 7, 5, 0x82, 2, 64, 0, 0, 7, 5, 2, 2, 64, 0, 0]

private func replacing(_ bytes: [UInt8], _ index: Int, _ value: UInt8) -> [UInt8] {
    var result = bytes
    result[index] = value
    return result
}

private func configuration(_ body: [UInt8], interfaces: UInt8 = 1) -> [UInt8] {
    let size = body.count + 9
    return [9, 2, UInt8(truncatingIfNeeded: size), UInt8(size >> 8), interfaces, 1, 0, 0x80, 50] + body
}

private final class Source: WorkspaceUSBSource {
    let value: OSAllocatedUnfairLock<WorkspaceUSBDescriptor>
    var descriptor: WorkspaceUSBDescriptor { value.withLock { $0 } }

    init(_ data: [UInt8] = device, _ config: [UInt8]? = configuration(hid),
         product: String? = "键盘", registryID: UInt64 = 42) {
        value = OSAllocatedUnfairLock(initialState: WorkspaceUSBDescriptor(
            registryID: registryID, product: product, device: Data(data), configuration: config.map { Data($0) }))
    }
}

// No VZ machine, controller, accessory or USB service is created by the test double.
private final class Link: WorkspaceUSBLink {
    var attached = false
    var attaching: ((Bool) -> Void)?
    var detaching: (() -> Void)?
    var detachCount = 0

    func attach(_ completion: @escaping (Bool) -> Void) {
        precondition(attaching == nil)
        attaching = completion
    }

    func detach(_ completion: @escaping () -> Void) {
        precondition(detaching == nil && attached)
        detachCount += 1
        detaching = completion
    }

    func finishAttach(_ success: Bool = true) {
        attached = success
        let callback = attaching!
        attaching = nil
        callback(success)
    }

    func finishDetach(_ success: Bool = true) {
        attached = !success
        let callback = detaching!
        detaching = nil
        callback()
    }
}

@main private struct WorkspaceUSBTests {
    @MainActor static func main() {
        precondition(!WorkspaceUSBEntitlement.current)
        precondition(!WorkspaceUSBEntitlement.granted(nil))
        precondition(!WorkspaceUSBEntitlement.granted(kCFBooleanFalse))
        precondition(!WorkspaceUSBEntitlement.granted(NSNumber(value: 1)))
        precondition(!WorkspaceUSBEntitlement.granted("true" as CFString))
        precondition(WorkspaceUSBEntitlement.granted(kCFBooleanTrue))
        let browser = WorkspaceUSB()
        precondition(browser.choices.isEmpty && browser.issue == nil)
        browser.start()
        precondition(browser.issue?.contains("USB 直通不可用") == true && browser.choices.isEmpty)
        if #available(macOS 27.0, *) {
            #if canImport(AccessoryAccess)
            precondition(browser.issue?.contains("Claim USB Accessory") == true)
            precondition(browser.issue?.contains("描述文件") == true)
            #else
            precondition(browser.issue?.contains("SDK") == true)
            #endif
        } else {
            precondition(browser.issue?.contains("macOS 27") == true)
        }
        let denial = browser.issue
        browser.start()
        precondition(browser.issue == denial && browser.choices.isEmpty)
        browser.stop()
        precondition(browser.issue == nil && browser.choices.isEmpty)
        descriptors()
        inventory()
        let queue = DispatchQueue(label: "lab.test.usb")
        queue.sync { port(queue) }
        hotplug(queue)
        print("Verified USB entitlement denial, descriptors, instance changes and VM queue races offline.")
    }

    static func descriptors() {
        let name = "键/盘·:\\\n\u{0}\u{7f}\u{202e}\u{2028}" + String(repeating: "测", count: 220)
        let choice = WorkspaceUSBChoice(Source(product: name))
        let label = choice.approvalLabel
        precondition(choice.eligible && choice.connected && label.contains("键"))
        let parts = label.components(separatedBy: " · ")
        precondition(label.hasPrefix("USB ") && label.split(separator: "·").count == 3)
        precondition(parts.count == 3 && parts[0].count > 4 && parts[1] == "VID 1234 PID ABCD")
        precondition(parts[2] == "实例 \(choice.id.uuidString)")
        let invalid = CharacterSet(charactersIn: "/:\\").union(.newlines).union(.controlCharacters)
        precondition(label.utf8.count <= 200 && label.rangeOfCharacter(from: invalid) == nil)
        precondition(choice.title.rangeOfCharacter(from: invalid) == nil)

        let config = configuration(hid)
        let second = replacing(hid, 2, 1)
        let association: [UInt8] = [8, 11, 0, 2, 3, 0, 0, 0]
        let composite = association + hid + replacing(second, 20, 0x82)
        var iadDevice = device
        iadDevice[4...6] = [0xef, 2, 1]
        precondition(WorkspaceUSBChoice(Source(iadDevice, configuration(composite, interfaces: 2))).eligible)
        precondition(WorkspaceUSBChoice(Source(device, configuration(composite, interfaces: 2))).eligible)
        precondition(WorkspaceUSBChoice(Source(device, configuration(hid + replacing(hid, 3, 1)))).eligible)
        for source in [
            Source(replacing(device, 4, 6)), Source(device, configuration(ptp), product: "MTP"),
            Source(device, configuration(hid + replacing(ptp, 2, 1), interfaces: 2)),
            Source(device, configuration(hid + replacing(ptp, 3, 1))),
            Source(device, configuration(replacing(composite, 4, 6), interfaces: 2))
        ] {
            let item = WorkspaceUSBChoice(source)
            precondition(!item.eligible && item.title.contains("逐批授权"))
        }
        for source in [
            Source(replacing(device, 4, 8)), Source(device, configuration(disk)),
            Source(device, configuration(hid + replacing(disk, 2, 1), interfaces: 2)),
            Source(device, configuration(hid + replacing(disk, 3, 1))),
            Source(device, configuration(replacing(composite, 4, 8), interfaces: 2)),
            Source(replacing(device, 17, 2)), Source(replacing(device, 17, 0)),
            Source(replacing(device, 1, 2)), Source(replacing(device, 0, 17)),
            Source(replacing(device, 7, 0)), Source(replacing(device, 4, 0xff)), Source(iadDevice),
            Source(device, replacing(config, 7, 0)), Source(device, configuration(hid + [3, 0x30, 0])),
            Source(device, configuration(replacing(hid, 5, 0))), Source(device, configuration(replacing(hid, 20, 0))),
            Source(product: nil), Source(product: "/\n:"), Source(registryID: 0),
            Source(device, nil), Source(device, configuration([])), Source(device, config + disk),
            Source(device, replacing(config, 2, 9)), Source(device, replacing(config, 4, 2)),
            Source(device, replacing(config, 5, 0)), Source(device, configuration(hid + [0, 4])),
            Source(device, configuration(hid + [1, 4])), Source(device, configuration(hid + [9, 4, 0])),
            Source(device, configuration(replacing(hid, 2, 1))), Source(device, configuration(replacing(hid, 3, 1))),
            Source(device, configuration(replacing(hid, 4, 2))), Source(device, configuration(replacing(hid, 5, 0xff))),
            Source(device, configuration(hid + hid)), Source(device, configuration(hid + [2, 2]))
        ] {
            precondition(!WorkspaceUSBChoice(source).eligible, "\(source.descriptor)")
        }
        for end in device.indices {
            precondition(!WorkspaceUSBChoice(Source(Array(device.prefix(end)))).eligible)
        }
        for end in config.indices {
            precondition(!WorkspaceUSBChoice(Source(device, Array(config.prefix(end)))).eligible)
        }
    }

    static func inventory() {
        let inventory = WorkspaceUSBInventory {}
        inventory.disconnect(42)
        inventory.connect(Source(product: "new", registryID: 43))
        precondition(inventory.choices.isEmpty)
        precondition(inventory.registered([Source(), Source(product: "old", registryID: 43)]))
        precondition(inventory.choices.count == 1 && inventory.choices[0].title.contains("new"))
        inventory.disconnect(43)
        inventory.connect(Source())
        let first = inventory.choices[0]
        inventory.connect(Source())
        let next = inventory.choices[0]
        precondition(!first.connected && !first.eligible && first.id != next.id)
        precondition(first.approvalLabel != next.approvalLabel && next.connected)
        precondition(inventory.stop() && !next.connected && inventory.choices.isEmpty)
        inventory.connect(Source())
        precondition(inventory.choices.isEmpty && !inventory.stop())
        let cancelled = WorkspaceUSBInventory {}
        precondition(!cancelled.stop() && !cancelled.registered([Source()]))
        precondition(cancelled.choices.isEmpty)
    }

    static func port(_ queue: DispatchQueue) {
        let port = WorkspaceUSBPort(queue: queue)
        var results: [Bool] = []
        var checks = 0
        var approved = true
        func allowed() -> Bool {
            dispatchPrecondition(condition: .onQueue(queue))
            checks += 1
            return approved
        }
        func record(_ success: Bool) {
            dispatchPrecondition(condition: .onQueue(queue))
            results.append(success)
        }
        func start(_ choice: WorkspaceUSBChoice, _ link: Link) {
            port.attach(choice, using: link, allowed: allowed, completion: record)
        }

        let choice = WorkspaceUSBChoice(Source())
        let rejected = Link()
        start(WorkspaceUSBChoice(Source(device, configuration(disk))), rejected)
        start(WorkspaceUSBChoice(Source(device, configuration(ptp))), rejected)
        approved = false
        start(choice, rejected)
        precondition(!port.busy && rejected.attaching == nil && results == [false, false, false])

        checks = 0
        approved = true
        results = []
        let first = Link()
        start(choice, first)
        precondition(port.busy && checks == 1)
        start(choice, rejected)
        precondition(rejected.attaching == nil && results == [false])
        first.finishAttach()
        precondition(checks == 2 && port.busy && results == [false, true])
        port.detach(completion: record)
        port.detach(completion: record)
        precondition(port.busy && first.detachCount == 1)
        first.finishDetach()
        precondition(!port.busy && results == [false, true, true, true])

        results = []
        let late = Link()
        start(choice, late)
        port.detach(completion: record)
        precondition(port.busy && results.isEmpty)
        late.finishAttach()
        precondition(port.busy && late.detachCount == 1)
        late.finishDetach()
        precondition(!port.busy && results.filter { $0 }.count == 1 && results.count == 2)

        results = []
        let revoked = Link()
        start(choice, revoked)
        approved = false
        revoked.finishAttach()
        precondition(port.busy && revoked.detachCount == 1)
        revoked.finishDetach(false)
        precondition(port.busy && results == [false])
        port.detach(completion: record)
        revoked.finishDetach()
        precondition(!port.busy && results == [false, true])

        approved = true
        results = []
        let stale = Source()
        let swapped = WorkspaceUSBChoice(stale)
        stale.value.withLock { $0 = Source(device, configuration(disk)).descriptor }
        start(swapped, rejected)
        precondition(!swapped.connected && rejected.attaching == nil && !port.busy && results == [false])

        results = []
        let failed = Link()
        start(choice, failed)
        port.detach(completion: record)
        failed.finishAttach(false)
        precondition(!port.busy && failed.detachCount == 0 && results.count == 2 && results.contains(false))

        results = []
        let source = Source()
        let replaced = WorkspaceUSBChoice(source)
        let changed = Link()
        start(replaced, changed)
        source.value.withLock { $0 = Source(registryID: 43).descriptor }
        changed.finishAttach()
        changed.finishDetach()
        precondition(!port.busy && !replaced.connected && results == [false])

        results = []
        let inventory = WorkspaceUSBInventory {}
        precondition(inventory.registered([Source()]))
        let unplugged = Link()
        start(inventory.choices[0], unplugged)
        inventory.disconnect(42)
        unplugged.finishAttach()
        unplugged.finishDetach()
        precondition(!port.busy && results == [false])
    }

    // Each sync drains the previous notification on the serial VM queue.
    // No main-queue callback, polling or sleep is needed to trigger cleanup.
    static func hotplug(_ queue: DispatchQueue) {
        let inventory = WorkspaceUSBInventory {}
        precondition(inventory.registered([Source()]))
        let port = WorkspaceUSBPort(queue: queue)
        let first = Link(), second = Link()
        let old = inventory.choices[0]
        queue.sync {
            port.attach(old, using: first, allowed: { true }) { precondition($0) }
            first.finishAttach()
            precondition(port.busy)
        }
        inventory.connect(Source())
        let replacement = inventory.choices[0]
        precondition(!old.connected && old.id != replacement.id)
        queue.sync {
            precondition(port.busy && first.detachCount == 1)
            first.finishDetach()
            precondition(!port.busy)
            port.attach(old, using: second, allowed: { true }) { precondition(!$0) }
            port.attach(replacement, using: second, allowed: { false }) { precondition(!$0) }
            precondition(second.attaching == nil)
            port.attach(replacement, using: second, allowed: { true }) { precondition($0) }
            second.finishAttach()
            second.attached = false // VZ removed the device before the listener fired.
        }
        precondition(inventory.stop())
        queue.sync {
            precondition(!port.busy && second.detachCount == 0 && !replacement.connected)
        }
    }
}

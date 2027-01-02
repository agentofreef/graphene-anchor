import AppKit
import IOKit

@MainActor private final class GuestView: NSView {
    override var acceptsFirstResponder: Bool { true }
    var events = [NSEvent]()
    override func flagsChanged(with event: NSEvent) { events.append(event) }
    override func keyDown(with event: NSEvent) { events.append(event) }
    override func keyUp(with event: NSEvent) { events.append(event) }
}

@main @MainActor struct InputTests {
    static func main() {
        let app = NSApplication.shared
        app.setActivationPolicy(.prohibited)
        let guest = GuestView(frame: NSRect(x: 0, y: 0, width: 200, height: 200))
        precondition(!GuestSpaceInput.send(.next, to: guest))
        let window = NSWindow(contentRect: guest.bounds, styleMask: .titled, backing: .buffered, defer: false)
        window.isRestorable = false
        window.contentView = guest
        precondition(window.makeFirstResponder(guest))
        for (direction, arrow) in [(GuestSpaceDirection.previous, UInt16(123)), (.next, UInt16(124)), (.overview, UInt16(126))] {
            precondition(GuestSpaceInput.send(direction, to: guest))
            precondition(guest.events.map(\.type) == [.flagsChanged, .keyDown, .keyUp, .flagsChanged])
            precondition(guest.events.map(\.keyCode) == [59, arrow, arrow, 59])
            precondition(guest.events.allSatisfy { $0.windowNumber == window.windowNumber })
            for event in guest.events.prefix(3) {
                precondition(event.modifierFlags.contains(.control))
                precondition(event.modifierFlags.rawValue & UInt(NX_DEVICELCTLKEYMASK) != 0)
            }
            precondition(guest.events.last!.modifierFlags.isEmpty)
            guest.events.removeAll()
        }
        let right: NSEvent.ModifierFlags = [.control, .init(rawValue: UInt(NX_DEVICERCTLKEYMASK))]
        precondition(GuestSpaceInput.send(.previous, to: guest, modifiers: right))
        precondition(guest.events.map(\.type) == [.keyDown, .keyUp])
        precondition(guest.events.allSatisfy { $0.modifierFlags.contains(right) })
        guest.events.removeAll()
        for other in [NSEvent.ModifierFlags.command, .function, .option, .shift, [.control, .shift]] {
            precondition(!GuestSpaceInput.send(.next, to: guest, modifiers: other))
        }
        guest.isHidden = true
        precondition(!GuestSpaceInput.send(.next, to: guest))
        guest.isHidden = false
        window.makeFirstResponder(nil)
        precondition(!GuestSpaceInput.send(.next, to: guest))
        precondition(guest.events.isEmpty)
        print("Guest-only arrow and Control events, modifier preservation and focus guards passed.")
    }
}

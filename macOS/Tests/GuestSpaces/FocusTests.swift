import AppKit
import IOKit

@MainActor private final class TestDisplay: NSView {
    override var acceptsFirstResponder: Bool { true }
    var received: [NSEvent.EventType] = []
    var released = [UInt16]()
    override func flagsChanged(with event: NSEvent) {
        received.append(event.type)
        if event.modifierFlags.isEmpty { released.append(event.keyCode) }
    }
    override func keyDown(with event: NSEvent) { received.append(event.type) }
    override func keyUp(with event: NSEvent) { received.append(event.type) }
}

@main @MainActor struct FocusTests {
    static func main() {
        let app = NSApplication.shared
        app.setActivationPolicy(.prohibited)
        let display = TestDisplay(frame: NSRect(x: 0, y: 0, width: 100, height: 100))
        let window = NSWindow(contentRect: display.bounds, styleMask: .titled, backing: .buffered, defer: false)
        window.isRestorable = false
        window.contentView = display
        let command: NSEvent.ModifierFlags = [.command, .init(rawValue: UInt(NX_DEVICELCMDKEYMASK))]
        let keys = GuestFocusKeys()
        func send(_ type: NSEvent.EventType, _ code: UInt16, _ flags: NSEvent.ModifierFlags, repeated: Bool = false) -> Bool {
            let event = NSEvent.keyEvent(with: type, location: .zero, modifierFlags: flags, timestamp: 1,
                                        windowNumber: window.windowNumber, context: nil, characters: "",
                                        charactersIgnoringModifiers: "", isARepeat: repeated, keyCode: code)!
            return keys.route(event, to: display)
        }
        precondition(window.makeFirstResponder(display))
        precondition(send(.flagsChanged, 55, command))
        precondition(send(.keyDown, 12, command))
        precondition(send(.keyUp, 12, command))
        precondition(send(.flagsChanged, 55, []))
        keys.releaseAll(on: display)
        precondition(display.received == [.flagsChanged, .keyDown, .keyUp, .flagsChanged])

        display.received = []
        precondition(send(.flagsChanged, 55, command))
        precondition(send(.keyDown, 13, command))
        precondition(send(.flagsChanged, 55, [])) // AppKit can omit a command key-up.
        precondition(display.received == [.flagsChanged, .keyDown, .keyUp, .flagsChanged])
        display.received = []
        precondition(send(.flagsChanged, 55, command))
        precondition(send(.keyDown, 48, command))
        keys.releaseAll(on: display)
        keys.releaseAll(on: display)
        precondition(display.received == [.flagsChanged, .keyDown, .keyUp, .flagsChanged])
        display.received = []
        precondition(send(.keyDown, 48, command, repeated: true))
        precondition(display.received.isEmpty)
        display.released = []
        let both = command.union(.init(rawValue: UInt(NX_DEVICERCMDKEYMASK)))
        precondition(send(.flagsChanged, 55, command))
        precondition(send(.flagsChanged, 54, both))
        precondition(send(.flagsChanged, 56, both.union([.shift, .init(rawValue: UInt(NX_DEVICELSHIFTKEYMASK))])))
        keys.releaseAll(on: display)
        precondition(display.released.sorted() == [54, 55, 56])
        display.received = []
        // A second physical press has to start a new shortcut, even if the
        // host never supplied a key-up for the first press.
        precondition(send(.flagsChanged, 55, command))
        precondition(send(.keyDown, 48, command))
        precondition(send(.keyDown, 48, command))
        keys.releaseAll(on: display)
        precondition(send(.keyUp, 48, []))
        precondition(display.received == [.flagsChanged, .keyDown, .keyUp, .keyDown, .keyUp, .flagsChanged])
        display.received = []
        keys.restoreModifiers(command, on: display)
        precondition(send(.keyDown, 13, command))
        precondition(display.received == [.flagsChanged, .keyDown])
        keys.discard()
        keys.releaseAll(on: display)
        precondition(send(.keyUp, 13, []))
        precondition(display.received == [.flagsChanged, .keyDown])
        display.received = []
        // A resumed generic Command without a device-side flag must never type a bare W.
        keys.restoreModifiers(.command, on: display)
        precondition(send(.keyDown, 13, .command))
        precondition(send(.keyUp, 13, .command))
        keys.releaseAll(on: display)
        precondition(display.received.isEmpty)
        // If focus mode begins with a physical key down, the guest still
        // owns the release. Do not invent a matching release after detach.
        keys.noteDelivered(.keyDown, code: 12, flags: [])
        precondition(send(.keyUp, 12, []))
        precondition(display.received == [.keyUp])
        display.received.removeAll()
        keys.noteDelivered(.keyDown, code: 124, flags: [])
        precondition(!keys.canSendArrow(124, controlHeld: false))
        precondition(keys.canSendArrow(123, controlHeld: false))
        keys.noteDelivered(.keyUp, code: 124, flags: [])
        precondition(keys.canSendArrow(124, controlHeld: false))
        precondition(!keys.canSendArrow(124, controlHeld: true))
        keys.noteDelivered(.flagsChanged, code: 59, flags: [.control, .init(rawValue: UInt(NX_DEVICELCTLKEYMASK))])
        precondition(keys.canSendArrow(124, controlHeld: true))
        precondition(!keys.canSendArrow(124, controlHeld: false))
        keys.noteDelivered(.flagsChanged, code: 59, flags: [])
        precondition(keys.canSendArrow(124, controlHeld: false))
        keys.noteDelivered(.keyDown, code: 12, flags: [])
        keys.discard()
        precondition(send(.keyUp, 12, []) && display.received.isEmpty)
        // Opening a host menu can swallow the physical key-up before the
        // menu action enters focus mode. End the ordinary key there, once.
        keys.noteDelivered(.keyDown, code: 12, flags: [])
        precondition(keys.hasPressedKeys)
        keys.suspend(on: display, authorized: true)
        precondition(!keys.hasPressedKeys && display.received == [.keyUp])
        precondition(send(.keyUp, 12, []) && display.received == [.keyUp])
        display.received.removeAll()
        keys.noteDelivered(.keyDown, code: 12, flags: [])
        keys.suspend(on: display, authorized: false)
        precondition(!keys.hasPressedKeys && display.received.isEmpty)
        window.makeFirstResponder(nil)
        precondition(!send(.keyDown, 12, command))
        precondition(display.received.isEmpty)
        print("Guest focus: shortcut routing, missing key-up, suspension, stale repeats and focus checks passed.")
    }
}

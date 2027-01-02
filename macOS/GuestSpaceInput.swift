import AppKit
import Carbon.HIToolbox
import IOKit

/// Send the guest's Mission Control shortcut directly to its focused display.
/// Posting events to the window or the system would also involve host shortcuts.
@MainActor enum GuestSpaceInput {
    static func send(_ direction: GuestSpaceDirection, to display: NSView,
                     modifiers: NSEvent.ModifierFlags = [], permitted: (UInt16) -> Bool = { _ in true }) -> Bool {
        guard let window = display.window, !display.isHiddenOrHasHiddenAncestor,
              let focus = window.firstResponder as? NSView,
              focus === display || focus.isDescendant(of: display),
              modifiers.isDisjoint(with: [.command, .shift, .option, .function]) else { return false }

        let key: UInt16
        let symbol: String
        switch direction {
        case .previous: key = UInt16(kVK_LeftArrow); symbol = "\u{F702}"
        case .next: key = UInt16(kVK_RightArrow); symbol = "\u{F703}"
        case .overview: key = UInt16(kVK_UpArrow); symbol = "\u{F700}"
        }
        guard permitted(key) else { return false }
        let resting = modifiers.intersection(.capsLock)
        // The virtual keyboard uses the device-specific bit to identify which Control key is down.
        let leftControl = NSEvent.ModifierFlags(rawValue: UInt(NX_DEVICELCTLKEYMASK))
        let rightControl = NSEvent.ModifierFlags(rawValue: UInt(NX_DEVICERCTLKEYMASK))
        let held = modifiers.intersection([leftControl, rightControl])
        let control = resting.union(.control).union(held.isEmpty ? leftControl : held)
        let arrow = control.union([.numericPad, .function])
        func event(_ type: NSEvent.EventType, _ code: UInt16, _ flags: NSEvent.ModifierFlags, _ text: String) -> NSEvent? {
            NSEvent.keyEvent(with: type, location: .zero, modifierFlags: flags,
                             timestamp: ProcessInfo.processInfo.systemUptime, windowNumber: window.windowNumber,
                             context: nil, characters: text, charactersIgnoringModifiers: text,
                             isARepeat: false, keyCode: code)
        }
        // Prepare the full sequence before pressing anything. Never release a physical Control.
        guard let press = event(.flagsChanged, UInt16(kVK_Control), control, ""),
              let down = event(.keyDown, key, arrow, symbol),
              let up = event(.keyUp, key, arrow, symbol),
              let release = event(.flagsChanged, UInt16(kVK_Control), resting, "") else { return false }
        if !modifiers.contains(.control) { display.flagsChanged(with: press) }
        display.keyDown(with: down)
        display.keyUp(with: up)
        if !modifiers.contains(.control) { display.flagsChanged(with: release) }
        return true
    }
}

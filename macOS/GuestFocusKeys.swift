import AppKit
import Carbon.HIToolbox
import IOKit

/// Deliver events only to the focused guest view, before host menu equivalents.
/// Keep just the codes of currently depressed keys, never text or event objects.
@MainActor final class GuestFocusKeys {
    private var held = Set<UInt16>()
    private var shortcuts = Set<UInt16>()
    private var modifiers: NSEvent.ModifierFlags = []
    private var modifierKeys = Set<UInt16>()
    // Virtualization updates one physical modifier per flagsChanged event.
    private static let modifierMasks: [UInt16: UInt] = [
        UInt16(kVK_Command): UInt(NX_DEVICELCMDKEYMASK), UInt16(kVK_RightCommand): UInt(NX_DEVICERCMDKEYMASK),
        UInt16(kVK_Shift): UInt(NX_DEVICELSHIFTKEYMASK), UInt16(kVK_RightShift): UInt(NX_DEVICERSHIFTKEYMASK),
        UInt16(kVK_Control): UInt(NX_DEVICELCTLKEYMASK), UInt16(kVK_RightControl): UInt(NX_DEVICERCTLKEYMASK),
        UInt16(kVK_Option): UInt(NX_DEVICELALTKEYMASK), UInt16(kVK_RightOption): UInt(NX_DEVICERALTKEYMASK),
        UInt16(kVK_Function): NSEvent.ModifierFlags.function.rawValue
    ]

    // Called at the display, after host menu equivalents had a chance to
    // consume the event. Carry only a still-depressed key across focus entry.
    func noteDelivered(_ type: NSEvent.EventType, code: UInt16, flags: NSEvent.ModifierFlags) {
        switch type {
        case .keyDown:
            held.insert(code)
            if flags.contains(.command) { shortcuts.insert(code) }
        case .keyUp:
            held.remove(code)
            shortcuts.remove(code)
        case .flagsChanged:
            modifiers = flags
            if let mask = Self.modifierMasks[code] {
                if flags.rawValue & mask != 0 { modifierKeys.insert(code) }
                else { modifierKeys.remove(code) }
            }
        default: break
        }
    }

    func canSendArrow(_ code: UInt16, controlHeld: Bool) -> Bool {
        let control = modifierKeys.contains(UInt16(kVK_Control)) || modifierKeys.contains(UInt16(kVK_RightControl))
        return !held.contains(code) && control == controlHeld
    }

    // Only deliver a chord if the guest has received the corresponding physical
    // modifiers. An unsided modifier after regaining focus could otherwise type text.
    private func hasModifiers(for flags: NSEvent.ModifierFlags) -> Bool {
        func matches(_ modifier: NSEvent.ModifierFlags, _ left: Int, _ right: Int) -> Bool {
            !flags.contains(modifier) || modifierKeys.contains(UInt16(left)) || modifierKeys.contains(UInt16(right))
        }
        return matches(.command, kVK_Command, kVK_RightCommand) && matches(.control, kVK_Control, kVK_RightControl)
            && matches(.shift, kVK_Shift, kVK_RightShift) && matches(.option, kVK_Option, kVK_RightOption)
    }

    func route(_ event: NSEvent, to display: NSView) -> Bool {
        guard let window = display.window, window === event.window, !display.isHiddenOrHasHiddenAncestor,
              let focus = window.firstResponder as? NSView,
              focus === display || focus.isDescendant(of: display) else { return false }
        switch event.type {
        case .keyDown:
            guard hasModifiers(for: event.modifierFlags) else { return true }
            if event.isARepeat && !held.contains(event.keyCode) { return true }
            if !event.isARepeat && shortcuts.contains(event.keyCode) {
                release([event.keyCode], on: display)
            }
            noteDelivered(.keyDown, code: event.keyCode, flags: event.modifierFlags)
            display.keyDown(with: event)
        case .keyUp:
            guard held.remove(event.keyCode) != nil else { return true }
            shortcuts.remove(event.keyCode)
            display.keyUp(with: event)
        case .flagsChanged:
            // Some Command combinations have no matching keyUp in AppKit.
            if !event.modifierFlags.contains(.command) {
                release(shortcuts, on: display)
            }
            noteDelivered(.flagsChanged, code: event.keyCode, flags: event.modifierFlags)
            display.flagsChanged(with: event)
        default: return false
        }
        return true
    }

    // A modifier held through an app switch may not generate a fresh flagsChanged.
    func restoreModifiers(_ flags: NSEvent.ModifierFlags, on display: NSView) {
        modifiers = flags
        for (key, mask) in Self.modifierMasks where flags.rawValue & mask != 0 {
            guard let down = keyEvent(.flagsChanged, key: key, on: display, flags: flags) else { continue }
            modifierKeys.insert(key)
            display.flagsChanged(with: down)
        }
    }

    var hasPressedKeys: Bool { !held.isEmpty || !modifierKeys.isEmpty }

    func suspend(on display: NSView, authorized: Bool) {
        if authorized { releaseAll(on: display) }
        else { discard() }
    }

    func discard() {
        held.removeAll()
        shortcuts.removeAll()
        modifierKeys.removeAll()
        modifiers = []
    }

    func releaseAll(on display: NSView) {
        release(held, on: display)
        for code in modifierKeys {
            if let up = keyEvent(.flagsChanged, key: code, on: display, flags: modifiers.intersection(.capsLock)) {
                display.flagsChanged(with: up)
            }
        }
        discard()
    }

    private func release(_ keys: Set<UInt16>, on display: NSView) {
        held.subtract(keys)
        shortcuts.subtract(keys)
        for key in keys {
            if let up = keyEvent(.keyUp, key: key, on: display, flags: modifiers) {
                display.keyUp(with: up)
            }
        }
    }

    private func keyEvent(_ type: NSEvent.EventType, key: UInt16, on display: NSView,
                          flags: NSEvent.ModifierFlags) -> NSEvent? {
        guard let window = display.window else { return nil }
        return NSEvent.keyEvent(with: type, location: .zero, modifierFlags: flags,
                               timestamp: ProcessInfo.processInfo.systemUptime, windowNumber: window.windowNumber,
                               context: nil, characters: "", charactersIgnoringModifiers: "", isARepeat: false, keyCode: key)
    }
}

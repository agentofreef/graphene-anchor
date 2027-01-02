import AppKit

@MainActor private final class Display: NSView {
    override var acceptsFirstResponder: Bool { true }
    var events = [UInt16]()
    override func flagsChanged(with event: NSEvent) { events.append(event.keyCode) }
    override func keyDown(with event: NSEvent) { events.append(event.keyCode) }
    override func keyUp(with event: NSEvent) { events.append(event.keyCode) }
    override func draw(_ dirtyRect: NSRect) {
        NSColor(calibratedRed: 0.31, green: 0.55, blue: 0.75, alpha: 1).setFill()
        dirtyRect.fill()
    }
}

@main @MainActor enum PadTests {
    static func main() throws {
        let app = NSApplication.shared
        app.setActivationPolicy(.prohibited)
        let screen = Display(frame: .zero)
        let viewport = GuestViewport(display: screen)
        let window = NSWindow(contentRect: NSRect(x: -6000, y: -6000, width: 640, height: 360),
                              styleMask: .titled, backing: .buffered, defer: false)
        window.isRestorable = false
        window.contentView = viewport
        viewport.layoutSubtreeIfNeeded()
        precondition(screen.frame == viewport.bounds && window.makeFirstResponder(screen))
        precondition(viewport.pad == nil)
        var live = true
        var moves = [GuestSpaceDirection]()
        viewport.showPad { direction in
            guard live else { return }
            precondition(GuestSpaceInput.send(direction, to: screen))
            moves.append(direction)
        }
        let pad = viewport.pad!
        let buttons = pad.subviews.compactMap { $0 as? NSButton }
        precondition(buttons.count == 4 && buttons.allSatisfy { !$0.acceptsFirstResponder && $0.image != nil })
        precondition(viewport.hitTest(.init(x: 10, y: 10)) === screen)
        precondition(!viewport.overPad(.init(x: 10, y: 10)))
        for button in buttons {
            let p = button.convert(.init(x: button.bounds.midX, y: button.bounds.midY), to: nil)
            precondition(viewport.overPad(p) && viewport.hitTest(p) === button)
        }

        func preview(_ name: String) throws {
            guard CommandLine.arguments.count == 2 else { return }
            window.orderBack(nil)
            RunLoop.current.run(until: .now + 0.15)
            viewport.layoutSubtreeIfNeeded()
            let bitmap = viewport.bitmapImageRepForCachingDisplay(in: viewport.bounds)!
            viewport.cacheDisplay(in: viewport.bounds, to: bitmap)
            let file = URL(filePath: CommandLine.arguments[1], directoryHint: .isDirectory).appending(path: name)
            try bitmap.representation(using: .png, properties: [:])!.write(to: file, options: .withoutOverwriting)
        }
        try preview("expanded.png")
        for (button, key) in zip(buttons, [UInt16(123), 126, 124]) {
            button.performClick(nil)
            precondition(window.firstResponder === screen)
            precondition(screen.events == [59, key, key, 59])
            screen.events.removeAll()
        }
        precondition(moves == [.previous, .overview, .next])
        buttons.last!.performClick(nil)
        precondition(pad.collapsed && pad.bounds.width == 40 && buttons.dropLast().allSatisfy(\.isHidden))
        try preview("collapsed.png")
        buttons.first!.performClick(nil)
        precondition(moves.count == 3)
        buttons.last!.performClick(nil)
        precondition(!pad.collapsed && window.firstResponder === screen)
        pad.place(in: viewport.bounds, requested: .init(x: -300, y: 4700))
        precondition(pad.frame.minX == 8 && pad.frame.maxY == viewport.bounds.height - 8)
        window.setContentSize(.init(width: 400, height: 220))
        viewport.layoutSubtreeIfNeeded()
        precondition(viewport.bounds.contains(pad.frame) && viewport.bounds == screen.frame)
        precondition(pad.frame.maxY == viewport.bounds.height - 8)
        pad.place(in: CGRect(x: 0, y: 0, width: 100, height: 40))
        precondition(pad.isHidden)
        pad.place(in: viewport.bounds)
        precondition(!pad.isHidden && viewport.bounds.contains(pad.frame))
        precondition(!GuestSpaceInput.send(.next, to: screen, permitted: { $0 != 124 }))
        precondition(screen.events.isEmpty)
        live = false
        buttons[1].performClick(nil)
        precondition(moves.count == 3 && screen.events.isEmpty)
        viewport.hidePad()
        live = true
        viewport.showPad { _ in preconditionFailure("old button crossed a session") }
        buttons[2].performClick(nil)
        precondition(moves.count == 3 && screen.events.isEmpty && pad.window == nil)
        viewport.hidePad()
        precondition(viewport.pad == nil && viewport.subviews == [screen])
        window.orderOut(nil)
        print("Virtual space controls: hit testing, commands, focus, collapsing, resizing and stale clicks passed.")
    }
}

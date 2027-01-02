import AppKit

/// The pad and the VM are sibling views. The VM keeps its entire framebuffer,
/// and only the small pad takes pointer events. No floating window or monitor.
@MainActor final class GuestViewport: NSView {
    let display: NSView
    private(set) var pad: GuestSpacePad?

    init(display: NSView) {
        self.display = display
        super.init(frame: .zero)
        display.autoresizingMask = [.width, .height]
        addSubview(display)
    }

    required init?(coder: NSCoder) { nil }

    override func layout() {
        super.layout()
        display.frame = bounds
        pad?.place(in: bounds)
    }

    func showPad(action: @escaping (GuestSpaceDirection) -> Void) {
        hidePad()
        let controls = GuestSpacePad(action: action)
        pad = controls
        addSubview(controls, positioned: .above, relativeTo: display)
        controls.place(in: bounds)
    }

    func hidePad() {
        pad?.invalidate()
        pad?.removeFromSuperview()
        pad = nil
    }

    func overPad(_ locationInWindow: NSPoint) -> Bool {
        guard let pad, !pad.isHiddenOrHasHiddenAncestor else { return false }
        return pad.frame.contains(convert(locationInWindow, from: nil))
    }
}

@MainActor final class GuestSpacePad: NSView {
    private final class Key: NSButton {
        override var acceptsFirstResponder: Bool { false }
        override func acceptsFirstMouse(for event: NSEvent?) -> Bool { false }
        override var mouseDownCanMoveWindow: Bool { false }
        private var hover: NSTrackingArea?
        private var trackingClick = false
        private(set) var interrupted = false

        override func mouseDown(with event: NSEvent) {
            trackingClick = true
            defer { trackingClick = false; interrupted = false }
            super.mouseDown(with: event)
        }

        func cancelClick() {
            if trackingClick { interrupted = true }
            layer?.backgroundColor = nil
        }

        override func updateTrackingAreas() {
            super.updateTrackingAreas()
            if let hover { removeTrackingArea(hover) }
            let area = NSTrackingArea(rect: .zero, options: [.inVisibleRect, .mouseEnteredAndExited, .activeInKeyWindow],
                                      owner: self, userInfo: nil)
            addTrackingArea(area)
            hover = area
        }

        override func mouseEntered(with event: NSEvent) {
            layer?.backgroundColor = NSColor.white.withAlphaComponent(0.17).cgColor
        }

        override func mouseExited(with event: NSEvent) { layer?.backgroundColor = nil }
    }

    private var action: ((GuestSpaceDirection) -> Void)?
    private var anchor = CGPoint(x: 0.98, y: 0.12)
    private var dragOffset: CGPoint?
    private var keys: [Key] = []
    private let fold = Key()
    private(set) var collapsed = false
    override var mouseDownCanMoveWindow: Bool { false }

    init(action: @escaping (GuestSpaceDirection) -> Void) {
        self.action = action
        super.init(frame: .zero)
        setAccessibilityRole(.group)
        setAccessibilityLabel("虚拟机空间控制")
        wantsLayer = true
        layer?.backgroundColor = NSColor(white: 0.09, alpha: NSWorkspace.shared.accessibilityDisplayShouldReduceTransparency ? 1 : 0.94).cgColor
        layer?.cornerRadius = 20
        layer?.borderWidth = 1
        layer?.borderColor = NSColor.white.withAlphaComponent(0.22).cgColor
        for (index, entry) in [("chevron.left", "上一个空间", "⌃←"),
                               ("rectangle.3.group", "调度中心", "⌃↑"),
                               ("chevron.right", "下一个空间", "⌃→")].enumerated() {
            let key = Key()
            configure(key, symbol: entry.0, label: entry.1, hint: entry.2)
            key.tag = index
            key.action = #selector(press(_:))
            key.frame = CGRect(x: 26 + index * 36, y: 4, width: 34, height: 32)
            addSubview(key)
            keys.append(key)
        }
        fold.action = #selector(toggle)
        addSubview(fold)
        updateFold()
    }

    required init?(coder: NSCoder) { nil }

    private func configure(_ key: Key, symbol: String, label: String, hint: String = "") {
        key.target = self
        key.title = ""
        key.imagePosition = .imageOnly
        key.image = NSImage(systemSymbolName: symbol, accessibilityDescription: label)?
            .withSymbolConfiguration(.init(pointSize: 15, weight: .medium))
        key.isBordered = false
        key.refusesFirstResponder = true
        key.contentTintColor = .white
        key.toolTip = hint.isEmpty ? label : "虚拟机\(label) · \(hint)"
        key.setAccessibilityLabel(label)
        key.wantsLayer = true
        key.layer?.cornerRadius = 15
    }

    private func updateFold() {
        keys.forEach { $0.isHidden = collapsed }
        configure(fold, symbol: collapsed ? "rectangle.3.group" : "minus",
                  label: collapsed ? "展开虚拟按键" : "收起虚拟按键")
        fold.frame = CGRect(x: collapsed ? 4 : 141, y: 4, width: 32, height: 32)
        fold.layer?.backgroundColor = nil
        toolTip = collapsed ? nil : "按住圆点拖动"
        needsDisplay = true
        window?.invalidateCursorRects(for: self)
    }

    override func draw(_ dirtyRect: NSRect) {
        super.draw(dirtyRect)
        guard !collapsed else { return }
        NSColor.white.withAlphaComponent(0.5).setFill()
        for x in [11, 16] {
            for y in [14, 19, 24] {
                NSBezierPath(ovalIn: CGRect(x: x, y: y, width: 2, height: 2)).fill()
            }
        }
        NSColor.white.withAlphaComponent(0.23).setFill()
        NSRect(x: 137, y: 11, width: 1, height: 18).fill()
    }

    @objc private func press(_ sender: Key) {
        guard !sender.interrupted, !collapsed, !isHiddenOrHasHiddenAncestor, window != nil,
              keys.indices.contains(sender.tag), keys[sender.tag] === sender else { return }
        action?([.previous, .overview, .next][sender.tag])
    }

    @objc private func toggle() {
        guard !fold.interrupted, action != nil, let parent = superview else { return }
        collapsed.toggle()
        updateFold()
        place(in: parent.bounds)
    }

    func cancelTracking() {
        dragOffset = nil
        fold.cancelClick()
        keys.forEach { $0.cancelClick() }
    }

    func invalidate() {
        cancelTracking()
        action = nil
    }

    // Relative placement survives full-screen and window resizing.
    func place(in area: CGRect, requested: CGPoint? = nil) {
        let dimensions = CGSize(width: collapsed ? 40 : 178, height: 40)
        let usable = area.insetBy(dx: 8, dy: 8)
        isHidden = area.width < dimensions.width + 16 || area.height < dimensions.height + 16
        guard !isHidden else { return }
        let dx = usable.width - dimensions.width
        let dy = usable.height - dimensions.height
        if let requested {
            if dx > 0 { anchor.x = min(1, max(0, (requested.x - usable.minX) / dx)) }
            if dy > 0 { anchor.y = min(1, max(0, (requested.y - usable.minY) / dy)) }
        }
        frame = CGRect(origin: CGPoint(x: (usable.minX + dx * anchor.x).rounded(),
                                       y: (usable.minY + dy * anchor.y).rounded()), size: dimensions)
    }

    override func resetCursorRects() {
        super.resetCursorRects()
        if !collapsed { addCursorRect(CGRect(x: 0, y: 0, width: 26, height: 40), cursor: .openHand) }
    }

    override func mouseDown(with event: NSEvent) {
        let location = convert(event.locationInWindow, from: nil)
        dragOffset = !collapsed && location.x < 26 ? location : nil
    }

    override func mouseDragged(with event: NSEvent) {
        guard let parent = superview, let dragOffset, action != nil, window?.isKeyWindow == true else { return }
        let p = parent.convert(event.locationInWindow, from: nil)
        place(in: parent.bounds, requested: CGPoint(x: p.x - dragOffset.x, y: p.y - dragOffset.y))
    }

    override func mouseUp(with event: NSEvent) { dragOffset = nil }
    override func scrollWheel(with event: NSEvent) {}
}

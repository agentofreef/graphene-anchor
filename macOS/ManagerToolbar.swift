import AppKit
import SwiftUI

// One native title/toolbar row. Never put a workspace name in the window menu.
// Replacing the item also drops any session-bound popover when leaving a guest.
@MainActor final class ManagerToolbar: NSObject, NSToolbarDelegate {
    private weak var window: NSWindow?
    private weak var desktop: Desktop?
    private weak var row: NSView?
    private var session: UUID?
    private var width: NSLayoutConstraint?
    private let brand = NSToolbarItem.Identifier("GrapheneAnchor.Brand")
    private let controls = NSToolbarItem.Identifier("GrapheneAnchor.Controls")

    func show(on window: NSWindow, desktop: Desktop, session: UUID?) {
        if self.window === window, self.session == session, let toolbar = window.toolbar, toolbar.delegate === self {
            if !toolbar.isVisible { toolbar.isVisible = true }
            resize()
            return
        }
        self.window = window
        self.desktop = desktop
        self.session = session
        row?.isHidden = true
        if let item = window.toolbar?.items.first { item.view = nil }
        row = nil
        width = nil
        window.toolbar = nil
        window.titleVisibility = .hidden
        let toolbar = NSToolbar(identifier: session == nil ? "GrapheneAnchor.Home" : "GrapheneAnchor.Session")
        toolbar.delegate = self
        toolbar.displayMode = .iconOnly
        toolbar.allowsUserCustomization = false
        toolbar.allowsExtensionItems = false
        if #available(macOS 15, *) { toolbar.allowsDisplayModeCustomization = false }
        window.toolbar = toolbar
        toolbar.isVisible = true
        resize()
    }

    func resize() {
        guard let window, let width else { return }
        // Reserve space for the standard traffic lights and toolbar margins.
        let proposed = max(1, floor(window.frame.width) - 134)
        if width.constant != proposed { width.constant = proposed }
    }

    func contains(_ point: NSPoint, in window: NSWindow) -> Bool {
        guard session != nil, let row, row.window === window, !row.isHiddenOrHasHiddenAncestor else { return false }
        return row.bounds.contains(row.convert(point, from: nil))
    }

    func toolbarAllowedItemIdentifiers(_ toolbar: NSToolbar) -> [NSToolbarItem.Identifier] {
        toolbarDefaultItemIdentifiers(toolbar)
    }

    func toolbarDefaultItemIdentifiers(_ toolbar: NSToolbar) -> [NSToolbarItem.Identifier] {
        session == nil ? [brand, .flexibleSpace] : [controls]
    }

    func toolbar(_ toolbar: NSToolbar, itemForItemIdentifier id: NSToolbarItem.Identifier,
                 willBeInsertedIntoToolbar flag: Bool) -> NSToolbarItem? {
        let item = NSToolbarItem(itemIdentifier: id)
        item.autovalidates = false
        item.isBordered = false
        item.visibilityPriority = .user
        if id == brand, session == nil {
            item.label = "GrapheneAnchor"
            let mark = NSHostingView(rootView: HStack(spacing: 6) {
                AnchorIcon(size: 30)
                Text(verbatim: "GrapheneAnchor").font(.headline)
            }.fixedSize())
            item.view = mark
        } else if id == controls, let desktop, let session, let window {
            item.label = "工作区控制"
            let view = NSHostingView(rootView: WorkspaceBar(desktop: desktop).id(session))
            view.sizingOptions = []
            view.translatesAutoresizingMaskIntoConstraints = false
            let constraint = view.widthAnchor.constraint(equalToConstant: max(1, window.frame.width - 134))
            constraint.priority = .defaultHigh
            NSLayoutConstraint.activate([
                constraint, view.heightAnchor.constraint(equalToConstant: 40)
            ])
            width = constraint
            row = view
            item.view = view
        } else { return nil }
        return item
    }
}

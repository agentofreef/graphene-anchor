import AppKit

// The app uses a single AppKit-owned window. Keep its title bar and overflow
// menu native, and route validation through the same actions as the menu bar.
@MainActor final class ManagerToolbar: NSObject, NSToolbarDelegate {
    private weak var desktop: Desktop?
    private let commands: [(id: String, label: String, icon: String, action: Selector)] = [
        ("sidebar", "显示或隐藏侧栏", "sidebar.left", #selector(Desktop.toggleSidebar)),
        ("new", "新建工作区…", "plus", #selector(Desktop.createMachine)),
        ("settings", "重命名与设置…", "gearshape", #selector(Desktop.editMachine)),
        ("desktop", "回到桌面", "desktopcomputer", #selector(Desktop.returnToDesktop)),
        ("vault", "加密文件…", "lock.doc", #selector(Desktop.openVault)),
        ("export", "导出加密卷…", "square.and.arrow.up", #selector(Desktop.exportSelectedVolume)),
        ("restore", "从加密备份恢复…", "square.and.arrow.down", #selector(Desktop.restoreBackup)),
        ("lock", "锁定应用", "lock.fill", #selector(Desktop.lockApplication))
    ]

    func show(on window: NSWindow, desktop: Desktop) {
        guard window.toolbar == nil else { return }
        self.desktop = desktop
        let toolbar = NSToolbar(identifier: "GrapheneAnchor.Manager")
        toolbar.delegate = self
        toolbar.displayMode = .iconOnly
        toolbar.allowsUserCustomization = true
        toolbar.autosavesConfiguration = true
        window.toolbar = toolbar
        toolbar.isVisible = true
    }

    func toolbarAllowedItemIdentifiers(_ toolbar: NSToolbar) -> [NSToolbarItem.Identifier] {
        commands.map { NSToolbarItem.Identifier($0.id) } + [.flexibleSpace]
    }

    func toolbarDefaultItemIdentifiers(_ toolbar: NSToolbar) -> [NSToolbarItem.Identifier] {
        [NSToolbarItem.Identifier("sidebar"), .flexibleSpace, NSToolbarItem.Identifier("new"),
         NSToolbarItem.Identifier("vault"), NSToolbarItem.Identifier("lock")]
    }

    func toolbar(_ toolbar: NSToolbar, itemForItemIdentifier id: NSToolbarItem.Identifier,
                 willBeInsertedIntoToolbar flag: Bool) -> NSToolbarItem? {
        guard let command = commands.first(where: { $0.id == id.rawValue }) else { return nil }
        let item = NSToolbarItem(itemIdentifier: id)
        item.label = command.label
        item.toolTip = command.label
        item.image = NSImage(systemSymbolName: command.icon, accessibilityDescription: command.label)
        item.target = desktop
        item.action = command.action
        if id.rawValue == "lock" { item.visibilityPriority = .high }
        return item
    }
}

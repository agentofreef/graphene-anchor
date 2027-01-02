import AppKit

/// NSAlert may call its completion while the parent still reports the sheet.
/// Commit only after the sheet has detached and the parent has regained focus.
@MainActor final class GuestControlPrompt {
    private let isKey: @MainActor (NSWindow) -> Bool
    private var token: UUID?
    private weak var parent: NSWindow?
    private weak var sheet: NSWindow?
    private var confirmed: (() -> Void)?

    init(isKey: @escaping @MainActor (NSWindow) -> Bool = { $0.isKeyWindow }) {
        self.isKey = isKey
    }

    func begin(_ alert: NSAlert, on window: NSWindow, activate: @escaping () -> Void) {
        guard token == nil, window.attachedSheet == nil else { return }
        let id = UUID()
        token = id
        parent = window
        sheet = alert.window
        alert.beginSheetModal(for: window) { [weak self, weak window] result in
            guard let self, token == id else { return }
            sheet = nil
            guard result == .alertFirstButtonReturn, let window else { return cancel() }
            confirmed = activate
            resumeIfReady(on: window)
        }
    }

    func resumeIfReady(on window: NSWindow) {
        guard window === parent, let id = token, confirmed != nil else { return }
        DispatchQueue.main.async { [weak self, weak window] in
            guard let self, self.token == id, let activate = self.confirmed else { return }
            guard let window, window.attachedSheet == nil, self.isKey(window) else { return }
            self.cancel()
            guard NSApp.modalWindow == nil else { return }
            activate()
        }
    }

    func cancel() {
        let owner = parent
        let closing = sheet
        token = nil
        parent = nil
        sheet = nil
        confirmed = nil
        if let owner, let closing, owner.attachedSheet === closing {
            owner.endSheet(closing, returnCode: .cancel)
        }
    }
}

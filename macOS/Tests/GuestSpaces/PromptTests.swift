import AppKit

@main @MainActor final class PromptTests: NSObject, NSWindowDelegate {
    let window = NSWindow(contentRect: .init(x: -7500, y: -7500, width: 820, height: 480),
                          styleMask: [.titled, .resizable], backing: .buffered, defer: false)
    let screen = GuestViewport(display: NSView())
    var keyReady = true
    lazy var prompt = GuestControlPrompt { [weak self] _ in self?.keyReady == true }
    var finished = false

    func windowDidEndSheet(_ notification: Notification) {
        prompt.resumeIfReady(on: window)
        finished = true
    }

    func exercise(approve: Bool, revoke: Bool, delayed: Bool = false) {
        keyReady = !delayed
        finished = false
        screen.hidePad()
        let alert = NSAlert()
        alert.addButton(withTitle: "开启")
        alert.addButton(withTitle: "取消")
        var opened = 0
        prompt.begin(alert, on: window) { [self] in
            precondition(window.attachedSheet == nil && NSApp.modalWindow == nil)
            opened += 1
            screen.showPad { _ in }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + .milliseconds(400)) { [self] in
            if revoke && !delayed {
                prompt.cancel()
                return
            }
            alert.buttons[approve ? 0 : 1].performClick(nil)
        }
        let until = Date().addingTimeInterval(4)
        while !finished && Date() < until { RunLoop.current.run(until: .now + 0.05) }
        RunLoop.current.run(until: .now + 0.15)
        precondition(finished)
        if delayed {
            precondition(opened == 0 && screen.pad == nil)
            if revoke { prompt.cancel() }
            keyReady = true
            prompt.resumeIfReady(on: window)
            prompt.resumeIfReady(on: window)
            RunLoop.current.run(until: .now + 0.05)
        }
        precondition(window.attachedSheet == nil)
        if approve && !revoke {
            precondition(opened == 1 && screen.pad?.isHidden == false && screen.pad?.window === window)
        } else {
            precondition(opened == 0 && screen.pad == nil)
        }
    }

    func run() {
        window.isRestorable = false
        window.delegate = self
        window.contentView = screen
        window.orderBack(nil)
        exercise(approve: true, revoke: false)
        exercise(approve: true, revoke: false, delayed: true)
        exercise(approve: false, revoke: false)
        exercise(approve: true, revoke: true)
        exercise(approve: true, revoke: true, delayed: true)
        exercise(approve: true, revoke: false)
        window.orderOut(nil)
        print("PASS AppKit confirm displays pad after sheet teardown; cancellation and revocation don't")
    }

    static func main() {
        NSApplication.shared.setActivationPolicy(.prohibited)
        PromptTests().run()
    }
}

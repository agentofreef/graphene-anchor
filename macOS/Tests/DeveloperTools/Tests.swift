import Foundation

@main
enum Tests {
    static func main() throws {
        for model in ["VirtualMac1,1", "VirtualMac2,1", "VirtualMac12,10"] {
            precondition(GuestDeveloperTools.isGuestModel(model))
        }
        for model in ["", "Mac14,5", "iMac19,2", "VirtualMac", "VirtualMac2,1\n", "VirtualMac1,1x"] {
            precondition(!GuestDeveloperTools.isGuestModel(model))
        }

        let ids = "zed git gh rust go uv node pnpm jq ripgrep fd fzf tmux wget cmake".components(separatedBy: " ")
        for invalid in [[], ["git", "other"], ["Git"], ["--help"], [" git"], ["git\n"], ["node@24"], ["python@3.14"],
                        ["git; exit"], ["$(true)"], ["git\0"], ["homebrew/cask/zed"]] {
            precondition((try? GuestDeveloperTools.command(invalid)) == nil)
        }
        let defaults = try GuestDeveloperTools.command(WorkspaceSetup().orderedTools.map(\.id))
        try defaults.write(toFile: "default.command", atomically: false, encoding: .utf8)
        try testProgress()
        let full = try GuestDeveloperTools.command(ids)
        let repeated = try GuestDeveloperTools.command(ids + ids)
        precondition(full == repeated)
        for id in ids {
            let command = try GuestDeveloperTools.command([id])
            let target = id == "zed" ? "homebrew/cask/zed" : "homebrew/core/" + (id == "node" ? "node@24" : id)
            precondition(command.contains(target))
            precondition(command.contains("homebrew/core/python@3.14") == (id == "uv"))
            precondition(command.contains("settings.json") == (id == "zed"))
            precondition(command.contains("/usr/bin/sw_vers -productVersion"))
            precondition(!command.contains("source ") && !command.contains(". \"$profile\""))
            precondition(!command.contains("sudo ") && !command.contains("eval "))
            precondition(command.hasPrefix("#!/bin/bash -p\n"))
            try command.write(toFile: id + ".command", atomically: false, encoding: .utf8)
        }
        try full.write(toFile: "all.command", atomically: false, encoding: .utf8)
        print("PASS model, selection and command generation")
    }

    static func testProgress() throws {
        typealias Tools = GuestDeveloperTools
        func run(_ text: String, _ code: Int, _ expected: Tools.Outcome, _ sequence: [Tools.Stage]) throws {
            let task = Process()
            task.executableURL = URL(fileURLWithPath: "/bin/bash")
            task.arguments = ["-p", "-c", "printf '%s' \"$1\"; exit \"$2\"", "sample", text, String(code)]
            task.standardInput = FileHandle.nullDevice
            let pipe = Pipe()
            task.standardOutput = pipe
            try task.run()
            var captured = [Tools.Stage]()
            let result = Tools.readProgress(of: task, output: pipe.fileHandleForReading) { captured.append($0) }
            precondition(captured == sequence && result == expected)
        }
        try run("GA_STAGE_download\nGA_STAGE_verified\n", 0, .finished, [.download, .verified])
        try run("GA_STAGE_requestTools\n", 42, .requiresTools, [.requestTools])
        try run("GA_STAGE_requestTools\n", 43, .failed(.requestTools, 43), [.requestTools])
        try run("GA_STAGE_download\n", 42, .failed(.download, 42), [.download])
        try run("GA_STAGE_verified\n", 1, .failed(.verified, 1), [.verified])
        try run("", 0, .failed(.environment, 0), [])
        try run("untrusted output\nGA_STAGE_unknown\nGA_STAGE_check\n", 2, .failed(.check, 2), [.check])
        print("PASS progress stream, silent exit, confirmation and failure classification")
    }
}

import Darwin
import Foundation

enum GuestDeveloperTools {
    private enum Failure: String, LocalizedError {
        case guest = "仅允许在 Apple 芯片的 VirtualMac 客机中安装开发工具。"
        case system = "开发工具安装需要 macOS 15 或更新版本。"
        case selection = "请选择支持的开发工具。"
        case launch = "无法启动安装程序，请重新打开工作区设置。"

        var errorDescription: String? { rawValue }
    }

    enum Stage: String, Sendable {
        case environment, commandLineTools, requestTools, preferences, download, verifyPackage, installer, homebrew, incomplete
        case formulae, zed, check, profile, verified

        var title: String {
            switch self {
            case .environment: "检查客机环境"
            case .commandLineTools: "检查 Apple 命令行工具"
            case .requestTools: "请求安装 Apple 命令行工具"
            case .preferences: "检查 Homebrew 配置"
            case .incomplete: "检查已有 Homebrew 目录"
            case .download: "下载 Homebrew"
            case .verifyPackage: "验证 Homebrew 安装包和签名"
            case .installer: "请在系统安装器中完成安装并退出安装器"
            case .homebrew: "检查 Homebrew 安装和来源"
            case .formulae: "安装所选命令行工具"
            case .zed: "安装 Zed"
            case .check: "检查已安装的工具"
            case .profile: "设置终端环境"
            case .verified: "所选工具已通过检查"
            }
        }

        var recovery: String {
            switch self {
            case .environment: "请使用虚拟机内的本地账户，在 macOS 15 或更高版本运行。"
            case .commandLineTools, .requestTools: "未能确认安装请求。请在客机终端运行 xcode-select --install，安装后再重试。"
            case .preferences: "检测到自定义 brew.env，无法确认下载来源。请先检查已有 Homebrew 配置。"
            case .incomplete: "已有 /opt/homebrew 目录，但没有可执行的 bin/brew。请先核对已有安装。向导不会删除或覆盖该目录。"
            case .download: "请检查虚拟机能否连接 GitHub，再重试。"
            case .verifyPackage: "安装包摘要、签名或系统安全检查未通过，已停止安装。"
            case .installer: "系统安装器已取消或未完成。请重试并完成系统安装器中的确认。"
            case .homebrew: "请确认 /opt/homebrew 属于当前用户且来自 Homebrew 官方仓库。"
            case .formulae, .zed: "请检查网络、磁盘空间和已有安装，再重试。"
            case .check: "部分命令未通过检查，请确认没有其他版本占用命令路径。"
            case .profile: "请检查 .zprofile 和 Zed 设置文件的权限。"
            case .verified: "未收到正常退出状态，请重新检查安装。"
            }
        }
    }

    enum Outcome: Equatable, Sendable {
        case finished, requiresTools, failed(Stage, Int32)

        init(stage: Stage, status: Int32) {
            if status == 0 && stage == .verified { self = .finished }
            else if status == 42 && stage == .requestTools { self = .requiresTools }
            else { self = .failed(stage, status) }
        }
    }

    // Run on a worker in the guest. Only fixed progress tokens leave the
    // child; no terminal history, credentials, raw logs or host IPC.
    static func install(_ ids: [String], progress: @escaping @Sendable (Stage) -> Void) async throws -> Outcome {
        try await Task.detached(priority: .userInitiated) {
            try run(ids, progress: progress)
        }.value
    }

    private static func run(_ ids: [String], progress: (Stage) -> Void) throws -> Outcome {
        guard #available(macOS 15.0, *) else { throw Failure.system }
        #if arch(arm64)
        var model = [CChar](repeating: 0, count: 128)
        var size = model.count
        guard getuid() != 0, getuid() == geteuid(),
              sysctlbyname("hw.model", &model, &size, nil, 0) == 0,
              size > 1, size <= model.count, model[size - 1] == 0,
              isGuestModel(String(cString: model)) else { throw Failure.guest }

        let contents = try command(ids)
        var template = Array("/private/tmp/GADeveloperTools.XXXXXXXX".utf8CString)
        guard mkdtemp(&template) != nil else { throw Failure.launch }
        let directory = URL(fileURLWithPath: String(cString: template), isDirectory: true)
        let file = directory.appendingPathComponent("Install.command")
        defer {
            _ = unlink(file.path)
            _ = rmdir(directory.path)
        }
        let task = Process()
        let output = Pipe()
        task.executableURL = URL(fileURLWithPath: "/bin/bash")
        task.arguments = ["-p", file.path]
        task.environment = ["HOME": NSHomeDirectory(), "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]
        task.standardInput = FileHandle.nullDevice
        task.standardOutput = output
        task.standardError = FileHandle.nullDevice
        do {
            try Data(contents.utf8).write(to: file, options: .withoutOverwriting)
            try task.run()
        } catch { throw Failure.launch }
        return readProgress(of: task, output: output.fileHandleForReading, progress: progress)
        #else
        throw Failure.guest
        #endif
    }

    static func readProgress(of task: Process, output: FileHandle, progress: (Stage) -> Void) -> Outcome {
        var stage = Stage.environment
        var line = [UInt8]()
        while true {
            let chunk = output.availableData
            if chunk.isEmpty { break }
            for byte in chunk {
                if byte != 10 {
                    if line.count < 64 { line.append(byte) }
                    continue
                }
                defer { line.removeAll(keepingCapacity: true) }
                guard line.starts(with: "GA_STAGE_".utf8),
                      let next = Stage(rawValue: String(decoding: line.dropFirst(9), as: UTF8.self)) else { continue }
                stage = next
                progress(stage)
            }
        }
        task.waitUntilExit()
        return Outcome(stage: stage, status: task.terminationReason == .exit ? task.terminationStatus : -1)
    }

    static func isGuestModel(_ model: String) -> Bool {
        model.range(of: #"\AVirtualMac[0-9]+,[0-9]+\z"#, options: .regularExpression) != nil
    }

    // Only constants from this catalog enter the command, never caller-supplied text.
    private static let formulae = [
        ("git", "git"), ("gh", "gh"), ("rust", "rustc cargo"), ("go", "go"),
        ("uv", "uv"), ("node", "node npm"), ("pnpm", "pnpm"), ("jq", "jq"),
        ("ripgrep", "rg"), ("fd", "fd"), ("fzf", "fzf"), ("tmux", "tmux"),
        ("wget", "wget"), ("cmake", "cmake")
    ]

    static func command(_ ids: [String]) throws -> String {
        let selected = Set(ids)
        guard !selected.isEmpty, selected.isSubset(of: formulae.map { $0.0 } + ["zed"]) else {
            throw Failure.selection
        }
        var targets = [String]()
        var checks = [String]()
        for (id, binaries) in formulae where selected.contains(id) {
            let name = id == "node" ? "node@24" : id
            targets.append("homebrew/core/" + name)
            checks.append("check_tools \(name) \(binaries)")
        }
        var setup = [String]()
        if selected.contains("uv") {
            targets.append("homebrew/core/python@3.14")
            checks.append(#"""
            check_tools python@3.14 python3.14
            python_bin="$prefix/opt/python@3.14/libexec/bin"
            [[ -x "$python_bin/python3" && "$python_bin/python3" -ef "$prefix/bin/python3.14" ]] || fail "未找到 Homebrew Python 3.14。"
            export PATH="$python_bin:$PATH"
            version=$(run python3 -I -S --version)
            [[ $version == "Python 3.14."* ]] || fail "未能验证 Python 3.14。"
            """#)
            setup.append(#"prepend_path "$python_bin""#)
        }
        var steps = [String]()
        if !targets.isEmpty {
            steps.append("stage formulae")
            steps.append(#"run "$brew" install --formula "# + targets.joined(separator: " "))
        }
        if selected.contains("zed") {
            steps.append("stage zed")
            steps.append(#"run "$brew" install --cask --require-sha homebrew/cask/zed"#)
            checks.append(#"""
            run "$brew" list --cask --versions zed
            [[ -x "$prefix/bin/zed" && "$prefix/bin/zed" -ef /Applications/Zed.app/Contents/MacOS/cli ]] || fail "未找到 Zed 或其命令行工具。"
            """#)
            setup.append(#"""
            for dir in "$HOME/.config" "$HOME/.config/zed"; do
              [[ ! -L "$dir" ]] || fail "拒绝通过链接写入 Zed 配置。"
              if [[ ! -e "$dir" ]]; then run /bin/mkdir -m 700 "$dir"; fi
              [[ -d "$dir" && -O "$dir" ]] || fail "Zed 配置目录无效。"
            done
            settings="$HOME/.config/zed/settings.json"
            [[ ! -L "$settings" ]] || fail "拒绝通过链接写入 Zed 设置。"
            if [[ ! -e "$settings" ]]; then
              (set -C; printf '%s\n' '{"telemetry":{"diagnostics":false,"metrics":false}}' > "$settings")
            elif [[ ! -f "$settings" ]]; then
              fail "Zed 设置路径不是普通文件。"
            fi
            append_profile '[[ -v EDITOR ]] || export EDITOR="zed --wait"'
            append_profile '[[ -v VISUAL ]] || export VISUAL="$EDITOR"'
            """#)
        }
        if selected.contains("node") {
            checks.append(#"""
            node_bin="$prefix/opt/node@24/bin"
            export PATH="$node_bin:$PATH"
            lts=$(run "$node_bin/node" -p 'process.release.lts && process.versions.node.split(".")[0]')
            [[ $lts == 24 ]] || fail "未能验证 Node.js 24 LTS。"
            run "$node_bin/npm" --version
            """#)
            setup.append(#"prepend_path "$node_bin""#)
        }

        // Pin the official release asset, not "latest". Recheck digest, leaf signer
        // and Gatekeeper together when updating github.com/Homebrew/brew/releases.
        return #"""
        #!/bin/bash -p
        set -eu
        umask 077
        exec /usr/bin/env -i HOME="$HOME" USER="$(/usr/bin/id -un)" PATH=/usr/bin:/bin:/usr/sbin:/sbin \
          LC_ALL=en_US.UTF-8 TERM=xterm-256color /bin/bash -p /dev/fd/3 "$0" 3<<'GA_INSTALL'
        set -euo pipefail
        exec 4>&1 1>&2
        stage() { printf 'GA_STAGE_%s\n' "$1" >&4; }
        run() { "$@" 4>&-; }
        stage environment
        fail() { echo "$1" >&2; exit 1; }
        arch=$(run /usr/bin/uname -m)
        model=$(run /usr/sbin/sysctl -n hw.model)
        [[ $UID != 0 && $UID == "$EUID" && $arch == arm64 &&
           $model =~ ^VirtualMac[0-9]+,[0-9]+$ ]] || fail "拒绝在客机之外运行。"
        system=$(run /usr/bin/sw_vers -productVersion)
        [[ $system =~ ^[1-9][0-9]+\.[0-9]+(\.[0-9]+)?$ && ${system%%.*} -ge 15 ]] || fail "开发工具安装需要 macOS 15 或更新版本。"
        [[ $HOME == "/Users/$USER" && -O "$HOME" && ! -L "$HOME" ]] || fail "请使用客机本地用户。"
        script=$1
        [[ $script =~ ^/private/tmp/GADeveloperTools\.[a-zA-Z0-9]+/Install\.command$ ]] || fail "安装文件位置无效。"
        work=${script%/*}
        [[ -O "$work" && ! -L "$work" ]] || fail "安装目录无效。"
        cd "$work"
        run /bin/rm "$script"
        cleanup() {
          local result=$?
          if (( result != 0 )); then
            echo "安装未完成。请检查上方错误后重试。" >&2
          fi
          run /bin/rm -f Homebrew.pkg
          cd /
          run /bin/rmdir "$work" || :
        }
        trap cleanup EXIT
        trap 'exit 1' INT HUP TERM

        stage commandLineTools
        if ! run /usr/bin/xcode-select -p >/dev/null 2>&1 || ! run /usr/bin/xcrun --find clang >/dev/null 2>&1; then
          stage requestTools
          run /usr/bin/xcode-select --install || exit 43
          exit 42
        fi
        stage preferences
        prefix=/opt/homebrew
        brew="$prefix/bin/brew"
        export HOMEBREW_NO_ANALYTICS=1 HOMEBREW_NO_INSECURE_REDIRECT=1
        export HOMEBREW_NO_INSTALL_UPGRADE=1 HOMEBREW_NO_INSTALL_CLEANUP=1 HOMEBREW_NO_AUTO_UPDATE=1
        export HOMEBREW_ALLOWED_TAPS="homebrew/core homebrew/cask" HOMEBREW_FORBID_PACKAGES_FROM_PATHS=1
        export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
        for config in /etc/homebrew/brew.env "$prefix/etc/homebrew/brew.env" "$HOME/.homebrew/brew.env"; do
          [[ ! -e "$config" && ! -L "$config" ]] || fail "检测到自定义 brew.env，无法确认下载源与统计设置。"
        done
        if [[ ! -e "$prefix" && ! -L "$prefix" ]]; then
          stage download
          echo "正在下载并验证 Homebrew 7.0.25 …"
          run /usr/bin/curl -q --fail --location --proto '=https' --proto-redir '=https' --connect-timeout 20 --max-time 600 \
            --output Homebrew.pkg https://github.com/Homebrew/brew/releases/download/7.0.25/Homebrew.pkg
          stage verifyPackage
          digest=a72222abac4d88e481b2e76cecf946424969d68c81afeb4369225f1327f2fb54
          actual=$(run /usr/bin/shasum -a 256 Homebrew.pkg)
          [[ $actual == "$digest  Homebrew.pkg" ]] || fail "Homebrew 摘要不匹配。"
          signature=$(LC_ALL=C run /usr/sbin/pkgutil --check-signature Homebrew.pkg)
          run /usr/bin/grep -Eq '^[[:space:]]*1\. Developer ID Installer: Patrick Linnane \(927JGANW46\)$' <<<"$signature" || fail "Homebrew 签名方不匹配。"
          run /usr/sbin/spctl --assess --type install --verbose=2 "$work/Homebrew.pkg"
          stage installer
          echo "请在系统“安装器”中确认并认证，完成后退出安装器。"
          run /usr/bin/open -W -n -a /System/Library/CoreServices/Installer.app "$work/Homebrew.pkg"
          [[ -e "$prefix" || -L "$prefix" ]] || exit 44
        fi

        stage homebrew
        if [[ ! -x "$brew" ]]; then stage incomplete; exit 1; fi
        # An existing standard installation is trusted guest software. Reject a
        # partial install, redirected launcher or non-official repository.
        [[ ! -L /opt && ! -L "$prefix" && ! -L "$prefix/bin" && ! -L "$brew" &&
           -O "$prefix" && -O "$brew" && -f "$brew" && -x "$brew" ]] || fail "请确认客机已完成标准 Homebrew 安装。"
        origin=$(run /usr/bin/git -C "$prefix" config --local --no-includes --get-all remote.origin.url)
        [[ ${origin%.git} == https://github.com/Homebrew/brew ]] || fail "Homebrew 来源不匹配。"
        actual=$(run "$brew" --prefix)
        [[ $actual == "$prefix" ]] || fail "Homebrew 路径不匹配。"
        export PATH="$prefix/bin:$PATH"
        check_tools() {
          local name=$1 tool dir="$prefix/bin"
          shift
          if [[ $name == node@24 ]]; then dir="$prefix/opt/$name/bin"; fi
          for tool in "$@"; do
            [[ -f "$dir/$tool" && -x "$dir/$tool" && "$dir/$tool" -ef "$prefix/opt/$name/bin/$tool" ]] || fail "未能验证 $tool，请检查 Homebrew 链接。"
          done
        }
        \#(steps.joined(separator: "\n"))
        stage check
        \#(checks.joined(separator: "\n"))

        stage profile
        # paths.d may put Apple Git first. Never execute the guest's startup files.
        profile="$HOME/.zprofile"
        [[ ! -L "$profile" ]] || fail "拒绝通过链接写入 .zprofile。"
        if [[ ! -e "$profile" ]]; then (set -C; : > "$profile"); fi
        [[ -f "$profile" && -O "$profile" && $(run /usr/bin/stat -f %l "$profile") == 1 ]] || fail "无法安全更新 .zprofile。"
        append_profile() {
          if run /usr/bin/grep -Fxq "$1" "$profile"; then return 0; else
            [[ $? == 1 ]] || fail "无法读取 .zprofile。"
          fi
          printf '\n%s\n' "$1" >> "$profile"
        }
        prepend_path() { append_profile "export PATH=\"$1:\$PATH\""; }
        prepend_path "$prefix/bin"
        \#(setup.joined(separator: "\n"))
        stage verified
        echo "已验证所选工具。请新开一个 zsh 登录终端使用。"
        GA_INSTALL

        """#
    }
}

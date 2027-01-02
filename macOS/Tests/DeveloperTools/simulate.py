"""Run only rewritten commands, with an independent OS sandbox around every invocation."""
from pathlib import Path
import json
import os
import shutil
import subprocess
import sys

stage = Path(sys.argv[1])
assert stage.parent == Path("/private/tmp") and stage.name.startswith("GADevTests")
stub = Path(__file__).with_name("stub")
tools = ["id", "uname", "sw_vers", "sysctl", "xcode-select", "xcrun", "curl", "shasum",
         "pkgutil", "spctl", "open", "git"]
links = dict(git="git", gh="gh", rust="rustc cargo", go="go", uv="uv", pnpm="pnpm",
             jq="jq", ripgrep="rg", fd="fd", fzf="fzf", tmux="tmux", wget="wget", cmake="cmake")


def fake(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(stub, path)
    path.chmod(0o700)


def simulate(mode, selection="all", fresh=False, success=False, repeat=False):
    root = stage / mode
    home = root / "Users/tester"
    prefix = root / "opt/homebrew"
    work = root / "GADeveloperTools.12345678"
    file = work / "Install.command"
    profile = home / ".zprofile"
    settings = home / ".config/zed/settings.json"
    if not repeat:
        home.mkdir(parents=True)
        prefix.parent.mkdir()
        for cmd in tools:
            fake(root / "stubs" / cmd)
        prepared = root / "prepared" if fresh else prefix
        fake(prepared / "bin/brew")
        for formula, names in links.items():
            for name in names.split():
                path = prepared / "opt" / formula / "bin" / name
                fake(path)
                if mode != "missing" or name != "rg":
                    os.link(path, prepared / "bin" / name)
        for name in ["node", "npm"]:
            fake(prepared / "opt/node@24/bin" / name)
        py = prepared / "opt/python@3.14"
        fake(py / "bin/python3.14")
        (prepared / "bin/python3.14").symlink_to("../opt/python@3.14/bin/python3.14")
        (py / "libexec/bin").mkdir(parents=True)
        if mode != "missingPython":
            (py / "libexec/bin/python3").symlink_to("../../bin/python3.14")
        cli = root / "Applications/Zed.app/Contents/MacOS/cli"
        fake(cli)
        (prepared / "bin/zed").symlink_to(cli)
        if mode == "settingsLink":
            settings.parent.mkdir(parents=True)
            settings.symlink_to(home / "mode")
        elif mode == "configLink":
            (home / ".config").symlink_to(root)
        elif mode == "zedDirLink":
            settings.parent.parent.mkdir()
            settings.parent.symlink_to(root)
        elif mode == "hardlink":
            fake(home / "original")
            os.link(home / "original", profile)
        if mode == "config":
            fake(home / ".homebrew/brew.env")
        if mode == "symlink":
            profile.symlink_to(home / "mode")
        elif mode == "existing":
            profile.write_text('# keep me\nexport EDITOR="nano" VISUAL="vi"\n')
            settings.parent.mkdir(parents=True)
            settings.write_text("// existing user file\n{}")
        if mode in ("gitOnly", "zedOnly", "new"):
            paths = root / "etc/paths.d/homebrew"
            paths.parent.mkdir(parents=True)
            paths.write_text(f"{prefix}/bin\n")
    if mode == "partial":
        (prefix / "bin/brew").unlink()
    if mode == "empty":
        prefix.rename(root / "unused")
        prefix.mkdir()
    work.mkdir()
    (home / "mode").write_text(mode)
    calls = home / "calls"
    calls.write_text("")
    command = (stage / (selection + ".command")).read_text()
    for name in tools:
        directory = "/usr/sbin/" if name in ("sysctl", "spctl", "pkgutil") else "/usr/bin/"
        command = command.replace(directory + name, str(root / "stubs" / name))
    for path in ["/Users/", "/etc/homebrew/", "/etc/paths.d/", "/Applications/Zed.app/",
                 "/private/tmp/GADeveloperTools", "/opt/homebrew", "-L /opt "]:
        replacement = path.replace("/private/tmp", "").replace("-L ", "")
        command = command.replace(path, ("-L " if path.startswith("-L ") else "") + str(root) + replacement)
    command = command.replace("env -i ", 'env -i TMPDIR="$HOME" ')
    file.write_text(command)
    # No real brew, installer, open, Apple developer tool or networking command
    # can execute, even if a future command was missed in the rewrite above.
    policy = f"""
    (version 1)(allow default)(deny file-read* file-write* network* process-exec)
    (allow file-read* (literal "/")(subpath "/System")(subpath "/bin")(subpath "/usr/lib")
      (subpath "/usr/bin")(subpath "/dev")(subpath "/private/etc")(subpath "/private/var/db/dyld"))
    (allow file-read* file-write* (subpath "{root}")(literal "/dev/null"))
    (allow process-exec (subpath "{root}")(literal "/bin/bash")(literal "/bin/zsh")(literal "/usr/bin/env")
      (literal "/usr/bin/grep")(literal "/usr/bin/stat")(literal "/bin/rm")
      (literal "/bin/mkdir")(literal "/bin/rmdir")(literal "/bin/mv"))
    """
    result = subprocess.run(["/usr/bin/sandbox-exec", "-p", policy, "/bin/bash", "-p", str(file)],
                            env={"HOME": str(home), "TMPDIR": str(home), "HOMEBREW_API_DOMAIN": "invalid"},
                            cwd=root, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, timeout=10)
    log = calls.read_text()
    evidence = (mode, result.returncode, result.stdout, log)
    assert not (home / "fd-leak").exists(), evidence
    markers = [line for line in result.stdout.splitlines() if line.startswith("GA_STAGE_")]
    assert markers and markers[0] == "GA_STAGE_environment", evidence
    assert ("GA_STAGE_verified" in markers) == success, evidence
    if mode == "clt":
        assert result.returncode == 42 and markers[-1] == "GA_STAGE_requestTools", evidence
    if mode == "cltFailed":
        assert result.returncode == 43 and markers[-1] == "GA_STAGE_requestTools", evidence
    if mode == "cancel":
        assert result.returncode == 44 and markers[-1] == "GA_STAGE_installer", evidence
    if mode in ("partial", "empty"):
        assert markers[-1] == "GA_STAGE_incomplete" and prefix.is_dir() and "curl " not in log, evidence
    if mode == "config":
        assert markers[-1] == "GA_STAGE_preferences", evidence
    if mode == "offline":
        assert markers[-1] == "GA_STAGE_download", evidence
    if mode in ("unsigned","untrusted","wrongTeam","corrupt"):
        assert markers[-1] == "GA_STAGE_verifyPackage", evidence
    if mode == "new" and not repeat:
        assert markers == ["GA_STAGE_" + s for s in ("environment","commandLineTools","preferences","download","verifyPackage","installer","homebrew","formulae","zed","check","profile","verified")], evidence
    assert "uname -m" in log, evidence
    assert (result.returncode == 0) == success, evidence
    assert ("已验证所选工具" in result.stdout) == success, evidence
    if not fresh or repeat:
        assert "curl " not in log and "open " not in log, evidence
    if mode in ("host", "intel", "old", "modelError", "clt", "config", "origin", "offline", "corrupt", "hashError", "unsigned",
                "wrongTeam", "untrusted", "cancel"):
        assert not any(line.startswith("brew ") for line in log.splitlines()), evidence
        assert ("open " in log) == (mode == "cancel"), evidence
    if mode == "old":
        assert "sw_vers -productVersion" in log and "xcode-select" not in log and "curl " not in log
    if mode == "clt":
        assert "xcode-select --install" in log, evidence
    if mode == "prefixError":
        assert "brew --prefix" in log and "brew install" not in log, evidence
    if mode in ("symlink", "settingsLink", "configLink", "zedDirLink"):
        assert not (root / "settings.json").exists() and not (root / "zed").exists()
        assert (home / "mode").read_text() == mode
    if not success:
        if mode == "hardlink":
            assert profile.read_bytes() == stub.read_bytes()
        elif mode not in ("settingsLink", "configLink", "zedDirLink"):
            assert not profile.exists() or profile.is_symlink(), evidence
        return
    assert not work.exists(), evidence
    if fresh and not repeat:
        order = [log.index(cmd + " ") for cmd in ("curl", "shasum", "pkgutil", "spctl", "open", "git", "brew")]
        assert order == sorted(order), evidence
    content = profile.read_text()
    assert content.count(f'export PATH="{prefix}/bin:$PATH"') == 1
    if selection in ("all", "uv", "default"):
        assert "homebrew/core/python@3.14" in log and "python3 -I -S --version" in log
        assert content.count(f'{prefix}/opt/python@3.14/libexec/bin:') == 1
    if selection in ("all", "zed", "default"):
        assert "brew install --cask --require-sha homebrew/cask/zed\n" in log
        assert content.count("zed --wait") == 1
        if mode == "existing":
            assert content.startswith("# keep me\n")
            assert settings.read_text() == "// existing user file\n{}"
        else:
            assert json.loads(settings.read_text()) == {"telemetry": {"diagnostics": False, "metrics": False}}
    else:
        assert not settings.exists() and "EDITOR" not in content
    if selection in ("all", "default"):
        assert "homebrew/core/node@24" in log and "npm --version" in log
        assert content.count(f'{prefix}/opt/node@24/bin:') == 1
    if selection == "git":
        assert "brew install --formula homebrew/core/git\n" in log and "--cask" not in log
    if selection == "zed":
        assert "--formula" not in log and "npm " not in log
    # Only the disposable fixture is loaded, in a separate simulated login shell.
    resolved = subprocess.check_output(
        ["/usr/bin/sandbox-exec", "-p", policy, "/bin/zsh", "-dfc",
         'source "$HOME/.zprofile" && whence -p git brew && echo "$EDITOR|$VISUAL"; '
         'if [[ -n $CHECK_NODE ]]; then whence -p node npm; fi; '
         'if [[ -n $CHECK_PY ]]; then whence -p python3; fi'],
        env={"HOME": str(home), "PATH": f"/usr/bin:/bin:{prefix}/bin",
             "CHECK_NODE": "1" if selection in ("all", "default") else "",
             "CHECK_PY": "1" if selection in ("uv", "all", "default") else ""},
        cwd=root, text=True, timeout=5)
    editors = "zed --wait|zed --wait" if selection in ("zed", "all", "default") else "|"
    expected = [f"{prefix}/bin/git", f"{prefix}/bin/brew", "nano|vi" if mode == "existing" else editors]
    if selection in ("all", "default"):
        expected.extend([f"{prefix}/opt/node@24/bin/node", f"{prefix}/opt/node@24/bin/npm"])
    if selection in ("all", "uv", "default"):
        expected.append(f"{prefix}/opt/python@3.14/libexec/bin/python3")
    assert resolved.splitlines() == expected, resolved
    print("PASS", mode, "rerun" if repeat else selection)


simulate("default", "default", fresh=True, success=True)
simulate("existing", success=True)
simulate("existing", repeat=True, success=True)
simulate("new", fresh=True, success=True)
simulate("new", success=True, repeat=True)
simulate("uvOnly", "uv", success=True)
simulate("gitOnly", "git", success=True)
simulate("zedOnly", "zed", success=True)
for scenario in ["host", "intel", "old", "modelError", "clt", "cltFailed", "offline", "corrupt", "hashError",
                 "unsigned", "wrongTeam", "untrusted", "cancel"]:
    simulate(scenario, fresh=True)
for scenario in ["empty", "partial", "origin", "config", "prefixError", "failed", "missing", "missingCask", "nonLTS", "npmFailed", "symlink",
                 "hardlink", "settingsLink", "configLink", "zedDirLink", "wrongPython", "missingPython"]:
    simulate(scenario)
print("PASS guest refusal, supply chain, CLT, cancellation, tool and profile failures")

"""Installs, updates and checks the tools (--install, --update-tools, --doctor)."""
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .runner import last_message
from .tools import (GEMS, TEMPLATES, TOOLS, TOOLS_DIR, VENV, check, go_binary, go_dirs,
                    gopath_bin, tool_env)

MARKER = TOOLS_DIR / ".installed"
RC_START, RC_END = "# >>> specter go tools >>>", "# <<< specter go tools <<<"


def in_container():
    return os.path.exists("/.dockerenv") or os.environ.get("SPECTER_CONTAINER") == "1"


class InstallError(Exception):
    pass


def run(argv, env=None, timeout=1800):
    """Run one install step; raise InstallError with a readable reason if it fails."""
    log_path = TOOLS_DIR / "install.log"
    TOOLS_DIR.mkdir(exist_ok=True)
    with log_path.open("a", encoding="utf-8") as log:
        log.write("\n$ " + " ".join(argv) + "\n")
        try:
            result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, text=True, errors="replace",
                                    env=env or tool_env(), timeout=timeout, cwd=TOOLS_DIR)
        except FileNotFoundError:
            raise InstallError(f"{argv[0]} is not installed") from None
        except subprocess.TimeoutExpired:
            raise InstallError(f"{argv[0]} took longer than {timeout}s") from None
        log.write(result.stdout)
    if result.returncode:
        raise InstallError(f"{last_message(result.stdout)} (details: {log_path})")


def as_root(argv):
    if os.geteuid() == 0:
        return argv
    if not shutil.which("sudo"):
        raise InstallError("needs root, and sudo is not available")
    if sys.stdin.isatty():
        subprocess.run(["sudo", "-v"])     # ask for the password once, visibly
    return ["sudo", "-n", "env", "DEBIAN_FRONTEND=noninteractive", *argv]


_apt_updated = False


def apt_install(*packages, upgrade=False):
    global _apt_updated
    if not shutil.which("apt-get"):
        raise InstallError("apt-get not found: Specter installs tools on Debian, Ubuntu and Kali only")
    if not upgrade:
        packages = [p for p in packages if not _dpkg_installed(p)]
        if not packages:
            return
    env = {**tool_env(), "DEBIAN_FRONTEND": "noninteractive"}
    if not _apt_updated:
        run(as_root(["apt-get", "update"]), env)
        _apt_updated = True
    run(as_root(["apt-get", "install", "-y", "--no-install-recommends", *packages]), env)


def _dpkg_installed(package):
    result = subprocess.run(["dpkg-query", "-W", "-f", "${Status}", package], capture_output=True, text=True)
    return "install ok installed" in result.stdout


def need_go():
    if go_binary():
        return
    try:
        apt_install("golang-go")
    except InstallError:
        pass
    go_binary.cache_clear()
    if not go_binary():      # Ubuntu 22.04's default Go is too old to fetch newer toolchains
        for version in ("1.23", "1.22", "1.21"):
            try:
                apt_install(f"golang-{version}-go")
            except InstallError:
                continue
            go_binary.cache_clear()
            if go_binary():
                break
    for cached in (go_binary, gopath_bin, go_dirs):
        cached.cache_clear()
    if not go_binary():
        raise InstallError("Go 1.21 or newer could not be installed")


def need_venv():
    if (VENV / "bin" / "pip").exists():
        return
    apt_install("python3-venv", "python3-dev", "build-essential")
    # Without the clear, a half-made venv from an interrupted install would stay broken.
    run([sys.executable, "-m", "venv", "--clear", str(VENV)])
    run([str(VENV / "bin" / "pip"), "install", "--upgrade", "pip"])


def pip_source(tool):
    if tool.name != "theharvester":
        return tool.source
    # The PyPI package called theHarvester is an empty placeholder from 2019, so use the
    # project's own repository, at the newest release that this Python version can run.
    tag = "4.11.1" if sys.version_info >= (3, 12) else "4.8.0" if sys.version_info >= (3, 11) else "4.6.0"
    return f"{tool.source}@{tag}"


def commands(tool, update=False):
    """The install or update steps for a tool, as a list of argument lists."""
    if tool.kind == "go":
        return [["go", "install", tool.source]]
    if tool.kind == "pip":
        return [[str(VENV / "bin" / "pip"), "install", *(["--upgrade"] if update else []), pip_source(tool)]]
    if tool.kind == "git":
        folder = TOOLS_DIR / tool.name
        if (folder / ".git").exists():
            return [["git", "-C", str(folder), "pull", "--ff-only"]]
        return [["git", "clone", "--depth", "1", tool.source, str(folder)]]
    if tool.kind == "gem":
        return [["gem", "install", "--no-document", "--install-dir", str(GEMS),
                 "--bindir", str(TOOLS_DIR / "bin"), tool.source]]
    if tool.kind == "docker":
        return [["docker", "pull", tool.source]]
    return [["apt-get", "install", "-y", tool.source]]


def _apply(tool, update):
    if tool.packages:
        apt_install(*tool.packages)
    if tool.kind == "apt":
        apt_install(tool.source, upgrade=update)
        return
    if tool.kind == "go":
        need_go()
    elif tool.kind == "pip":
        need_venv()
    elif tool.kind == "docker" and not shutil.which("docker"):
        if in_container():
            raise InstallError("ZAP runs in its own container, so it needs a native install of Specter")
        apt_install("docker.io")
    env = tool_env()
    if tool.kind == "gem":
        env["GEM_HOME"] = str(GEMS)
    for argv in commands(tool, update):
        if tool.kind == "docker" and not docker_works():
            argv = as_root(argv)      # a normal user is usually not in the docker group
        run(argv, env)
    if tool.name == "nuclei":
        fetch_templates()
    if tool.name == "wpscan":
        run([*tool.argv(), "--update"], env)      # it cannot scan without its database


def docker_works():
    return subprocess.run(["docker", "info"], capture_output=True).returncode == 0


def have_templates():
    return next(TEMPLATES.glob("**/*.yaml"), None) is not None


def fetch_templates():
    """nuclei can fail to download its templates and still exit 0, so check, then use git instead."""
    if not (TEMPLATES / ".git").exists():
        try:
            run([str(gopath_bin() / "nuclei"), "-update-templates", "-ud", str(TEMPLATES)])
        except InstallError:
            pass
        if have_templates():
            return
        shutil.rmtree(TEMPLATES, ignore_errors=True)
        run(["git", "clone", "--depth", "1", "https://github.com/projectdiscovery/nuclei-templates.git", str(TEMPLATES)])
    else:
        run(["git", "-C", str(TEMPLATES), "pull", "--ff-only"])


def install_tool(name, check_cmd, install_cmd, update_cmd, update=False, optional=False, say=print):
    """Install a tool if its check fails; with update=True, update it if it is there.

    The three commands are functions. Returns 'present', 'installed', 'updated' or 'failed'.
    """
    state, detail = check_cmd()
    if state == "ok" and not update:
        say(f"  [=] {name}: already installed, {detail}")
        return "present"
    present = state == "ok"
    say(f"  [*] {name}: {'updating' if present else 'installing'}...")
    try:
        (update_cmd if present else install_cmd)()
        problem = None
    except InstallError as error:
        problem = str(error)
    state, detail = check_cmd()
    if problem is None and state == "ok":
        say(f"  [+] {name}: {detail}")
        return "updated" if present else "installed"
    problem = problem or detail
    if optional:
        say(f"  [-] {name}: optional tool not available, skipping it ({problem})")
    elif state == "ok":
        say(f"  [!] {name}: installed, but a set-up or update step failed ({problem})")
    else:
        say(f"  [!] {name}: not installed. {problem}")
    return "failed"


def is_optional(tool):
    return tool.optional or (tool.kind == "docker" and in_container())


def install_all(config, update=False, edit_shell_rc=True, say=print):
    say("Updating tools" if update else "Checking and installing tools")
    say(f"  Full output goes to {TOOLS_DIR / 'install.log'}\n")
    zap_image = config["zap_image"]
    results = {}
    for tool in TOOLS.values():
        if tool.kind == "docker" and zap_image != tool.source:
            tool = type(tool)(**{**tool.__dict__, "source": zap_image})
        results[tool.name] = install_tool(
            tool.name, lambda t=tool: check(t, zap_image=zap_image),
            lambda t=tool: _apply(t, False), lambda t=tool: _apply(t, True),
            update=update, optional=is_optional(tool), say=say)
    if results["nuclei"] == "present" and not have_templates():
        try:
            fetch_templates()
        except InstallError as error:
            say(f"  [!] nuclei templates were not downloaded: {error}")
    check_go_path(edit_shell_rc, say)
    failed = [name for name, result in results.items() if result == "failed" and not is_optional(TOOLS[name])]
    TOOLS_DIR.mkdir(exist_ok=True)
    MARKER.touch()
    if failed:
        say(f"\n[!] Needs attention: {', '.join(failed)}. The rest is ready. A tool that does not work is skipped "
            "during a scan, and the report says why.")
        return 1
    say("\n[+] All required tools are ready.")
    return 0


def check_go_path(edit_shell_rc=True, say=print):
    """Warn when Go's bin folder is not on PATH, and add it once to the shell's start-up file."""
    folder = str(gopath_bin())
    if folder in os.environ.get("PATH", "").split(os.pathsep):
        return
    say(f"\n[!] {folder} is not on your PATH. Specter finds its tools anyway, but your shell will not.")
    line = f'export PATH="$PATH:{folder}"'
    if not edit_shell_rc:
        say(f"    To add it yourself: {line}")
        return
    files = [p for p in (Path.home() / ".bashrc", Path.home() / ".zshrc") if p.exists()]
    for path in files or [Path.home() / ".profile"]:
        text = path.read_text(encoding="utf-8", errors="surrogateescape") if path.exists() else ""
        if RC_START in text:
            say(f"    {path} already adds it. Open a new terminal to pick it up.")
            continue
        with path.open("a", encoding="utf-8") as rc:
            rc.write(("" if not text or text.endswith("\n") else "\n") + f"{RC_START}\n{line}\n{RC_END}\n")
        say(f"    Added it to {path}. Open a new terminal to pick it up.")


# --- doctor ---------------------------------------------------------------

def _fetch_json(url):
    with urllib.request.urlopen(url, timeout=15) as response:
        return json.load(response)


def _numbers(version):
    return [int(n) for n in re.findall(r"\d+", version.split("-")[0])[:4]]


def newer_version(tool, env):
    """Return a description of the newer version, '' if current, or None if it cannot be told."""
    def output(*argv):
        return subprocess.run(argv, capture_output=True, text=True, env=env, timeout=60, cwd="/").stdout

    try:
        if tool.kind == "go":
            module = re.search(r"^\s+mod\s+(\S+)\s+v(\S+)", output("go", "version", "-m", tool.find()), re.M)
            if not module:
                return None
            path = re.sub(r"[A-Z]", lambda m: "!" + m.group().lower(), module.group(1))
            latest = _fetch_json(f"https://proxy.golang.org/{path}/@latest")["Version"]
            return latest if _numbers(latest) > _numbers(module.group(2)) else ""
        if tool.kind == "pip":
            if tool.name == "theharvester":
                return None                     # tied to the Python version, see pip_source
            code = "import importlib.metadata as m, sys; print(m.version(sys.argv[1]))"
            installed = output(str(VENV / "bin" / "python"), "-c", code, tool.source).strip()
            latest = _fetch_json(f"https://pypi.org/pypi/{tool.source}/json")["info"]["version"]
            return latest if _numbers(latest) > _numbers(installed) else ""
        if tool.kind == "apt":
            policy = output("apt-cache", "policy", tool.source)
            found = dict(re.findall(r"(Installed|Candidate): (\S+)", policy))
            if not found or found["Installed"] == "(none)":
                return None
            return found["Candidate"] if found["Installed"] != found["Candidate"] else ""
        if tool.kind == "git":
            folder = str(TOOLS_DIR / tool.name)
            local = output("git", "-C", folder, "rev-parse", "HEAD").strip()
            remote = output("git", "-C", folder, "ls-remote", "origin", "HEAD").split()
            if not local or not remote:
                return None
            return "newer commits" if remote[0] != local else ""
        if tool.kind == "gem":
            installed = re.search(r"\d+(\.\d+)+", output(*tool.argv(), "--version"))
            latest = _fetch_json(f"https://rubygems.org/api/v1/gems/{tool.source}.json")["version"]
            return latest if installed and _numbers(latest) > _numbers(installed.group()) else ""
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, urllib.error.URLError):
        return None
    return None


def doctor(config, say=print):
    """Report the state of every tool. Runs no scan and changes nothing."""
    env = {**tool_env(), "GEM_HOME": str(GEMS)}

    def inspect(tool):
        state, detail = check(tool, env, config["zap_image"])
        if state == "ok":
            newer = newer_version(tool, env)
            if newer:
                return "outdated", f"{detail}, available: {newer}"
            if newer is None:
                detail += ", newer versions not checked"
        return state, detail

    with ThreadPoolExecutor(8) as pool:
        results = dict(zip(TOOLS, pool.map(inspect, TOOLS.values()), strict=True))
    marks = {"ok": "[+]", "outdated": "[~]", "missing": "[!]", "broken": "[!]"}
    for name, (state, detail) in results.items():
        note = " (optional)" if is_optional(TOOLS[name]) else ""
        say(f"  {marks[state]} {name:<13} {state:<9} {detail}{note}")
    if results["nuclei"][0] in ("ok", "outdated") and not have_templates():
        say("  [!] nuclei templates are missing")
    if str(gopath_bin()) not in os.environ.get("PATH", "").split(os.pathsep):
        say(f"  [~] {gopath_bin()} is not on your PATH (Specter finds its tools anyway)")
    if os.geteuid() != 0:
        say("  [~] Not running as root: nmap falls back to -sT and masscan is skipped")
    bad = [n for n, (state, _) in results.items() if state in ("missing", "broken") and not is_optional(TOOLS[n])]
    old = [n for n, (state, _) in results.items() if state == "outdated"]
    if bad:
        say(f"\n[!] {len(bad)} to fix: {', '.join(bad)}. Run ./install.sh")
    if old:
        say(f"\n[~] {len(old)} outdated: {', '.join(old)}. Run ./specter.sh --update-tools")
        say("    A tool stays outdated if its newest version needs a newer Python or Ruby than this system has.")
    if not bad and not old:
        say("\n[+] Every required tool works.")
    return 1 if bad else 0

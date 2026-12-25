"""Installs, updates and checks the tools (--install, --update-tools, --doctor)."""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import traceback
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .runner import last_message
from .tools import (GEMS, RETIRE_DATA, TEMPLATES, TOOLS, TOOLS_DIR, VENV, check, go_binary, go_dirs, gopath_bin,
                    node_binary, tool_env)

MARKER = TOOLS_DIR / ".installed"
RC_START, RC_END = "# >>> ghostrecon go tools >>>", "# <<< ghostrecon go tools <<<"


def in_container():
    return os.path.exists("/.dockerenv") or os.environ.get("GHOSTRECON_CONTAINER") == "1"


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
        except OSError as error:
            raise InstallError(f"{argv[0]} could not be started: {error.strerror}") from None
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
_apt_problem = None        # why the package list could not be refreshed
APT_WAIT = ("-o", "DPkg::Lock::Timeout=300")      # another update may be running, such as the automatic one


def apt_install(*packages, upgrade=False):
    global _apt_updated, _apt_problem
    if not shutil.which("apt-get"):
        raise InstallError("apt-get not found: GhostRecon installs tools on Kali, Parrot, Ubuntu and Debian only")
    if not upgrade:
        packages = [p for p in packages if not _dpkg_installed(p)]
        if not packages:
            return
    env = {**tool_env(), "DEBIAN_FRONTEND": "noninteractive"}
    if not _apt_updated:
        _apt_updated = True
        try:         # without the option, apt-get calls it a success when no source answered at all
            run(as_root(["apt-get", *APT_WAIT, "-o", "APT::Update::Error-Mode=any", "update"]), env)
        except InstallError as error:       # one broken third-party source must not block all the others
            _apt_problem = error
    try:
        run(as_root(["apt-get", *APT_WAIT, "install", "-y", "--no-install-recommends", *packages]), env)
    except InstallError as error:
        if not _apt_problem:
            raise
        raise InstallError(f"apt could not reach all of its package sources: {error}") from None


def _dpkg_installed(package):
    result = subprocess.run(["dpkg-query", "-W", "-f", "${Status}", package], capture_output=True, text=True)
    return "install ok installed" in result.stdout


def need_go():
    if go_binary():
        return
    try:
        apt_install("golang-go")
        problem = "the packaged Go is too old"
    except InstallError as error:
        problem = str(error)
    go_binary.cache_clear()
    if not go_binary():      # Ubuntu 22.04's default Go is too old to fetch newer toolchains
        listed = subprocess.run(["apt-cache", "pkgnames", "golang-1."], capture_output=True, text=True).stdout
        versions = {int(n) for n in re.findall(r"^golang-1\.(\d+)-go$", listed, re.M)}
        for version in (f"1.{n}" for n in sorted(versions, reverse=True) if n >= 21):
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
        raise InstallError(f"it needs Go 1.21 or newer, which could not be installed: {problem}")


def need_venv(name):
    folder = VENV / name
    try:          # moving the main folder or upgrading Python breaks an environment
        if subprocess.run([folder / "bin" / "pip", "--version"], capture_output=True).returncode == 0:
            return
    except OSError:
        pass
    apt_install("python3-venv", "python3-dev", "build-essential")
    # Without the clear, a half-made venv from an interrupted install would stay broken.
    run([sys.executable, "-m", "venv", "--clear", str(folder)])
    run([str(folder / "bin" / "pip"), "install", "--upgrade", "pip"])


def need_docker():
    apt_install("docker.io")
    if not shutil.which("docker"):         # newer Debian, Kali and Parrot keep the command in its own package
        apt_install("docker-cli")
    if not docker_works() and shutil.which("systemctl"):      # Kali does not start new services by itself
        try:
            run(as_root(["systemctl", "start", "docker"]))
        except InstallError:
            pass           # the download that follows gives the clearer message


def need_node():
    """Node.js for Retire.js. Distributions often have an old one, so fetch the newest long-term version."""
    if node_binary():
        return
    machine = {"x86_64": "x64", "aarch64": "arm64"}.get(os.uname().machine)
    if not machine:
        raise InstallError(f"no ready-made Node.js for {os.uname().machine}")
    site = "https://nodejs.org/dist"
    try:
        version = next(row["version"] for row in _fetch_json(f"{site}/index.json") if row["lts"])
        name = f"node-{version}-linux-{machine}.tar.xz"
        checksums = _fetch(f"{site}/{version}/SHASUMS256.txt").decode()
        data = _fetch(f"{site}/{version}/{name}")
    except (OSError, ValueError, KeyError, StopIteration) as error:
        raise InstallError(f"could not download Node.js: {error}") from None
    expected = re.search(rf"^([0-9a-f]{{64}})\s+{re.escape(name)}$", checksums, re.M)
    if not expected or hashlib.sha256(data).hexdigest() != expected[1]:
        raise InstallError("the Node.js download does not match its checksum")
    apt_install("xz-utils")
    folder = TOOLS_DIR / "node"
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir(parents=True)
    with tempfile.NamedTemporaryFile(suffix=".tar.xz") as archive:
        archive.write(data)
        archive.flush()
        run(["tar", "-xJf", archive.name, "-C", str(folder), "--strip-components=1", "--no-same-owner"])
    node_binary.cache_clear()
    if not node_binary():
        raise InstallError(f"Node.js {version} does not run on this system")


def pip_source(tool):
    if tool.name != "theharvester":
        return tool.source
    # The PyPI package called theHarvester is an empty placeholder from 2019, so use the project's own
    # repository, at the newest release that says it can run on this Python version.
    listed = subprocess.run(["git", "ls-remote", "--tags", "--refs", tool.source.removeprefix("git+")],
                            capture_output=True, text=True, env=tool_env(), cwd="/").stdout
    tags = sorted(re.findall(r"refs/tags/(\d+(?:\.\d+)+)$", listed, re.M), key=_numbers, reverse=True)
    if not tags:
        raise InstallError("could not reach its repository on github.com")
    for tag in tags[:40]:
        try:
            project = _fetch(f"https://raw.githubusercontent.com/laramies/theHarvester/{tag}/pyproject.toml").decode()
        except (OSError, ValueError):
            continue
        needs = re.search(r"requires-python\s*=\s*\"[^\"]*>=\s*(\d+)\.(\d+)", project)
        if needs and (int(needs[1]), int(needs[2])) <= sys.version_info[:2]:
            return f"{tool.source}@{tag}"
    raise InstallError("no release runs on this Python version")


def go_sources(tool):
    """Where to install a Go tool from, newest major version first.

    "@latest" never crosses a major version: the module path itself changes, from .../v2 to .../v3.
    """
    match = re.fullmatch(r"(github\.com/[^/]+/[^/@]+)(?:/v(\d+))?(/[^@]*)?@latest", tool.source)
    if not match:
        return [tool.source]
    base, number, rest = match[1], int(match[2] or 1), match[3] or ""
    sources = [tool.source]
    while _module_exists(f"{base}/v{number + 1}"):
        number += 1
        sources.insert(0, f"{base}/v{number}{rest}@latest")
    return sources


def _module_exists(module):
    path = re.sub(r"[A-Z]", lambda m: "!" + m.group().lower(), module)
    try:
        return bool(_fetch_json(f"https://proxy.golang.org/{path}/@latest").get("Version"))
    except (OSError, ValueError):
        return False


def commands(tool, update=False):
    """The install or update steps for a tool, as a list of argument lists."""
    if tool.kind == "go":
        return [["go", "install", tool.source]]
    if tool.kind == "pip":
        return [[str(VENV / tool.name / "bin" / "pip"), "install", *(["--upgrade"] if update else []),
                 pip_source(tool), *tool.extra]]
    if tool.kind == "npm":
        npm = str(Path(node_binary()).parent / "npm")
        return [[npm, "install", "--prefix", str(TOOLS_DIR / tool.name), "--no-fund", "--no-audit", f"{tool.source}@latest"]]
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
        _install_go(tool)
    elif tool.kind == "pip":
        need_venv(tool.name)
    elif tool.kind == "npm":
        need_node()
    elif tool.kind == "docker" and not shutil.which("docker"):
        if in_container():
            raise InstallError("ZAP runs in its own container, so it needs a native install of GhostRecon")
        need_docker()
    if tool.kind == "git" and not update:        # what an interrupted install left behind
        shutil.rmtree(TOOLS_DIR / tool.name, ignore_errors=True)
    env = tool_env()
    if tool.kind == "npm":
        env["PATH"] = f"{Path(node_binary()).parent}{os.pathsep}{env['PATH']}"
        (TOOLS_DIR / tool.name).mkdir(parents=True, exist_ok=True)
    if tool.kind == "gem":
        env["GEM_HOME"] = str(GEMS)
    for argv in commands(tool, update) if tool.kind != "go" else ():
        if tool.kind == "docker" and not docker_works():
            argv = as_root(argv)      # a normal user is usually not in the docker group
        run(argv, env)
    if tool.name == "nuclei":
        fetch_templates()
    if tool.name == "retire":
        fetch_retire_data()
    if tool.name == "wpscan":
        run([*tool.argv(), "--update"], env)      # it cannot scan without its database


def _install_go(tool):
    """Take the newest major version that still does what GhostRecon needs."""
    problem = None
    for source in go_sources(tool):
        try:
            run(["go", "install", source])
        except InstallError as error:
            problem = problem or error
            continue
        state, detail = check(tool)
        if state == "ok":
            return
        problem = InstallError(detail)
    raise problem


def fetch_retire_data():
    """Retire.js looks up its list of known flaws online. Keep a copy, so a scan does not depend on that."""
    names = set()
    for path in (TOOLS_DIR / "retire" / "node_modules" / "retire" / "lib").rglob("*.js"):
        names |= set(re.findall(r"jsrepository[\w-]*\.json", path.read_text(encoding="utf-8", errors="replace")))
    base = "https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/"
    problem = "its list was not found"
    for name in sorted(names, reverse=True) or ["jsrepository-v5.json"]:
        try:
            data = _fetch(base + name)
            json.loads(data)
        except (OSError, ValueError) as error:
            problem = str(error)
            continue
        RETIRE_DATA.write_bytes(data)
        return
    raise InstallError(f"could not download Retire.js's list of known flaws: {problem}")


def docker_works():
    return subprocess.run(["docker", "info"], capture_output=True).returncode == 0


def have_templates():
    return next(TEMPLATES.glob("**/*.yaml"), None) is not None


def fetch_templates():
    """nuclei can fail to download its templates and still exit 0, so check, then use git instead."""
    if not have_templates():
        shutil.rmtree(TEMPLATES, ignore_errors=True)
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


def log_unexpected():
    try:
        with (TOOLS_DIR / "install.log").open("a", encoding="utf-8") as log:
            traceback.print_exc(file=log)
    except OSError:
        pass            # for example a full disk, which the message on screen already names


reasons = {}           # tool -> why its last install or update failed


def explain(problem):
    """Say plainly when the cause is a source that cannot be reached, or one that is gone."""
    if re.search(r"could not resolve|connection (timed out|refused|reset)|network is unreachable|temporary failure|"
                 r"could not reach|"
                 r"unable to (get|fetch|access)|failed to fetch|timed? ?out|\b(403|407|429|50\d)\b|proxy", problem, re.I):
        return f"its source cannot be reached right now. {problem}"
    if re.search(r"\b404\b|not found|unable to locate package|no installation candidate|does not exist|"
                 r"no matching distribution|could not read username", problem, re.I):
        return f"its source no longer offers it for this system. {problem}"
    return problem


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
    except Exception as error:         # one tool must never stop the others
        problem = f"unexpected {type(error).__name__}: {error}"
        log_unexpected()
    state, detail = check_cmd()
    if problem is None and state == "ok":
        say(f"  [+] {name}: {detail}")
        return "updated" if present else "installed"
    problem = explain(problem or detail)
    reasons[name] = problem + (" (an older set-up still works)" if state == "ok" else "")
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
    reasons.clear()
    if (VENV / "pyvenv.cfg").exists():       # version 1.0.0 had one environment for everything
        shutil.rmtree(VENV, ignore_errors=True)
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
    everything = [name for name, result in results.items() if result == "failed"]
    failed = [name for name in everything if not is_optional(TOOLS[name])]
    count = {state: sum(r == state for r in results.values()) for state in ("present", "installed", "updated")}
    lines = [f"{count['present']} already installed, {count['installed']} newly installed, {count['updated']} updated, "
             f"{len(everything)} not available."]
    lines += [f"  {name}{' (optional)' if name not in failed else ''}: {reasons.get(name, 'unknown reason')}"
              for name in everything]
    say("\n" + "\n".join(lines))
    TOOLS_DIR.mkdir(exist_ok=True)
    (TOOLS_DIR / "install-summary.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    MARKER.touch()
    if failed:
        say("\n[!] You can scan now. A tool that is not available is skipped, and the report says why. To try again, "
            "run ./install.sh")
        return 1
    say("\n[+] All required tools are ready.")
    return 0


def check_go_path(edit_shell_rc=True, say=print):
    """Warn when Go's bin folder is not on PATH, and add it once to the shell's start-up file."""
    folder = str(gopath_bin())
    if folder in os.environ.get("PATH", "").split(os.pathsep):
        return
    say(f"\n[!] {folder} is not on your PATH. GhostRecon finds its tools anyway, but your shell will not.")
    line = f'export PATH="$PATH:{folder}"'
    if not edit_shell_rc:
        say(f"    To add it yourself: {line}")
        return
    files = [p for p in (Path.home() / ".bashrc", Path.home() / ".zshrc") if p.exists()]
    for path in files or [Path.home() / ".profile"]:
        text = path.read_text(encoding="utf-8", errors="surrogateescape") if path.exists() else ""
        if RC_START in text or line in text:
            say(f"    {path} already adds it. Open a new terminal to pick it up.")
            continue
        with path.open("a", encoding="utf-8") as rc:
            rc.write(("" if not text or text.endswith("\n") else "\n") + f"{RC_START}\n{line}\n{RC_END}\n")
        say(f"    Added it to {path}. Open a new terminal to pick it up.")


# --- doctor ---------------------------------------------------------------

def _fetch(url):
    with urllib.request.urlopen(url, timeout=60) as response:
        return response.read()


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
            if tool.source.startswith("git+"):
                return None                     # not on PyPI
            code = "import importlib.metadata as m, sys; print(m.version(sys.argv[1]))"
            installed = output(str(VENV / tool.name / "bin" / "python"), "-c", code, tool.source).strip()
            latest = _fetch_json(f"https://pypi.org/pypi/{tool.source}/json")["info"]["version"]
            return latest if _numbers(latest) > _numbers(installed) else ""
        if tool.kind == "npm":
            package = json.loads((TOOLS_DIR / tool.name / "node_modules" / tool.source / "package.json").read_text())
            latest = _fetch_json(f"https://registry.npmjs.org/{tool.source}/latest")["version"]
            return latest if _numbers(latest) > _numbers(package["version"]) else ""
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
        say(f"  [~] {gopath_bin()} is not on your PATH (GhostRecon finds its tools anyway)")
    if os.geteuid() != 0:
        say("  [~] Not running as root: nmap falls back to -sT and masscan is skipped")
    bad = [n for n, (state, _) in results.items() if state in ("missing", "broken") and not is_optional(TOOLS[n])]
    old = [n for n, (state, _) in results.items() if state == "outdated"]
    if bad:
        say(f"\n[!] {len(bad)} to fix: {', '.join(bad)}. Run ./install.sh")
    if old:
        say(f"\n[~] {len(old)} outdated: {', '.join(old)}. Run ./ghostrecon.sh --update-tools")
        say("    A tool stays outdated if its newest version needs a newer Python or Ruby than this system has.")
    if not bad and not old:
        say("\n[+] Every required tool works.")
    return 1 if bad else 0

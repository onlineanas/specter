"""The tool list: how to find, check, install and update each one."""
import functools
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from . import ROOT
from .runner import last_message

VENV = ROOT / "venv"        # one environment per Python tool, so their requirements cannot clash
TOOLS_DIR = ROOT / "tools"
TEMPLATES = TOOLS_DIR / "nuclei-templates"
GEMS = TOOLS_DIR / "gems"
RETIRE_DATA = TOOLS_DIR / "retire" / "vulnerabilities.json"
APT_GO = ("/usr/local/go/bin/go", *(f"/usr/lib/go-1.{n}/bin/go" for n in range(60, 20, -1)))
MIN_NODE = (20, 19)          # what Retire.js needs today; the installer fetches the newest long-term version


def _go_version(path):
    try:
        out = subprocess.run([path, "env", "GOVERSION"], capture_output=True, text=True, timeout=20,
                             env={**os.environ, "GOTOOLCHAIN": "local"}, cwd="/").stdout
        return tuple(int(n) for n in re.findall(r"\d+", out)[:2])
    except (OSError, subprocess.TimeoutExpired):
        return ()


@functools.lru_cache(None)
def go_binary():
    """A Go that can fetch newer toolchains by itself (1.21+), or None."""
    for path in (shutil.which("go"), *APT_GO):
        if path and os.path.exists(path) and _go_version(path) >= (1, 21):
            return path
    return None


@functools.lru_cache(None)
def gopath_bin():
    go = go_binary()
    if go:
        out = subprocess.run([go, "env", "GOPATH"], capture_output=True, text=True, cwd="/").stdout.strip()
        if out:
            return Path(out.split(os.pathsep)[0]) / "bin"
    return Path.home() / "go" / "bin"


@functools.lru_cache(None)
def go_dirs():
    dirs = [gopath_bin()]
    if os.environ.get("SUDO_USER"):      # tools installed before switching to sudo
        dirs.append(Path(os.path.expanduser("~" + os.environ["SUDO_USER"])) / "go" / "bin")
    return dirs


@functools.lru_cache(None)
def node_binary():
    """A Node.js that is new enough and comes with npm, or None."""
    for path in (str(TOOLS_DIR / "node" / "bin" / "node"), shutil.which("node")):
        if not path or not os.access(path, os.X_OK) or not (Path(path).parent / "npm").exists():
            continue
        try:
            out = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=20, cwd="/").stdout
        except (OSError, subprocess.TimeoutExpired):
            continue
        if tuple(int(n) for n in re.findall(r"\d+", out)[:2]) >= MIN_NODE:
            return path
    return None


def tool_env():
    """Environment for every child process. Only this process's PATH changes."""
    env = dict(os.environ)
    extra = [str(d) for d in go_dirs()] + [str(TOOLS_DIR / "bin")]
    if go_binary():
        extra.append(str(Path(go_binary()).parent))
    path = [p for p in env.get("PATH", "/usr/bin:/bin").split(os.pathsep) if p]
    env["PATH"] = os.pathsep.join(dict.fromkeys(extra + path))
    env["GOTOOLCHAIN"] = "auto"
    env["PYTHONWARNINGS"] = "ignore"
    env["GIT_TERMINAL_PROMPT"] = "0"       # GitHub asks for a login when a repository is gone: fail instead of waiting
    return env


@dataclass(frozen=True)
class Tool:
    name: str
    kind: str                 # go | pip | apt | git | gem | npm | docker
    source: str               # module path, package or repository
    check: tuple              # arguments that make the tool print its version or help
    expect: str               # pattern that proves the output is really this tool
    binary: str = ""
    packages: tuple = ()      # apt packages needed first
    optional: bool = False
    options: tuple = ()       # options that GhostRecon uses: a later version may drop or rename one
    help: tuple = ("-h",)     # arguments that list the options
    runner: str = ""          # interpreter that starts it, for scripts that need a certain one
    extra: tuple = ()         # further Python packages it needs

    @property
    def executable(self):
        return self.binary or self.name

    def find(self):
        """Path of the installed tool, or None."""
        if self.kind == "go":
            for folder in go_dirs():
                if os.access(folder / self.executable, os.X_OK):
                    return str(folder / self.executable)
        if self.kind == "pip":        # never the system copy
            path = VENV / self.name / "bin" / self.executable
            return str(path) if os.access(path, os.X_OK) else None
        if self.kind == "git":
            path = TOOLS_DIR / self.name / self.executable
            if os.access(path, os.R_OK):
                return str(path)
        if self.kind == "npm":
            path = TOOLS_DIR / self.name / "node_modules" / ".bin" / self.executable
            return str(path) if path.exists() and node_binary() else None
        if self.kind == "gem" and os.access(TOOLS_DIR / "bin" / self.executable, os.X_OK):
            return str(TOOLS_DIR / "bin" / self.executable)
        return shutil.which(self.executable)

    def argv(self):
        path = self.find()
        if path and path.endswith(".py"):
            return [sys.executable, path]
        if path and self.kind == "npm":
            return [node_binary(), path]
        if path and self.name == "joomscan":
            return ["perl", "-I", str(ROOT / "ghostrecon" / "perl"), "-MStayInScope", path]
        if path and self.runner and os.access(self.runner, os.X_OK):
            return [self.runner, path]
        return [path] if path else None


TOOLS = {tool.name: tool for tool in (
    # Recon
    Tool("whois", "apt", "whois", ("--version",), r"Version \d"),
    Tool("subfinder", "go", "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
         ("-version",), r"Current Version", options=("-d", "-rl", "-t", "-duc", "-silent", "-o")),
    # The one tool that stays on a major version: v5 needs a server running in the background.
    Tool("amass", "go", "github.com/owasp-amass/amass/v4/...@master", ("-version",), r"\bv?4\.\d",
         options=("-passive", "-d", "-timeout", "-nocolor", "-dir", "-o"), help=("enum", "-h")),
    Tool("assetfinder", "go", "github.com/tomnomnom/assetfinder@latest", ("-h",), r"subs-only"),
    Tool("theharvester", "pip", "git+https://github.com/laramies/theHarvester.git", ("-h",),
         r"theHarvester", binary="theHarvester", packages=("git",)),
    Tool("paramspider", "pip", "git+https://github.com/devanshbatham/ParamSpider.git", ("-h",), r"--domain",
         packages=("git",), options=("-d",)),
    Tool("dnsx", "go", "github.com/projectdiscovery/dnsx/cmd/dnsx@latest", ("-version",), r"Current Version",
         options=("-l", "-a", "-resp", "-json", "-rl", "-t", "-duc", "-silent", "-o")),
    # The Python library httpx also installs a command called httpx.
    Tool("httpx", "go", "github.com/projectdiscovery/httpx/cmd/httpx@latest", ("-version",), r"Current Version",
         options=("-l", "-json", "-status-code", "-title", "-tech-detect", "-rl", "-threads", "-o")),
    Tool("whatweb", "apt", "whatweb", ("--version",), r"WhatWeb version", runner="/usr/bin/ruby",
         options=("--follow-redirect", "--log-json", "--no-errors"), help=("--help",)),
    Tool("wafw00f", "pip", "wafw00f", ("--version",), r"version of WAFW00F", options=("-a", "-r", "-f", "-o")),
    # Port/service
    Tool("masscan", "apt", "masscan", ("--version",), r"Masscan version"),
    Tool("nmap", "apt", "nmap", ("--version",), r"Nmap version"),
    # SSL/TLS
    Tool("testssl", "git", "https://github.com/testssl/testssl.sh.git", ("--version",), r"testssl",
         binary="testssl.sh", packages=("git", "bsdextrautils", "dnsutils", "openssl"),
         options=("--jsonfile", "--warnings", "--openssl"), help=("--help",)),
    Tool("sslyze", "pip", "sslyze", ("--help",), r"--json_out", options=("--json_out", "--slow_connection")),
    # Paths and parameters
    Tool("katana", "go", "github.com/projectdiscovery/katana/cmd/katana@latest", ("-version",), r"Current version",
         options=("-u", "-d", "-jc", "-kf", "-fs", "-cs", "-dr", "-rl", "-ct", "-jsonl", "-or", "-ob", "-o")),
    Tool("ffuf", "go", "github.com/ffuf/ffuf/v2@latest", ("-V",), r"ffuf version",
         options=("-u", "-w", "-rate", "-t", "-ac", "-of", "-o", "-noninteractive")),
    Tool("gobuster", "go", "github.com/OJ/gobuster/v3@latest", ("--version",), r"gobuster|3\.\d+|GOOS",
         options=("--delay", "--no-progress", "--no-color"), help=("dir", "--help")),
    Tool("dirsearch", "pip", "dirsearch", ("--version",), r"dirsearch v?\d", options=("--max-rate", "--no-color")),
    Tool("arjun", "pip", "arjun", ("-h",), r"--disable-redirects", options=("--rate-limit", "-oJ", "-i", "-t")),
    # Vulnerabilities
    Tool("nuclei", "go", "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest", ("-version",),
         r"Nuclei Engine Version",
         options=("-l", "-ud", "-rl", "-c", "-etags", "-ni", "-duc", "-dr", "-jsonl", "-o")),
    Tool("retire", "npm", "retire", ("--version",), r"^\d+\.\d+",
         options=("--path", "--jsrepo", "--outputformat", "--outputpath"), help=("--help",)),
    Tool("gitleaks", "go", "github.com/zricethezav/gitleaks/v8@latest", ("dir", "--help"), r"--report-path",
         options=("--report-format", "--exit-code", "--redact"), help=("dir", "--help")),
    Tool("nikto", "apt", "nikto", ("-Version",), r"Nikto"),
    Tool("zap", "docker", "ghcr.io/zaproxy/zaproxy:stable", ("-h",), r"zap-baseline", binary="zap-baseline.py"),
    Tool("wpscan", "gem", "wpscan", ("--version",), r"Current Version|\d+\.\d+\.\d+",
         packages=("ruby-full", "build-essential", "libcurl4-openssl-dev", "libffi-dev", "zlib1g-dev", "libyaml-dev")),
    # cement, which droopescan is built on, needs two modules that Python 3.12 removed.
    Tool("droopescan", "pip", "droopescan", ("scan", "--help"), r"--enumerate", optional=True,
         extra=("zombie-imp", "setuptools"),
         options=("--no-follow-redirects", "--hide-progressbar"), help=("scan", "--help")),
    Tool("joomscan", "git", "https://github.com/OWASP/joomscan.git", ("--version",), r"Version : \d", optional=True,
         binary="joomscan.pl", packages=("git", "perl", "libwww-perl", "liblwp-protocol-https-perl")),
    Tool("w3af", "git", "https://github.com/andresriancho/w3af.git", ("--version",), r"w3af",
         binary="w3af_console", optional=True),
    # Exploitation
    Tool("sqlmap", "pip", "sqlmap", ("--version",), r"^\d+\.\d+", options=("--batch", "--crawl", "--forms", "--output-dir"),
         help=("-hh",)),
    Tool("dalfox", "go", "github.com/hahwul/dalfox/v2@latest", ("version",), r"v\d+\.\d",
         options=("--delay", "--skip-headless", "--format"), help=("file", "--help")),
    Tool("commix", "git", "https://github.com/commixproject/commix.git", ("--version",), r"v?\d+\.\d+",
         binary="commix.py"),
)}


def missing_options(tool, argv, env):
    """Options that GhostRecon uses and the tool's help no longer lists."""
    if not tool.options:
        return []
    try:
        result = subprocess.run(argv + list(tool.help), stdin=subprocess.DEVNULL, capture_output=True, text=True,
                                errors="replace", timeout=60, env=env, cwd="/")
    except (OSError, subprocess.TimeoutExpired):
        return []
    text = re.sub(r"\x1b\[[0-9;]*m", "", result.stdout + result.stderr)
    return [option for option in tool.options if not re.search(rf"(?<![\w-]){re.escape(option)}(?![\w-])", text)]


def check(tool, env=None, zap_image=None):
    """Return (state, detail) where state is ok, missing or broken."""
    env = env or tool_env()
    if tool.kind == "docker" and not tool.find():
        image = zap_image or tool.source
        if not shutil.which("docker"):
            return "missing", "Docker is not installed"
        result = subprocess.run(["docker", "image", "inspect", "-f", "{{.Id}}", image],
                                capture_output=True, text=True, env=env)
        if result.returncode == 0:
            return "ok", image
        error = result.stderr.strip()
        if "permission denied" in error:
            return "broken", "no access to Docker: run with sudo, or add your user to the docker group"
        if "connect to" in error.lower():
            return "broken", "the Docker service is not running"
        return "missing", f"image {image} is not downloaded"
    argv = tool.argv()
    if not argv:
        return "missing", "not installed"
    if tool.kind == "gem":
        env = {**env, "GEM_HOME": str(GEMS)}
    try:
        result = subprocess.run(argv + list(tool.check), stdin=subprocess.DEVNULL, capture_output=True,
                                text=True, errors="replace", timeout=60, env=env, cwd="/")
    except (OSError, subprocess.TimeoutExpired) as error:
        return "broken", f"{argv[-1]} does not run: {type(error).__name__}"
    output = re.sub(r"\x1b\[[0-9;]*m", "", result.stdout + result.stderr)
    # The output decides, not the exit code: masscan and nikto exit non-zero here even when healthy.
    if not re.search(tool.expect, output, re.M) or "Traceback (most recent call last)" in output:
        if "No module named" in output or "ModuleNotFoundError" in output:
            return "broken", f"does not work with this Python version: {last_message(output)}"
        return "broken", f"{argv[-1]} gave unexpected output: {last_message(output)}"
    dropped = missing_options(tool, argv, env)
    if dropped:
        return "broken", f"this version no longer has {', '.join(dropped)}, which GhostRecon uses"
    number = r"v?\d+\.\d+(?:\.\d+)?[\w-]*"
    version = re.search(rf"[Vv]ersion:? ({number})", output) or re.search(f"({number})", output)
    return "ok", f"{version.group(1) if version and tool.check != ('-h',) else 'installed'} ({argv[-1]})"

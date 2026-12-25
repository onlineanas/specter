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

VENV = ROOT / "venv"
TOOLS_DIR = ROOT / "tools"
TEMPLATES = TOOLS_DIR / "nuclei-templates"
GEMS = TOOLS_DIR / "gems"
APT_GO = ("/usr/local/go/bin/go", *(f"/usr/lib/go-1.{n}/bin/go" for n in range(30, 20, -1)))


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


def tool_env():
    """Environment for every child process. Only this process's PATH changes."""
    env = dict(os.environ)
    extra = [str(d) for d in go_dirs()] + [str(VENV / "bin"), str(TOOLS_DIR / "bin")]
    if go_binary():
        extra.append(str(Path(go_binary()).parent))
    path = [p for p in env.get("PATH", "/usr/bin:/bin").split(os.pathsep) if p]
    env["PATH"] = os.pathsep.join(dict.fromkeys(extra + path))
    env["GOTOOLCHAIN"] = "auto"
    env["PYTHONWARNINGS"] = "ignore"
    return env


@dataclass(frozen=True)
class Tool:
    name: str
    kind: str                 # go | pip | apt | git | gem | docker
    source: str               # module path, package or repository
    check: tuple              # arguments that make the tool print its version or help
    expect: str               # pattern that proves the output is really this tool
    binary: str = ""
    packages: tuple = ()      # apt packages needed first
    optional: bool = False

    @property
    def executable(self):
        return self.binary or self.name

    def find(self):
        """Path of the installed tool, or None."""
        if self.kind == "go":
            for folder in go_dirs():
                if os.access(folder / self.executable, os.X_OK):
                    return str(folder / self.executable)
        if self.kind == "pip":        # never the system copy: Python tools live in the venv
            path = VENV / "bin" / self.executable
            return str(path) if os.access(path, os.X_OK) else None
        if self.kind == "git":
            path = TOOLS_DIR / self.name / self.executable
            if os.access(path, os.R_OK):
                return str(path)
        if self.kind == "gem" and os.access(TOOLS_DIR / "bin" / self.executable, os.X_OK):
            return str(TOOLS_DIR / "bin" / self.executable)
        return shutil.which(self.executable)

    def argv(self):
        path = self.find()
        if path and path.endswith(".py"):
            return [sys.executable, path]
        return [path] if path else None


TOOLS = {tool.name: tool for tool in (
    # Recon
    Tool("whois", "apt", "whois", ("--version",), r"Version \d"),
    Tool("subfinder", "go", "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
         ("-version",), r"Current Version"),
    # v5 replaced the command line with a client/server design, so v4 is required.
    Tool("amass", "go", "github.com/owasp-amass/amass/v4/...@master", ("-version",), r"\bv?4\.\d"),
    Tool("assetfinder", "go", "github.com/tomnomnom/assetfinder@latest", ("-h",), r"subs-only"),
    Tool("theharvester", "pip", "git+https://github.com/laramies/theHarvester.git", ("-h",),
         r"theHarvester", binary="theHarvester", packages=("git",)),
    Tool("dnsx", "go", "github.com/projectdiscovery/dnsx/cmd/dnsx@latest", ("-version",), r"Current Version"),
    # The Python library httpx also installs a command called httpx.
    Tool("httpx", "go", "github.com/projectdiscovery/httpx/cmd/httpx@latest", ("-version",), r"Current Version"),
    # Port/service
    Tool("masscan", "apt", "masscan", ("--version",), r"Masscan version"),
    Tool("nmap", "apt", "nmap", ("--version",), r"Nmap version"),
    # SSL/TLS
    Tool("testssl", "git", "https://github.com/testssl/testssl.sh.git", ("--version",), r"testssl",
         binary="testssl.sh", packages=("git", "bsdextrautils", "dnsutils", "openssl")),
    # Paths and parameters
    Tool("ffuf", "go", "github.com/ffuf/ffuf/v2@latest", ("-V",), r"ffuf version"),
    Tool("gobuster", "go", "github.com/OJ/gobuster/v3@latest", ("--version",), r"gobuster|3\.\d+|GOOS"),
    Tool("dirsearch", "pip", "dirsearch", ("--version",), r"dirsearch v?\d"),
    Tool("arjun", "pip", "arjun", ("-h",), r"--disable-redirects"),
    # Vulnerabilities
    Tool("nuclei", "go", "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest", ("-version",),
         r"Nuclei Engine Version"),
    Tool("nikto", "apt", "nikto", ("-Version",), r"Nikto"),
    Tool("zap", "docker", "ghcr.io/zaproxy/zaproxy:stable", ("-h",), r"zap-baseline", binary="zap-baseline.py"),
    Tool("wpscan", "gem", "wpscan", ("--version",), r"Current Version|\d+\.\d+\.\d+",
         packages=("ruby-full", "build-essential", "libcurl4-openssl-dev", "libffi-dev", "zlib1g-dev", "libyaml-dev")),
    Tool("w3af", "git", "https://github.com/andresriancho/w3af.git", ("--version",), r"w3af",
         binary="w3af_console", optional=True),
    # Exploitation
    Tool("sqlmap", "pip", "sqlmap", ("--version",), r"^\d+\.\d+"),
    Tool("dalfox", "go", "github.com/hahwul/dalfox/v2@latest", ("version",), r"v2\.\d"),
    Tool("commix", "git", "https://github.com/commixproject/commix.git", ("--version",), r"v?\d+\.\d+",
         binary="commix.py"),
)}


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
        from .runner import last_message
        return "broken", f"{argv[-1]} gave unexpected output: {last_message(output)}"
    number = r"v?\d+\.\d+(?:\.\d+)?[\w-]*"
    version = re.search(rf"[Vv]ersion:? ({number})", output) or re.search(f"({number})", output)
    return "ok", f"{version.group(1) if version and tool.check != ('-h',) else 'installed'} ({argv[-1]})"

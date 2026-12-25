"""Every scan phase: what command it runs, when it applies, and what it leaves for later phases."""
import http.client
import ipaddress
import json
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
from dataclasses import dataclass, field
from functools import partial
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit

from . import ROOT, runner
from .report import load_json, load_json_lines
from .scope import is_ip, registrable_domain
from .tools import GEMS, TEMPLATES, TOOLS, tool_env

SUBDIRS = ("recon", "nmap", "ssl", "dir", "param", "vuln", "exploit", "exploit/sqlmap", "logs", "report")
NMAP_SCRIPTS = "http-methods,http-security-headers,ssl-enum-ciphers,ssl-cert,http-title"
NO_REDIRECTS = Path(__file__).resolve().parent / "nse" / "no-redirects.nse"
MAX_URLS = 20


class Skip(Exception):
    def __init__(self, reason, status=runner.ERROR):
        super().__init__(reason)
        self.reason, self.status = reason, status


@dataclass
class Context:
    target: object
    scope: object
    config: dict
    dir: Path
    is_root: bool
    slowloris: bool = False
    dry_run: bool = False
    runner: object = None
    addresses: list = field(default_factory=list)
    problem: str = ""            # why the target cannot be reached at all
    web_problem: str = ""        # why the target has no usable web server
    tls_port: int | None = None
    body: str = ""
    links: list = field(default_factory=list)       # same-host URLs with parameters
    open_ports: list = field(default_factory=list)
    zap_share: str = ""

    @property
    def rates(self):
        return self.config["rate_limits"][self.config["scan_intensity"]]

    @property
    def rate(self):
        return self.rates["ffuf_rate"]

    @property
    def threads(self):
        return self.rates["global_concurrency"]

    def timeout(self, phase):
        return self.config["timeouts"].get(phase, self.config["timeouts"]["default"])

    def path(self, name):
        return str(self.dir / name)

    def seconds_between_requests(self):
        """For gobuster, whose delay applies to each thread separately."""
        return self.threads / self.rate


# --- preflight ------------------------------------------------------------

class _Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.found = []

    def handle_starttag(self, tag, attrs):
        for name, value in attrs:
            if name in ("href", "src", "action") and value:
                self.found.append(value)


def _fetch(target, address):
    """One GET without following redirects. Certificate errors are findings, not blockers."""
    if target.scheme == "https":
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        connection = http.client.HTTPSConnection(address, target.port, timeout=10, context=context)
        raw = socket.create_connection((address, target.port), timeout=10)
        name = None if is_ip(target.host) else target.host
        connection.sock = context.wrap_socket(raw, server_hostname=name)
    else:
        connection = http.client.HTTPConnection(address, target.port, timeout=10)
    try:
        path = target.path + (f"?{target.query}" if target.query else "")
        connection.request("GET", path, headers={"Host": target.netloc, "User-Agent": "Specter"})
        response = connection.getresponse()
        return response.status, response.getheader("Location"), response.read(1_000_000).decode("utf-8", "replace")
    finally:
        connection.close()


def _port_open(address, port):
    try:
        socket.create_connection((address, port), timeout=5).close()
        return True
    except OSError:
        return False


def preflight(ctx, say=print):
    """Resolve the target, find its web server and check where it redirects."""
    target, log = ctx.target, ctx.runner.log
    try:
        infos = socket.getaddrinfo(target.host, None, type=socket.SOCK_STREAM)
        ctx.addresses = list(dict.fromkeys(info[4][0] for info in infos))
    except OSError as error:
        ctx.problem = f"target unreachable: {target.host} does not resolve ({error.strerror or error})"
        say(f"  [!] {ctx.problem}")
        return
    log(f"{target.host} resolves to {', '.join(ctx.addresses)}")
    say(f"  [+] {target.host} resolves to {', '.join(ctx.addresses)}")

    options = [target.scheme] if target.scheme else ["https", "http"]
    failure = None
    for scheme in options:
        target.scheme = scheme
        for address in ctx.addresses:
            try:
                status, location, ctx.body = _fetch(target, address)
                failure = None
                break
            except (OSError, http.client.HTTPException) as error:
                failure = getattr(error, "strerror", None) or str(error) or type(error).__name__
        if failure is None:
            break
    if failure is not None:
        if len(options) > 1:
            target.scheme = None
        ctx.web_problem = f"no web server answered at {target.netloc} ({failure})"
        say(f"  [!] {ctx.web_problem}")
    else:
        say(f"  [+] {target.url} answered with HTTP {status}")
        if location:
            _check_redirect(ctx, location, say)
        _collect_links(ctx)
    if target.scheme == "https" and failure is None:
        ctx.tls_port = target.port
    elif any(_port_open(address, 443) for address in ctx.addresses):
        ctx.tls_port = 443


def _check_redirect(ctx, location, say):
    destination = urljoin(ctx.target.url, location)
    host = urlsplit(destination).hostname or ""
    if not ctx.scope.contains(host):
        ctx.runner.out_of_scope(host or destination, "redirect from the target")
        say(f"  [-] The target redirects to {host}, which is out of scope. Not following it.")
    elif host != ctx.target.host:
        say(f"  [i] The target redirects to {host}, which is in scope. To scan it in depth, run Specter on it.")
    else:
        moved = type(ctx.target).parse(destination)
        ctx.runner.log(f"same-host redirect: {ctx.target.url} -> {moved.url}")
        if moved.scheme != ctx.target.scheme or moved.port != ctx.target.port:
            say(f"  [i] The target redirects to {moved.url}, using that address.")
            ctx.target = moved
        try:
            _, _, body = _fetch(moved, ctx.addresses[0])
            ctx.body += body
        except (OSError, http.client.HTTPException) as error:
            ctx.runner.log(f"could not read {moved.url}: {error}")


def _collect_links(ctx):
    parser = _Links()
    parser.feed(ctx.body)
    for link in parser.found:
        try:
            url = urljoin(ctx.target.url, link)
            parts = urlsplit(url)
        except ValueError:
            continue
        if parts.scheme not in ("http", "https") or not parts.hostname:
            continue
        if not ctx.scope.contains(parts.hostname):
            ctx.runner.out_of_scope(parts.hostname, "link on the target page")
        elif parts.netloc == urlsplit(ctx.target.url).netloc and parts.query:
            url = parts._replace(fragment="").geturl()
            if url not in ctx.links and len(ctx.links) < MAX_URLS:
                ctx.links.append(url)


# --- helpers for the command builders --------------------------------------

def need_domain(ctx):
    host = ctx.target.host
    if is_ip(host) or "." not in host:
        raise Skip(f"needs a public domain name, and the target is {host}")
    return ctx.scope.entry


def write_lines(ctx, name, lines):
    path = ctx.dir / name
    if not ctx.dry_run:
        path.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")
    return str(path)


def discovered_hosts(ctx):
    """In-scope subdomains found so far. Anything out of scope is logged and dropped."""
    found = {}
    for source, name in (("subfinder", "subfinder.txt"), ("amass", "amass.txt"), ("assetfinder", "assetfinder.txt")):
        path = ctx.dir / "recon" / name
        if path.exists():
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                found.setdefault(line.strip(), source)
    harvest = load_json(ctx.dir / "recon" / "theharvester.json")
    if isinstance(harvest, dict):
        for host in harvest.get("hosts") or []:
            found.setdefault(str(host).split(":")[0], "theharvester")
    hosts = []
    for name, source in found.items():
        host = name.lower().removeprefix("*.").rstrip(".")
        if not re.fullmatch(r"[a-z0-9_-]+(\.[a-z0-9_-]+)+", host) or host == ctx.target.host:
            continue
        if ctx.scope.contains(host):
            hosts.append(host)
        else:
            ctx.runner.out_of_scope(host, source)
    return sorted(set(hosts))


def live_urls(ctx):
    """In-scope web servers that httpx confirmed, besides the target itself."""
    urls = [row.get("url", "") for row in load_json_lines(ctx.dir / "recon" / "httpx.json")]
    own = ctx.target.netloc
    return [u for u in dict.fromkeys(urls) if ctx.scope.contains_url(u) and urlsplit(u).netloc != own]


def in_scope_urls(ctx, urls):
    kept = []
    for url in dict.fromkeys(urls):
        if ctx.scope.contains_url(url):
            kept.append(url)
        else:
            ctx.runner.out_of_scope(urlsplit(url).hostname or url, "scan results")
    return kept[:MAX_URLS]


def pages(ctx):
    """The target plus the pages that path discovery found."""
    urls = [ctx.target.url]
    results = (load_json(ctx.dir / "dir" / "ffuf.json") or {}).get("results") or []
    urls += [r["url"] for r in results if r.get("status") == 200 and r.get("url")]
    return in_scope_urls(ctx, urls)


def exploit_urls(ctx):
    """URLs with parameters, from the page's links and from arjun."""
    urls = [ctx.target.url, *ctx.links]
    found = load_json(ctx.dir / "param" / "arjun.json")
    if isinstance(found, dict):
        for url, data in found.items():
            if isinstance(data, dict) and data.get("params") and data.get("method", "GET") == "GET":
                known = [k for k, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)]
                extra = urlencode({p: "1" for p in data["params"] if p not in known})
                urls.append(url + ("&" if "?" in url else "?") + extra if extra else url)
    return in_scope_urls(ctx, urls)


def same_host_pattern(ctx):
    return rf"^https?://{re.escape(ctx.target.netloc)}(/|\?|$)"


def wordlist(ctx):
    path = Path(ctx.config["wordlist"])
    path = path if path.is_absolute() else ROOT / path
    if not path.is_file():
        raise Skip(f"wordlist not found: {path}")
    return str(path)


def zap_container(ctx):
    return "specter-zap-" + ctx.dir.name.lower()


# --- command builders. Each returns the arguments that follow the tool's own name ---

def whois(ctx):
    host = ctx.target.host
    if not is_ip(host):
        return [registrable_domain(need_domain(ctx))]
    if not ipaddress.ip_address(host).is_global:
        raise Skip(f"{host} is a private address with no public registration")
    return [host]


def subfinder(ctx):
    return ["-d", need_domain(ctx), "-rl", str(ctx.rate), "-t", str(ctx.threads), "-duc", "-silent",
            "-o", ctx.path("recon/subfinder.txt")]


def amass(ctx):
    minutes = max(1, ctx.timeout("amass") // 60 - 1)
    return ["enum", "-passive", "-d", need_domain(ctx), "-timeout", str(minutes), "-nocolor",
            "-dir", ctx.path("recon/.amass"), "-o", ctx.path("recon/amass.txt")]


def assetfinder(ctx):
    return ["-subs-only", need_domain(ctx)]


def theharvester(ctx):
    return ["-d", need_domain(ctx), "-b", "crtsh,certspotter,duckduckgo,hackertarget,otx,rapiddns",
            "-f", ctx.path("recon/theharvester")]


def dnsx(ctx):
    hosts = [] if is_ip(ctx.target.host) else [ctx.target.host]
    hosts += [] if ctx.dry_run else discovered_hosts(ctx)
    if not hosts:
        raise Skip("the target is an IP address, so there are no names to resolve")
    return ["-l", write_lines(ctx, "recon/hosts_in_scope.txt", hosts), "-a", "-resp", "-json",
            "-rl", str(ctx.rate), "-t", str(ctx.threads), "-duc", "-silent", "-o", ctx.path("recon/dnsx.json")]


def httpx(ctx):
    hosts = [ctx.target.url] + ([] if ctx.dry_run else discovered_hosts(ctx))
    return ["-l", write_lines(ctx, "recon/web_in_scope.txt", hosts), "-json", "-status-code", "-title",
            "-tech-detect", "-rl", str(ctx.rate), "-threads", str(ctx.threads), "-duc", "-silent",
            "-o", ctx.path("recon/httpx.json")]


def masscan(ctx):
    if not ctx.is_root:
        raise Skip("needs raw sockets: run Specter with sudo to include it")
    address = next(iter(ctx.addresses), "<resolved IP>")
    if address.startswith("127.") or address == "::1":
        raise Skip("cannot scan the local machine (it bypasses the loopback interface)")
    return [address, "-p1-65535", "--rate", str(ctx.rates["masscan_rate"]), "--wait", "5",
            "-oJ", ctx.path("nmap/masscan.json")]


def scan_ports(ctx):
    ports = {p.strip() for p in str(ctx.config["ports"]).split(",") if p.strip()}
    ports |= {str(ctx.target.port), *map(str, ctx.open_ports)}
    return ",".join(sorted(ports, key=lambda p: int(p.split("-")[0])))


def _nmap(ctx, ports, scripts, output):
    # The preflight check already proved the host is up, so -Pn avoids a false "host down".
    return ["-sS" if ctx.is_root else "-sT", "-sV", "-Pn", f"-{ctx.rates['nmap_timing']}",
            *(["-6"] if ":" in ctx.target.host else []), "-p", ports,
            "--script", f"{NO_REDIRECTS},{scripts}",
            "-oA", ctx.path(output), ctx.target.host]


def nmap(ctx):
    return _nmap(ctx, scan_ports(ctx), NMAP_SCRIPTS, "nmap/nmap_scan")


def slowloris_check(ctx):
    if not ctx.slowloris:
        raise Skip("not confirmed: this check holds connections open like a denial-of-service attack",
                   runner.BY_USER)
    return _nmap(ctx, str(ctx.target.port), "http-slowloris-check", "nmap/slowloris_check")


def testssl(ctx):
    if not ctx.dry_run and not ctx.tls_port:
        raise Skip("the target does not offer HTTPS")
    host = f"[{ctx.target.host}]" if ":" in ctx.target.host else ctx.target.host
    return ["--warnings", "batch", "--color", "0", "--ip", "one", "--connect-timeout", "10",
            "--openssl-timeout", "10", "--jsonfile", ctx.path("ssl/testssl_result.json"),
            f"{host}:{ctx.tls_port or ctx.target.port}"]


def ffuf(ctx):
    return ["-u", ctx.target.base + "FUZZ", "-w", wordlist(ctx), "-rate", str(ctx.rate), "-t", str(ctx.threads),
            "-ac", "-noninteractive", "-of", "json", "-o", ctx.path("dir/ffuf.json")]


def gobuster(ctx):
    return ["dir", "-u", ctx.target.base, "-w", wordlist(ctx), "-t", str(ctx.threads),
            "--delay", f"{int(ctx.seconds_between_requests() * 1000)}ms", "-k", "--no-progress", "--no-color",
            "-o", ctx.path("dir/gobuster.txt")]


def dirsearch(ctx):
    output = ctx.path("dir/dirsearch.json")
    # 0.4.x, the newest release for Python 3.10, spells the format option differently.
    old = not ctx.dry_run and "--output-formats" not in _help_text(TOOLS["dirsearch"])
    return ["-u", ctx.target.base, "-w", wordlist(ctx), "-t", str(ctx.threads), "--max-rate", str(ctx.rate),
            *(["--format", "json"] if old else ["-O", "json"]), "-o", output, "--no-color"]


def _help_text(tool):
    argv = tool.argv()
    if not argv:
        return ""
    return subprocess.run([*argv, "-h"], capture_output=True, text=True, env=tool_env(), cwd="/").stdout


def arjun(ctx):
    urls = [ctx.target.url] if ctx.dry_run else pages(ctx)
    return ["-i", write_lines(ctx, "param/urls.txt", urls), "-t", str(ctx.threads),
            "--rate-limit", str(ctx.rate), "--disable-redirects", "-oJ", ctx.path("param/arjun.json")]


def nuclei(ctx):
    urls = [ctx.target.url] + ([] if ctx.dry_run else live_urls(ctx))
    return ["-l", write_lines(ctx, "vuln/urls.txt", urls), "-ud", str(TEMPLATES),
            "-rl", str(ctx.rates["nuclei_rate_limit"]), "-c", str(ctx.threads), "-etags", "dos,intrusive,bruteforce",
            *([] if ctx.config["nuclei_interactsh"] else ["-ni"]), "-duc", "-nc", "-or", "-dr",
            "-jsonl", "-o", ctx.path("vuln/nuclei.json")]


def nikto(ctx):
    return ["-h", ctx.target.url, "-Format", "txt", "-output", ctx.path("vuln/nikto.txt"), "-ask", "no",
            "-nointeractive", "-Pause", f"{1 / ctx.rate:.3f}",
            "-Tuning", "x6"]                          # everything except denial of service


def zap(ctx):
    minutes = str(max(1, ctx.timeout("zap") // 60 - 3))
    options = ["-t", ctx.target.url, "-J", "zap_baseline.json", "-m", "2", "-T", minutes, "-I",
               "-z", "-silent"]               # no telemetry or add-on downloads during a client's scan
    if not ctx.dry_run and TOOLS["zap"].find():
        return [TOOLS["zap"].find(), *options]
    share = "<temporary folder>" if ctx.dry_run else ctx.zap_share
    return ["docker", "run", "--rm", "--name", zap_container(ctx), "--network", "host",
            "-v", f"{share}:/zap/wrk:rw", ctx.config["zap_image"], "zap-baseline.py", *options]


def wpscan(ctx):
    if not ctx.dry_run:
        tech = json.dumps([row.get("tech") for row in load_json_lines(ctx.dir / "recon" / "httpx.json")
                           if urlsplit(row.get("url", "")).hostname == ctx.target.host])
        if "wordpress" not in tech.lower() and not re.search(r"/wp-(content|includes|json)\b", ctx.body):
            raise Skip("WordPress was not detected on the target")
    return ["--url", ctx.target.base, "--format", "json", "-o", ctx.path("vuln/wpscan.json"), "--no-banner",
            "--no-update" if (Path.home() / ".wpscan" / "db").is_dir() else "--update",
            "-t", str(ctx.threads), "--throttle", str(int(1000 / ctx.rate)),
            "--ignore-main-redirect", "--disable-tls-checks"]


def w3af(ctx):
    script = ["plugins", "audit all", "crawl web_spider", "output console, text_file", "output config text_file",
              f"set output_file {ctx.path('vuln/w3af.txt')}", "back", "back", "target",
              f"set target {ctx.target.url}", "back", "start", "exit"]
    return ["-s", write_lines(ctx, "vuln/w3af_script.txt", script)]


def sqlmap(ctx):
    urls = [ctx.target.url] if ctx.dry_run else exploit_urls(ctx)
    return ["-m", write_lines(ctx, "exploit/urls.txt", urls), "--batch", "--crawl", "2", "--forms",
            "--scope", same_host_pattern(ctx), "--ignore-redirects", "--answers", "follow=N",
            "--delay", f"{1 / ctx.rate:.3f}", "--disable-coloring", "--output-dir", ctx.path("exploit/sqlmap")]


def dalfox(ctx):
    urls = [ctx.target.url] if ctx.dry_run else exploit_urls(ctx)
    return ["file", write_lines(ctx, "exploit/urls.txt", urls), "-w", str(ctx.threads),
            "--delay", str(max(1, 1000 // ctx.rate)), "--skip-headless", "--no-color",
            "--format", "jsonl", "-o", ctx.path("exploit/dalfox.json")]


def commix(ctx):
    urls = [ctx.target.url] if ctx.dry_run else exploit_urls(ctx)
    return ["-m", write_lines(ctx, "exploit/urls.txt", urls), "--batch", "--crawl", "2", "--forms",
            "--scope", same_host_pattern(ctx), "--ignore-redirects", "--delay", f"{1 / ctx.rate:.3f}",
            "--technique", "rbt",      # leaves out the file-based one, which writes files to the target's web root
            "--disable-coloring", "--output-dir", ctx.path("exploit/commix"),
            "--report-json", ctx.path("exploit/commix.json")]


# --- after a phase ----------------------------------------------------------

def save_output(name):
    def after(ctx, output):
        (ctx.dir / name).write_text(output, encoding="utf-8")
    return after


def after_nikto(ctx, output):
    """nikto only fills its file at the end, so after a timeout use what it printed."""
    path = ctx.dir / "vuln" / "nikto.txt"
    if output and not (path.exists() and path.stat().st_size):
        path.write_text(output, encoding="utf-8")


def lines_to_json(name):
    """These tools write one JSON object per line as they go, which survives a timeout.

    Turn that into the normal JSON file that the folder layout promises.
    """
    def after(ctx, output):
        rows = load_json_lines(ctx.dir / name)
        runner.write_json(ctx.dir / name, rows)
    return after


def after_masscan(ctx, output):
    for row in load_json(ctx.dir / "nmap" / "masscan.json") or []:
        ctx.open_ports += [p["port"] for p in row.get("ports", []) if p.get("port")]


def after_zap(ctx, output):
    source = Path(ctx.zap_share) / "zap_baseline.json"
    if source.exists():
        shutil.copyfile(source, ctx.dir / "vuln" / "zap_baseline.json")
    shutil.rmtree(ctx.zap_share, ignore_errors=True)


def after_theharvester(ctx, output):
    (ctx.dir / "recon" / "theharvester.xml").unlink(missing_ok=True)


def after_amass(ctx, output):
    shutil.rmtree(ctx.dir / "recon" / ".amass", ignore_errors=True)


def pattern_failure(pattern, reason):
    return lambda ctx, output: reason if re.search(pattern, output) else None


def wpscan_failure(ctx, output):
    """wpscan prints nothing in JSON mode and puts its error in the result file."""
    result = load_json(ctx.dir / "vuln" / "wpscan.json") or {}
    return (result.get("scan_aborted") or result.get("update_aborted") or "").split("\n")[0] or None


@dataclass(frozen=True)
class Phase:
    name: str
    module: str
    build: object
    needs: str = "web"               # none | host | web: what must be reachable first
    ok_codes: tuple = (0,)
    failure: object = None           # explains failures the exit code or output hides
    retry_on: tuple = ()             # exit codes worth one more try
    after: object = None
    tool: str = ""

    @property
    def tool_name(self):
        return self.tool or self.name


MODULES = {
    "recon": "Recon: subdomains, DNS, live hosts",
    "ports": "Port and service scan",
    "ssl": "SSL/TLS checks",
    "discovery": "Path and parameter discovery",
    "vuln": "Web vulnerability scan",
    "exploit": "Exploitation: sqlmap, dalfox, commix",
}

PHASES = (
    Phase("whois", "recon", whois, "none", after=save_output("recon/whois.txt")),
    Phase("subfinder", "recon", subfinder, "none"),
    Phase("amass", "recon", amass, "none", after=after_amass),
    Phase("assetfinder", "recon", assetfinder, "none", after=save_output("recon/assetfinder.txt")),
    Phase("theharvester", "recon", theharvester, "none", after=after_theharvester),
    Phase("dnsx", "recon", dnsx, "none"),
    Phase("httpx", "recon", httpx, "host"),
    Phase("masscan", "ports", masscan, "host", after=after_masscan),
    Phase("nmap", "ports", nmap, "host",
          failure=pattern_failure(r"Failed to resolve|0 IP addresses \(0 hosts up\)", "nmap could not reach the target")),
    Phase("slowloris_check", "ports", slowloris_check, "web", tool="nmap"),
    # testssl.sh exits with the number of problems it found; real failures start at 242.
    Phase("testssl", "ssl", testssl, "host", ok_codes=tuple(range(0, 242))),
    Phase("ffuf", "discovery", ffuf),
    Phase("gobuster", "discovery", gobuster),
    Phase("dirsearch", "discovery", dirsearch),
    Phase("arjun", "discovery", arjun),
    Phase("nuclei", "vuln", nuclei, after=lines_to_json("vuln/nuclei.json"),
          failure=pattern_failure(r"no templates provided", "nuclei has no templates, run ./install.sh")),
    Phase("nikto", "vuln", nikto, ok_codes=(0, 1), after=after_nikto,
          failure=pattern_failure(r"0 host\(s\) tested|No web server found", "nikto could not test the target")),
    # 1 and 2 mean ZAP finished and has failures or warnings to report. 3 means it did not run its
    # plan, which now and then happens for no lasting reason when it starts.
    Phase("zap", "vuln", zap, ok_codes=(0, 1, 2), retry_on=(3,), after=after_zap),
    # 5 means wpscan finished and found vulnerabilities.
    Phase("wpscan", "vuln", wpscan, ok_codes=(0, 5), failure=wpscan_failure),
    Phase("w3af", "vuln", w3af),
    Phase("sqlmap", "exploit", sqlmap),
    Phase("dalfox", "exploit", dalfox, after=lines_to_json("exploit/dalfox.json")),
    Phase("commix", "exploit", commix),
)


RESULT_FILES = {
    "whois": "recon/whois.txt", "subfinder": "recon/subfinder.txt", "amass": "recon/amass.txt",
    "assetfinder": "recon/assetfinder.txt", "theharvester": "recon/theharvester.json", "dnsx": "recon/dnsx.json",
    "httpx": "recon/httpx.json", "masscan": "nmap/masscan.json", "nmap": "nmap/nmap_scan.xml",
    "slowloris_check": "nmap/slowloris_check.xml", "testssl": "ssl/testssl_result.json", "ffuf": "dir/ffuf.json",
    "gobuster": "dir/gobuster.txt", "dirsearch": "dir/dirsearch.json", "arjun": "param/arjun.json",
    "nuclei": "vuln/nuclei.json", "nikto": "vuln/nikto.txt", "zap": "vuln/zap_baseline.json",
    "wpscan": "vuln/wpscan.json", "w3af": "vuln/w3af.txt", "sqlmap": "exploit/sqlmap", "dalfox": "exploit/dalfox.json",
    "commix": "exploit/commix.json",
}


def has_results(path):
    """False for a missing file, an empty one, and an empty JSON list or object."""
    if path.is_dir():
        return any(path.iterdir())
    return path.exists() and path.read_bytes()[:20].strip() not in (b"", b"[]", b"{}")


def command(phase, ctx):
    """The full argument list for a phase. Raises Skip when it does not apply."""
    arguments = phase.build(ctx)
    if phase.name == "zap":
        return arguments
    tool = TOOLS[phase.tool_name]
    argv = tool.argv()
    if not argv:
        if not ctx.dry_run:
            raise Skip(f"{tool.name} is not installed: run ./install.sh")
        argv = [tool.executable]
    return argv + arguments


def execute(ctx, phase):
    """Run one phase through the wrapper, or record why it was skipped."""
    run = ctx.runner
    try:
        # Checked again before every phase, so nothing that changed the target can slip through.
        if not ctx.scope.contains(ctx.target.host):
            raise Skip(f"{ctx.target.host} is out of scope", runner.OUT_OF_SCOPE)
        if phase.needs != "none" and ctx.problem:
            raise Skip(ctx.problem)
        if phase.needs == "web" and ctx.web_problem:
            raise Skip(ctx.web_problem)
        cleanup = None
        if phase.name == "zap":
            _prepare_zap(ctx)
            if not TOOLS["zap"].find():      # stopping the docker command does not stop the container
                cleanup = partial(subprocess.run, ["docker", "rm", "-f", zap_container(ctx)], capture_output=True)
        argv = command(phase, ctx)
    except Skip as skip:
        run.skip(phase.name, skip.status, skip.reason)
        return
    env = {"GEM_HOME": str(GEMS)} if TOOLS[phase.tool_name].kind == "gem" else None
    failure = partial(phase.failure, ctx) if phase.failure else None
    try:
        for attempt in (1, 2):
            run.run_phase(phase.name, argv, ctx.timeout(phase.name), phase.ok_codes, failure, cleanup, env)
            if attempt == 2 or run.status["phases"][phase.name].get("exit_code") not in phase.retry_on:
                break
            run.say(f"  [*] {phase.name}: trying once more")
    finally:
        if phase.after:      # also after a timeout: partial results are still worth keeping
            phase.after(ctx, run.last_output)
    result = run.status["phases"][phase.name]
    if result["status"] == runner.COMPLETED and not has_results(ctx.dir / RESULT_FILES[phase.name]):
        # Usually there was nothing to find, but it can also mean that every source was unreachable.
        run.update_status(**{**result, "phase": phase.name, "reason": "finished without any results"})


def _prepare_zap(ctx):
    from .tools import check
    state, detail = check(TOOLS["zap"], zap_image=ctx.config["zap_image"])
    if state != "ok":
        raise Skip(f"ZAP is not available: {detail}")
    # The container runs as its own user, which cannot write to the project folder.
    ctx.zap_share = tempfile.mkdtemp(prefix="specter-zap-")
    Path(ctx.zap_share).chmod(0o777)

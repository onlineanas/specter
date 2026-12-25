"""Target parsing and scope rules. Nothing in this file touches the network."""
import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit


class ScopeError(ValueError):
    pass


# Shared suffixes nobody can be authorised to test as a whole. Not a full public
# suffix list: it catches the common mistakes, and the user still attests to the rest.
SHARED_SUFFIXES = set(
    "co.uk org.uk ac.uk gov.uk ltd.uk plc.uk me.uk net.uk sch.uk nhs.uk police.uk "
    "com.au net.au org.au edu.au gov.au co.nz org.nz govt.nz co.za org.za "
    "co.jp ne.jp or.jp ac.jp go.jp co.kr or.kr go.kr com.cn net.cn org.cn gov.cn "
    "com.hk com.tw com.sg com.my com.ph com.vn co.th co.id or.id go.id "
    "co.in net.in org.in gov.in ac.in com.pk edu.pk gov.pk com.bd com.np com.lk "
    "com.br net.br org.br gov.br com.ar com.mx com.co com.pe com.ve com.ec com.uy "
    "com.tr com.sa com.eg edu.eg gov.eg com.jo com.kw com.qa com.lb com.bh com.om ae.org co.il org.il "
    "com.ng co.ke com.gh com.ua com.pl com.pt com.es com.gr com.ru com.cy com.mt "
    "github.io gitlab.io pages.dev workers.dev vercel.app netlify.app herokuapp.com "
    "azurewebsites.net cloudapp.net azureedge.net blob.core.windows.net "
    "amazonaws.com s3.amazonaws.com cloudfront.net elasticbeanstalk.com "
    "appspot.com web.app firebaseapp.com run.app cloudfunctions.net googleapis.com "
    "blogspot.com wordpress.com myshopify.com ngrok.io ngrok-free.app onrender.com fly.dev "
    "azurefd.net trafficmanager.net digitaloceanspaces.com ondigitalocean.app surge.sh wixsite.com".split()
)

_LABEL = re.compile(r"(?!-)[a-z0-9_-]{1,63}(?<!-)")


def normalize_host(text):
    """Return a lower-case hostname or canonical IP, or raise ScopeError."""
    host = text.strip().rstrip(".").lower()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if not host:
        raise ScopeError("Enter a domain or an IP address.")
    if "/" in host:
        raise ScopeError("Network ranges are not accepted. Enter one domain or one IP address.")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if ip.is_unspecified or ip.is_multicast or str(ip) == "255.255.255.255":
            raise ScopeError(f"{ip} is not a single host.")
        if getattr(ip, "scope_id", None):
            raise ScopeError("IPv6 zone identifiers are not supported.")
        return str(ip)
    if "*" in host or "," in host or " " in host:
        raise ScopeError("Enter exactly one domain or IP address, without wildcards or lists.")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        raise ScopeError(f"'{text.strip()}' is not a valid domain name.") from None
    labels = host.split(".")
    if len(host) > 253 or not all(_LABEL.fullmatch(label) for label in labels):
        raise ScopeError(f"'{text.strip()}' is not a valid domain name or IP address.")
    if labels[-1][0].isdigit():
        # No top-level domain starts with a digit. 127.1, 2130706433, 0x7f.0x1 and 10.0.0.1-50
        # are shorthand that some tools expand to other hosts, or to many of them.
        raise ScopeError(f"'{text.strip()}' is not a full IP address.")
    return host


def parse_ports(text):
    """A set of port numbers from text such as '80,443,8000-8100'."""
    ports = set()
    for item in filter(None, (part.strip() for part in str(text).split(","))):
        match = re.fullmatch(r"(\d{1,5})(?:\s*-\s*(\d{1,5}))?", item)
        if not match:
            raise ScopeError(f"'{item}' is not a port or a range. Example: 80,443,8000-8100")
        first, last = int(match[1]), int(match[2] or match[1])
        if not 1 <= first <= last <= 65535:
            raise ScopeError(f"'{item}' is not valid. Ports go from 1 to 65535, lowest first.")
        ports.update(range(first, last + 1))
    return ports


def format_ports(ports):
    """The shortest text for a set of ports, such as '80,443,8000-8100'."""
    ranges = []
    for port in sorted(ports):
        if ranges and port == ranges[-1][1] + 1:
            ranges[-1][1] = port
        else:
            ranges.append([port, port])
    return ",".join(str(a) if a == b else f"{a}-{b}" for a, b in ranges)


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def registrable_domain(host):
    labels = host.split(".")
    size = 3 if ".".join(labels[-2:]) in SHARED_SUFFIXES else 2
    return ".".join(labels[-size:])


@dataclass
class Target:
    host: str
    scheme: str | None = None    # None until the preflight check finds out
    explicit_port: int | None = None
    path: str = "/"
    query: str = ""

    @classmethod
    def parse(cls, text):
        text = text.strip()
        if not text:
            raise ScopeError("Enter a target URL or domain.")
        if re.search(r"[\s\x00-\x1f\\\"'<>`]", text):
            raise ScopeError("The target must not contain spaces, quotes or control characters.")
        has_scheme = "://" in text
        if not has_scheme and re.search(r"/\d{1,3}$", text) and is_ip(text.rsplit("/", 1)[0]):
            raise ScopeError("Network ranges are not accepted. Enter one domain or one IP address.")
        if not has_scheme and is_ip(text) and ":" in text:
            text = f"[{text}]"
        try:
            parts = urlsplit(text if has_scheme else "//" + text)
            port = parts.port
        except ValueError as error:
            raise ScopeError(f"That URL is not valid: {error}") from None
        if has_scheme and parts.scheme not in ("http", "https"):
            raise ScopeError("Only http:// and https:// targets are supported.")
        if parts.username is not None or parts.password is not None:
            raise ScopeError("Leave usernames and passwords out of the target URL.")
        if port == 0:
            raise ScopeError("Port 0 is not valid.")
        return cls(normalize_host(parts.hostname or ""), parts.scheme or None, port,
                   parts.path or "/", parts.query)

    @property
    def port(self):
        return self.explicit_port or (80 if self.scheme == "http" else 443)

    @property
    def netloc(self):
        host = f"[{self.host}]" if ":" in self.host else self.host
        default = 80 if self.scheme == "http" else 443
        return host if self.port == default else f"{host}:{self.port}"

    @property
    def url(self):
        query = f"?{self.query}" if self.query else ""
        return f"{self.scheme or 'https'}://{self.netloc}{self.path}{query}"

    @property
    def base(self):
        """The folder the URL sits in, always ending in a slash."""
        return f"{self.scheme or 'https'}://{self.netloc}{self.path.rsplit('/', 1)[0]}/"


@dataclass
class Scope:
    entry: str
    include_subdomains: bool = False
    ports: set | None = None                      # the only ports to touch, or None for no limit
    excluded_ports: set = field(default_factory=set)
    skipped: dict = field(default_factory=dict)   # out-of-scope host -> where it was seen

    @classmethod
    def for_target(cls, typed, target_host):
        """Validate what the user typed against the target."""
        entry = normalize_host(typed)
        if entry == target_host:
            return cls(entry)
        if is_ip(entry) or is_ip(target_host):
            raise ScopeError(f"Scope '{entry}' does not match the target '{target_host}'.")
        if "." not in entry or entry in SHARED_SUFFIXES:
            raise ScopeError(f"'{entry}' is a shared suffix, not a domain you can be authorised to test.")
        if not target_host.endswith("." + entry):
            raise ScopeError(f"Scope '{entry}' does not match the target '{target_host}'.")
        return cls(entry, include_subdomains=True)

    def contains(self, host):
        try:
            host = normalize_host(host)
        except ScopeError:
            return False
        if host == self.entry:
            return True
        return self.include_subdomains and not is_ip(self.entry) and host.endswith("." + self.entry)

    @property
    def limits_ports(self):
        return self.ports is not None or bool(self.excluded_ports)

    def allows_port(self, port):
        return port not in self.excluded_ports and (self.ports is None or port in self.ports)

    def contains_url(self, url):
        try:
            parts = urlsplit(url)
            port = parts.port or (80 if parts.scheme == "http" else 443)
            return self.contains(parts.hostname or "") and self.allows_port(port)
        except ValueError:
            return False

"""Finds software versions that a site gives away in its pages, scripts, headers and error messages.

Runs as its own program, so it gets a time limit and a log like every other tool. It sends plain GET
requests, and only to the hosts and ports of the URLs it is given. Addresses on other hosts, such as a
script on a CDN, are read for the version in them but never requested.

    python3 versions.py --urls urls.txt --rate 50 --output versions.json
"""
import argparse
import http.client
import json
import re
import ssl
import time
from html import unescape
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urljoin, urlsplit

MAX_BYTES = 3_000_000
MAX_ASSETS = 80
VERSION = r"\d+(?:\.\d+){1,3}(?:[-.]?(?:alpha|beta|rc|pre|p|dev)[.-]?\d*)?"

# Files that name versions on many sites. They are only believed if their content has the right form.
PROBES = ("package.json", "composer.json", "composer.lock", "bower.json", "CHANGELOG.txt", "CHANGELOG.md", "readme.html",
          "readme.txt", "VERSION", "version.txt", "phpinfo.php", "info.php", "server-status")
MISSING = "ghostrecon-page-that-does-not-exist"

HEADERS = {"server": "", "x-powered-by": "", "x-generator": "", "via": "", "x-aspnet-version": "ASP.NET",
           "x-aspnetmvc-version": "ASP.NET MVC", "x-jenkins": "Jenkins", "x-drupal-version": "Drupal",
           "x-confluence-version": "Confluence", "x-varnish-version": "Varnish",
           "microsoftsharepointteamservices": "SharePoint",
           "x-elastic-product-version": "Elasticsearch", "x-influxdb-version": "InfluxDB", "x-magento-version": "Magento"}

# Names that are certain enough to accept anywhere in a page, such as in an error message.
KNOWN = (r"Apache Tomcat|Apache|nginx|openresty|Microsoft-IIS|IIS|PHP|OpenSSL|Python|Werkzeug|Django|Flask|gunicorn|Tornado|"
         r"Ruby|Rails|Phusion Passenger|Puma|Node\.js|Express|Jetty|JBoss|WildFly|WebLogic|WebSphere|GlassFish|Spring Boot|"
         r"Laravel|Symfony|CodeIgniter|CakePHP|Yii|WordPress|Drupal|Joomla!?|Magento|PrestaShop|TYPO3|MediaWiki|Moodle|"
         r"phpMyAdmin|Adminer|Grafana|Kibana|Jenkins|GitLab|Gitea|Nexus|SonarQube|Confluence|Jira|Zabbix|Nagios|Roundcube|"
         r"MySQL|MariaDB|PostgreSQL|SQLite|MongoDB|Redis|Elasticsearch|Oracle Database|lighttpd|LiteSpeed|Caddy|Varnish|"
         r"HAProxy|Squid|Kong|Traefik|ColdFusion|ASP\.NET|\.NET Framework|mod_\w+")
KNOWN_VERSION = re.compile(rf"(?<![\w.-])({KNOWN})(?:/| version:? ?| v\.?| )({VERSION})(?![\w.])", re.I)
PRODUCT_SLASH = re.compile(rf"(?:^|[\s(,;])([A-Za-z][\w.+-]*(?: [A-Z][\w.+-]*)?)/v?({VERSION}\w*)")

# jquery-3.4.1.min.js, jquery/3.4.1/jquery.js, jquery@3.4.1/dist/jquery.js, style.css?ver=5.8.1
IN_FILE = re.compile(rf"/([A-Za-z][\w.-]*?)[-_.@]v?({VERSION})"
                     r"(?:[.-](?:min|slim|bundle|prod|umd|esm|all|core))*\.(?:m?js|css)$", re.I)
IN_FOLDER = re.compile(rf"/((?:@[\w.-]+/)?[A-Za-z][\w.-]*?)(?:/|@)v?({VERSION})(?=/|$)", re.I)
IN_QUERY = re.compile(rf"(?:^|&)(?:v|ver|version)=v?({VERSION})(?:&|$)", re.I)
PLUGIN = re.compile(r"/(?:plugins|themes|modules)/([\w.-]+)/")

# The comment at the top of a library: /*! jQuery v3.4.1 | ..., * Bootstrap v4.5.0 (https://...
BANNER = re.compile(r"^[ \t]*(?:/\*+!?|\*|//!?|<!--)?[ \t]*(?:@license[ \t]+)?"
                    r"([A-Za-z@][\w.@/-]*(?: [A-Za-z][\w.-]*){0,3}?)"
                    rf"(?:,|:| -)?[ \t]+(?:v\.?|version:?[ \t]*)?({VERSION})(?![\w.])", re.I | re.M)
COMMENT = re.compile(r"/\*[!*]?.{0,600}?\*/|^//[^\n]{0,200}", re.S | re.M)
HTML_COMMENT = re.compile(r"<!--(.{0,2000}?)-->", re.S)
IN_CODE = re.compile(rf"""(?:\bVERSION|\bversion|\bjquery|\.fn\.jquery)["']?\s*[:=]\s*["']v?({VERSION})["']""")
NOT_NAMES = {
    "version", "ver", "v", "release", "build", "copyright", "license", "licensed", "since", "ie", "http",
    "https", "tls", "html", "css", "ecmascript", "es", "xhtml", "the", "for", "updated", "modified", "date",
    "apache license", "mit", "assets", "static", "js", "dist", "api", "lib", "libs", "scripts", "ajax/libs",
    "mozilla", "rv", "utf", "xml", "svg", "requires", "in", "to", "from", "and", "or", "of", "is", "file",
    "files", "gpl", "lgpl", "rfc", "section", "chrome", "safari", "firefox", "android", "ios", "min", "main",
    "app", "bundle", "index", "style", "styles", "script"}


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self.generators, self.inline, self._script = [], [], [], False

    def handle_starttag(self, tag, attrs):
        values = {k: v for k, v in attrs if v}
        if tag == "script":
            self._script = "src" not in values
            self.links += [values["src"]] if "src" in values else []
        elif tag == "link" and "href" in values:
            self.links.append(values["href"])
        elif tag == "meta" and values.get("name", "").lower() in ("generator", "application-version", "version"):
            self.generators.append(values.get("content", ""))
        if "ng-version" in values:
            self.generators.append(f"Angular {values['ng-version']}")

    def handle_endtag(self, tag):
        if tag == "script":
            self._script = False

    def handle_data(self, data):
        if self._script:
            self.inline.append(data)


class Finder:
    def __init__(self):
        self.rows = {}

    def add(self, product, version, source, where, evidence):
        product = re.sub(r"^based on ", "", re.sub(r"\s+", " ", product).strip(" -_.,:/*"), flags=re.I)
        if len(product) < 2 or product.lower() in NOT_NAMES or product.lower().endswith((" license", " since", " ie")):
            return
        evidence = re.sub(r"\s+", " ", evidence).strip()[:200]
        self.rows.setdefault((product.lower(), version.lower(), source, where), {
            "product": product, "version": version, "source": source, "where": where, "evidence": evidence})

    def headers(self, headers, url):
        for name, value in headers:
            if name.lower() not in HEADERS:
                continue
            product, line = HEADERS[name.lower()], f"{name}: {value}"
            if product:
                match = re.search(VERSION, value)
                if match:
                    self.add(product, match[0], "response header", url, line)
                continue
            found = PRODUCT_SLASH.findall(value) or KNOWN_VERSION.findall(value)
            for product, version in found:
                if name.lower() != "via" or product.upper() != "HTTP":
                    self.add(product, version, "response header", url, line)

    def address(self, link, page):
        """A version in the address of a script or style sheet. Nothing is requested."""
        parts = urlsplit(link)
        path = unquote(parts.path)
        match = IN_FILE.search(path) or next(iter(reversed(list(IN_FOLDER.finditer(path)))), None)
        if match:
            self.add(match[1], match[2], "script or style address", page, link)
            return
        match = IN_QUERY.search(parts.query)
        if match:
            plugin = PLUGIN.search(path)
            if "/wp-includes/" in path:
                name = "WordPress or " + file_name(path)
            else:
                name = plugin[1] if plugin else path.rsplit("/", 1)[-1]
            self.add(name, match[1], "script or style address", page, link)

    def text(self, text, source, url):
        for match in KNOWN_VERSION.finditer(text):
            self.add(match[1], match[2], source, url, around(text, match))

    def page(self, body, url, source="page source"):
        page = Page()
        page.feed(body)
        for content in page.generators:
            match = re.search(rf"^(.*?)[\s/]+v?({VERSION}|\d+)\b", content)
            if match:
                self.add(match[1], match[2], source, url, f'generator: "{content}"')
        for comment in HTML_COMMENT.findall(body):
            for match in BANNER.finditer(comment):
                self.add(match[1], match[2], "comment in page source", url, around(comment, match))
        visible = unescape(re.sub(r"<[^>]*>", "", re.sub(r"(?s)<(script|style)\b.*?</\1>|<!--.*?-->", " ", body)))
        self.text(visible, source, url)
        for code in page.inline:
            self.code(code, url, "inline script")
        return page.links

    def code(self, body, url, source="script or style content"):
        for comment in COMMENT.finditer(body):
            for match in BANNER.finditer(comment[0]):
                self.add(match[1], match[2], source, url, around(comment[0], match))
                break                       # the first line names the library, later ones its history
        if source != "inline script":
            for match in IN_CODE.finditer(body):
                name = "jQuery" if "jquery" in match[0].lower() else file_name(urlsplit(url).path)
                # In a bundle, "version" can belong to anything, so say where it was instead of guessing.
                self.add(name, match[1], "version text in a script", url, around(body, match))

    def exposed(self, name, body, url):
        """package.json and similar. Their form is checked, because some sites answer 200 to everything."""
        source = "exposed file"
        if name.endswith((".json", ".lock")):
            try:
                data = json.loads(body)
            except ValueError:
                return
            if not isinstance(data, dict):
                return
            if isinstance(data.get("name"), str) and re.fullmatch(VERSION, str(data.get("version", ""))):
                self.add(data["name"], data["version"], source, url, f'"version": "{data["version"]}"')
            for group in ("dependencies", "devDependencies", "require", "require-dev"):
                values = data.get(group)
                for product, version in (values.items() if isinstance(values, dict) else []):
                    if re.search(r"\d", str(version)):
                        self.add(product, str(version), source, url, f'{group}: "{product}": "{version}"')
            for group in ("packages", "packages-dev"):
                values = data.get(group)
                for row in values if isinstance(values, list) else []:
                    if isinstance(row, dict) and row.get("name") and row.get("version"):
                        self.add(str(row["name"]), str(row["version"]), source, url,
                                 f"{group}: {row['name']} {row['version']}")
        elif name in ("VERSION", "version.txt"):
            if re.fullmatch(rf"\s*v?{VERSION}\s*", body):
                self.add("The application", body.strip().lstrip("v"), source, url, body)
        else:
            plain = unescape(re.sub(r"<[^>]*>", "", body))[:100_000]
            self.text(plain[:3000] if name.lower().startswith(("change", "readme")) else plain, source, url)


def around(text, match):
    return text[max(0, match.start() - 20): match.end() + 60]


def file_name(path):
    name = path.rsplit("/", 1)[-1]
    return re.sub(r"([.-](min|slim|bundle|prod|production|umd|esm))*\.(m?js|css|php)$", "", name) or name


class Client:
    """Plain GET requests to the allowed hosts only, at a steady rate."""

    def __init__(self, allowed, rate):
        self.allowed, self.pause = allowed, 1 / rate
        self.failures = 0

    def get(self, url, redirects=3, method="GET", headers=None):
        parts = urlsplit(url)
        if (parts.scheme, parts.netloc) not in self.allowed:
            return None
        time.sleep(self.pause)
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        if parts.scheme == "https":
            context = ssl.create_default_context()        # certificate problems are testssl's subject
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            connection = http.client.HTTPSConnection(parts.hostname, parts.port, timeout=10, context=context)
        else:
            connection = http.client.HTTPConnection(parts.hostname, parts.port, timeout=10)
        try:
            connection.request(method, path, headers={"User-Agent": "GhostRecon", **(headers or {})})
            response = connection.getresponse()
            body = response.read(MAX_BYTES).decode("utf-8", "replace")
            received = response.getheaders()
        except (OSError, http.client.HTTPException, ValueError) as error:
            self.failures += 1
            print(f"{url}: {type(error).__name__}: {error}")
            return None
        finally:
            connection.close()
        print(f"{url}: {response.status}, {len(body)} characters")
        location = response.getheader("Location")
        if location and 300 <= response.status < 400 and redirects:
            following = self.get(urljoin(url, location), redirects - 1, method, headers)
            if following:
                return following[0], following[1], received + following[2], following[3]
        return url, response.status, received, body


class Archive:
    """Keeps the pages and scripts, so that Retire.js and gitleaks can search them."""

    def __init__(self, folder):
        self.folder, self.names = folder and Path(folder), {}
        if self.folder:
            self.folder.mkdir(parents=True, exist_ok=True)

    def save(self, url, body, kind):
        if not self.folder or not body.strip() or url in self.names.values():
            return
        # The file keeps its own name, in a numbered folder: Retire.js also recognises libraries by file name.
        stem = re.sub(r"[^A-Za-z0-9._-]+", "-", urlsplit(url).path.rsplit("/", 1)[-1]).strip("-.")[-80:] or "page"
        script = re.search(r"\.(m?js|css)$", stem, re.I)
        kind = script[1] if script else kind
        name = f"{len(self.names) + 1:03}/{stem}" + ("" if stem.endswith(f".{kind}") else f".{kind}")
        (self.folder / name).parent.mkdir(exist_ok=True)
        (self.folder / name).write_text(body, encoding="utf-8")
        self.names[name] = url
        (self.folder / "index.json").write_text(json.dumps(self.names, indent=2, ensure_ascii=False), encoding="utf-8")


def collect(urls, rate, folder=None):
    archive = Archive(folder)
    urls = list(dict.fromkeys(urls))
    allowed = {urlsplit(url)[:2] for url in urls}
    client, finder, assets = Client(allowed, rate), Finder(), {}
    reached = 0
    for url in urls:
        result = client.get(url)
        if not result:
            continue
        reached += 1
        final, status, headers, body = result
        archive.save(final, body, "html")
        finder.headers(headers, final)
        for link in finder.page(body, final, "page source" if status < 400 else "error page"):
            try:
                asset = urljoin(final, link.strip())
                finder.address(asset, final)
                if urlsplit(asset).path.lower().endswith((".js", ".mjs", ".css")) and urlsplit(asset)[:2] in allowed:
                    assets[asset.split("#")[0]] = None
            except ValueError:
                continue
    for url in list(assets)[:MAX_ASSETS]:
        result = client.get(url)
        if result and result[1] == 200 and not result[3].lstrip()[:15].lower().startswith(("<!doctype", "<html")):
            finder.headers(result[2], result[0])
            finder.code(result[3], result[0])
            archive.save(url, result[3], "js")
    for scheme, netloc in sorted(allowed):
        base = f"{scheme}://{netloc}/"
        missing = client.get(base + MISSING)
        if missing:
            finder.headers(missing[2], missing[0])
            finder.page(missing[3], missing[0], "error page")
        for name in PROBES if missing else ():
            result = client.get(base + name)
            if result and result[1] == 200 and result[3] != missing[3]:
                finder.exposed(name, result[3], result[0])
                archive.save(result[0], result[3], "txt")
    return list(finder.rows.values()), reached


def main():
    parser = argparse.ArgumentParser(description="List software versions that a site gives away.")
    parser.add_argument("--urls", required=True, help="file with one URL per line")
    parser.add_argument("--rate", type=int, default=50, help="requests per second")
    parser.add_argument("--output", required=True, help="JSON file to write")
    parser.add_argument("--save", help="folder that keeps a copy of the pages and scripts")
    args = parser.parse_args()
    with open(args.urls, encoding="utf-8") as lines:
        urls = [line.strip() for line in lines if line.strip()]
    rows, reached = collect(urls, max(1, args.rate), args.save)
    with open(args.output, "w", encoding="utf-8") as output:
        json.dump(rows, output, indent=2, ensure_ascii=False)
    print(f"{len(rows)} versions found")
    return 0 if reached else 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Checks of the target's own settings: headers, cookies, CSRF tokens, directory listing, HTTP methods.

Runs as its own program with the same limits as versions.py. It only sends GET, OPTIONS and TRACE requests.
Forms are read, never submitted, and methods that change data are reported but never tried.

    python3 webchecks.py --urls urls.txt --rate 50 --output webchecks.json
"""
import argparse
import json
import re
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from ghostrecon.versions import Client  # noqa: E402

MAX_FOLDERS = 40
TOKEN = re.compile(r"csrf|xsrf|token|nonce|authenticity|__requestverification|form_key|form_build_id", re.I)
SESSION = re.compile(r"sess|sid$|^sid|auth|token|login|jwt|remember", re.I)
CSRF_COOKIE = re.compile(r"csrf|xsrf", re.I)
LISTING = re.compile(r"<title>\s*Index of /|<h1>\s*Index of /|Directory listing for /|\[To Parent Directory\]|"
                     r"<title>[^<]*- /[^<]*</title>.{0,400}?\[To Parent", re.I | re.S)


class Forms(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms, self.links, self.meta_token = [], [], False

    def handle_starttag(self, tag, attrs):
        values = {k: v or "" for k, v in attrs}
        if tag == "form":
            self.forms.append({"method": values.get("method", "get").lower(), "action": values.get("action", ""),
                               "fields": [], "types": []})
        elif tag in ("input", "textarea", "select", "button") and self.forms:
            self.forms[-1]["fields"].append(values.get("name", ""))
            self.forms[-1]["types"].append(values.get("type", "text").lower())
        elif tag == "meta" and TOKEN.search(values.get("name", "")):
            self.meta_token = True
        self.links += [values[k] for k in ("href", "src") if values.get(k)]


class Report:
    def __init__(self):
        self.rows = {}

    def add(self, check, severity, title, where, detail=""):
        self.rows.setdefault((title, where), {"check": check, "severity": severity, "title": title, "where": where,
                                              "detail": detail[:500]})


def check_headers(report, url, headers, body):
    found = {name.lower(): value for name, value in headers}      # after a redirect, the last answer counts
    https = url.startswith("https://")

    def missing(name, severity, why):
        report.add("headers", severity, f"Missing header: {name}", url, why)

    policy = found.get("content-security-policy", "")
    if https:
        value = found.get("strict-transport-security")
        age = re.search(r"max-age\s*=\s*\"?(\d+)", value or "", re.I)
        if value is None:
            missing("Strict-Transport-Security", "low", "Browsers may still open the site over plain HTTP.")
        elif not age or int(age[1]) < 15552000:
            report.add("headers", "low", "Strict-Transport-Security lasts less than 180 days", url, value)
    if not policy and not re.search(r"<meta[^>]+content-security-policy", body, re.I):
        missing("Content-Security-Policy", "low", "This header limits the damage of cross-site scripting.")
    elif re.search(r"script-src[^;]*'unsafe-inline'|default-src[^;]*'unsafe-inline'", policy) and "nonce-" not in policy:
        report.add("headers", "low", "Content-Security-Policy allows inline scripts", url, policy)
    if "x-frame-options" not in found and "frame-ancestors" not in policy:
        missing("X-Frame-Options", "low", "Other sites can show this page in a frame (clickjacking). "
                                          "frame-ancestors in a Content-Security-Policy also prevents it.")
    if found.get("x-content-type-options", "").lower() != "nosniff":
        missing("X-Content-Type-Options", "low", "Set it to nosniff, so browsers do not guess file types.")
    if "referrer-policy" not in found:
        missing("Referrer-Policy", "info", "Full addresses can be sent to other sites.")
    if "permissions-policy" not in found:
        missing("Permissions-Policy", "info", "This header limits features such as camera and location.")


def check_cors(report, client, url):
    origin = "https://ghostrecon.invalid"
    result = client.get(url, headers={"Origin": origin})
    if not result:
        return
    found = {k.lower(): v for k, v in result[2]}
    if found.get("access-control-allow-origin") == origin:
        credentials = found.get("access-control-allow-credentials", "").lower() == "true"
        report.add("headers", "medium" if credentials else "low",
                   "CORS accepts any website" + (" and allows cookies" if credentials else ""), url,
                   f"Access-Control-Allow-Origin repeated the made-up origin {origin}")


def check_cookies(report, url, headers):
    https = url.startswith("https://")
    for name, value in headers:
        if name.lower() != "set-cookie":
            continue
        parts = [part.strip() for part in value.split(";")]
        cookie = parts[0].split("=")[0]
        flags = {p.split("=")[0].strip().lower(): p.partition("=")[2].strip().lower() for p in parts[1:]}
        session = bool(SESSION.search(cookie)) and not CSRF_COOKIE.search(cookie)
        shown = "; ".join([f"{cookie}=...", *parts[1:]])          # the value itself stays out of the report
        level = "medium" if session else "low"
        where = f"{url} (cookie {cookie})"
        if https and "secure" not in flags:
            report.add("cookies", level, "Cookie without Secure", where, shown)
        if "httponly" not in flags and not CSRF_COOKIE.search(cookie):     # scripts must be able to read CSRF cookies
            report.add("cookies", level, "Cookie without HttpOnly", where, shown)
        if "samesite" not in flags:
            report.add("cookies", "low", "Cookie without SameSite", where, shown)
        elif flags["samesite"] == "none" and "secure" not in flags:
            report.add("cookies", level, "Cookie with SameSite=None but without Secure", where, shown)
        if (cookie.startswith("__Secure-") and "secure" not in flags) or (
                cookie.startswith("__Host-") and ("secure" not in flags or "domain" in flags or flags.get("path") != "/")):
            report.add("cookies", "low", "Cookie breaks the rules of its name prefix", where, shown)


def check_forms(report, url, page):
    for form in page.forms:
        try:
            action = urljoin(url, form["action"])
        except ValueError:
            continue
        fields = ", ".join(filter(None, form["fields"])) or "no named fields"
        detail = f"Form to {action}. Fields: {fields}"
        if form["method"] == "post" and not page.meta_token and not any(TOKEN.search(f) for f in form["fields"]):
            report.add("csrf", "medium", "Form without a CSRF token", f"{url} (form to {urlsplit(action).path})",
                       detail + ". Check by hand: SameSite cookies or a header check can also protect it.")
        if "password" in form["types"]:
            if form["method"] == "get":
                report.add("forms", "medium", "Password form uses GET", url,
                           detail + ". The password ends up in the address, logs and history.")
            if urlsplit(action).scheme == "http":
                report.add("forms", "high", "Password sent without encryption", url, detail)


def check_methods(report, client, url):
    parts = urlsplit(url)
    allowed = set()
    result = client.get(url, method="OPTIONS", redirects=0)
    for name, value in result[2] if result else []:
        if name.lower() in ("allow", "public"):
            allowed |= {m.strip().upper() for m in value.split(",")}
    risky = sorted(allowed & {"PUT", "DELETE", "PATCH", "CONNECT", "PROPFIND", "MOVE", "COPY", "MKCOL"})
    if risky:
        report.add("methods", "low", f"The server offers HTTP methods that can change data: {', '.join(risky)}", url,
                   "Only listed by the server. They were not tried.")
    marker = "ghostrecon-trace-check"
    result = client.get(f"{parts.scheme}://{parts.netloc}/", method="TRACE", headers={"X-Check": marker}, redirects=0)
    if result and result[1] == 200 and marker in result[3]:
        report.add("methods", "low", "HTTP TRACE is on", url, "The server repeats the request, including its headers.")


def folders(urls):
    found = {}
    for url in urls:
        parts = urlsplit(url)
        path = parts.path.rsplit("/", 1)[0]
        while path:
            found[f"{parts.scheme}://{parts.netloc}{path}/"] = None
            path = path.rsplit("/", 1)[0]
    return list(found)


def check_listing(report, client, urls):
    for url in folders(urls)[:MAX_FOLDERS]:
        result = client.get(url, redirects=0)
        if result and result[1] == 200 and LISTING.search(result[3][:20_000]):
            names = re.findall(r'href="([^"?/.][^"]*)"', result[3])[:8]
            report.add("listing", "medium", "Directory listing", url, "Files shown: " + ", ".join(names))


def run(urls, rate):
    urls = list(dict.fromkeys(urls))
    allowed = {urlsplit(url)[:2] for url in urls}
    client, report, seen = Client(allowed, rate), Report(), list(urls)
    first = {}
    for url in urls:
        result = client.get(url)
        if not result:
            continue
        final, status, headers, body = result
        site = urlsplit(final)[:2]
        if site not in first:                       # headers are the same across a site, so judge them once
            first[site] = final
            check_headers(report, final, headers, body)
        check_cookies(report, first[site], headers)
        page = Forms()
        page.feed(body)
        check_forms(report, final, page)
        for link in page.links:
            try:
                if urlsplit(urljoin(final, link))[:2] in allowed:
                    seen.append(urljoin(final, link))
            except ValueError:
                continue
    for url in first.values():
        check_cors(report, client, url)
        check_methods(report, client, url)
    check_listing(report, client, seen)
    return list(report.rows.values()), len(first)


def main():
    parser = argparse.ArgumentParser(description="Check headers, cookies, forms, directory listing and HTTP methods.")
    parser.add_argument("--urls", required=True, help="file with one URL per line")
    parser.add_argument("--rate", type=int, default=50, help="requests per second")
    parser.add_argument("--output", required=True, help="JSON file to write")
    args = parser.parse_args()
    urls = [line.strip() for line in Path(args.urls).read_text(encoding="utf-8").splitlines() if line.strip()]
    rows, reached = run(urls, max(1, args.rate))
    Path(args.output).write_text(json.dumps(rows, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"{len(rows)} findings")
    return 0 if reached else 1


if __name__ == "__main__":
    raise SystemExit(main())

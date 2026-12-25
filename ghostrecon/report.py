"""Turns whatever a run produced into report/summary.json and report/report.html."""
import html
import json
import re
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit

from . import NAME, VERSION, runner

SEVERITIES = ("critical", "high", "medium", "low", "info")
LABELS = {
    runner.COMPLETED: "Completed", runner.TIMEOUT: "Timed out", runner.ERROR: "Error",
    runner.BY_USER: "Turned off", runner.OUT_OF_SCOPE: "Out of scope",
}


def load_json(path):
    """Parsed JSON, or None when the file is missing, empty or cut short."""
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return None


def load_json_lines(path):
    rows = []
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return rows
    for line in lines:
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict):
            rows.append(row)
    return rows


def _text_lines(path):
    try:
        return list(filter(None, map(str.strip, path.read_text(encoding="utf-8", errors="replace").splitlines())))
    except OSError:
        return []


def _finding(severity, tool, title, where="", detail=""):
    severity = str(severity).lower()
    severity = {"informational": "info", "warn": "low", "unknown": "info"}.get(severity, severity)
    return {"severity": severity if severity in SEVERITIES else "info", "tool": tool,
            "title": str(title)[:300], "where": str(where)[:500], "detail": str(detail)[:1000]}


# --- one reader per tool ----------------------------------------------------

def read_ports(folder):
    ports = []
    try:
        root = ET.parse(folder / "nmap" / "nmap_scan.xml").getroot()
    except (OSError, ET.ParseError):       # nmap was stopped before it closed the file
        for line in _text_lines(folder / "nmap" / "nmap_scan.nmap"):
            match = re.match(r"(\d+)/(\w+)\s+open\s+(\S+)\s*(.*)", line)
            if match:
                ports.append(dict(zip(("port", "protocol", "service", "version"), match.groups(), strict=True)))
        return ports
    for port in root.iter("port"):
        state = port.find("state")
        if state is None or state.get("state") != "open":
            continue
        service = port.find("service")
        info = service.attrib if service is not None else {}
        version = " ".join(filter(None, (info.get("product"), info.get("version"), info.get("extrainfo"))))
        ports.append({"port": port.get("portid"), "protocol": port.get("protocol"),
                      "service": info.get("name", ""), "version": version})
    return ports


def read_slowloris(folder):
    text = "\n".join(_text_lines(folder / "nmap" / "slowloris_check.nmap"))
    if "LIKELY VULNERABLE" in text:
        yield _finding("medium", "nmap", "Likely vulnerable to Slowloris denial of service")


def read_testssl(folder):
    for row in load_json(folder / "ssl" / "testssl_result.json") or []:
        if str(row.get("severity", "")).lower() in ("critical", "high", "medium", "low"):
            text = "none set" if row.get("finding") == "--" else row.get("finding")
            yield _finding(row["severity"], "testssl", f"{row.get('id')}: {text}",
                           f"{str(row.get('ip', '')).split('/')[0]}:{row.get('port', '')}", row.get("cve", ""))


def read_nuclei(folder):
    for row in load_json(folder / "vuln" / "nuclei.json") or []:
        info = row.get("info") or {}
        yield _finding(info.get("severity"), "nuclei", info.get("name") or row.get("template-id"),
                       row.get("matched-at") or row.get("host"), info.get("description") or "")


def read_nikto(folder):
    routine = ("Target", "Start Time", "End Time", "Server:", "SSL Info", "Nikto", "Root page", "Multiple IPs",
               "Platform:", "ERROR:", "No CGI Directories")
    for line in _text_lines(folder / "vuln" / "nikto.txt"):
        text = line.removeprefix("+ ")
        if not line.startswith("+ ") or text.startswith(routine) or re.match(r"\d+ host\(s\)|.*requests: ", text):
            continue
        yield _finding("info", "nikto", re.sub(r"^((OSVDB)?-\d+: |\[\d+\] )|[: ]+$", "", text))


def read_zap(folder):
    risks = {"3": "high", "2": "medium", "1": "low", "0": "info"}
    for site in (load_json(folder / "vuln" / "zap_baseline.json") or {}).get("site") or []:
        for alert in site.get("alerts") or []:
            places = [i.get("uri", "") for i in alert.get("instances") or []]
            more = f" and {len(places) - 1} more" if len(places) > 1 else ""
            detail = re.sub(r"<[^>]+>", " ", alert.get("desc") or "").strip()
            yield _finding(risks.get(str(alert.get("riskcode")), "info"), "zap", alert.get("name"),
                           (places[0] + more) if places else site.get("@name", ""), detail)


def read_wpscan(folder):
    data = load_json(folder / "vuln" / "wpscan.json") or {}
    parts = [data.get("version") or {}, data.get("main_theme") or {}, *(data.get("plugins") or {}).values()]
    for part in parts:
        for issue in part.get("vulnerabilities") or []:
            yield _finding("medium", "wpscan", issue.get("title"), data.get("target_url", ""))
    for item in data.get("interesting_findings") or []:
        yield _finding("info", "wpscan", item.get("to_s"), item.get("url", ""))


def read_w3af(folder):
    for line in _text_lines(folder / "vuln" / "w3af.txt"):
        if "vulnerability" in line.lower():
            yield _finding("medium", "w3af", line)


def read_sqlmap(folder):
    for log in sorted((folder / "exploit" / "sqlmap").glob("*/log")):
        text = log.read_text(encoding="utf-8", errors="replace")
        for block in re.split(r"(?m)^Parameter: ", text)[1:]:
            kinds = ", ".join(dict.fromkeys(re.findall(r"Type: (.+)", block)))
            yield _finding("critical", "sqlmap", f"SQL injection in parameter {block.splitlines()[0]}",
                           log.parent.name, kinds)


def read_dalfox(folder):
    rows = load_json(folder / "exploit" / "dalfox.json") or []
    for row in rows if isinstance(rows, list) else []:
        if row.get("type") in ("V", "R"):
            certain = row["type"] == "V"
            yield _finding("high" if certain else "medium", "dalfox",
                           f"Cross-site scripting in parameter {row.get('param')}"
                           + ("" if certain else " (reflected, not verified)"),
                           str(row.get("data", "")).split("?")[0], f"Example: {row.get('data')}")


def read_commix(folder):
    """Commix nests its results by target, so collect every record that names an injectable parameter."""
    def walk(node, url=""):
        if isinstance(node, list):
            for item in node:
                yield from walk(item, url)
        elif isinstance(node, dict):
            url = node.get("url") or node.get("target") or url
            if node.get("parameter") and (node.get("technique") or node.get("payload")):
                yield _finding("critical", "commix", f"Command injection in parameter {node['parameter']}",
                               url if isinstance(url, str) else "", node.get("technique") or "")
            else:
                for value in node.values():
                    yield from walk(value, url)
    yield from walk(load_json(folder / "exploit" / "commix.json"))


def read_wafw00f(folder):
    for row in load_json(folder / "recon" / "wafw00f.json") or []:
        if row.get("detected"):
            name = row.get("firewall") or "unknown type"
            yield _finding("info", "wafw00f", f"A web firewall protects the site: {name}", row.get("url", ""),
                           "It can block or change scan requests, so missing findings prove less.")


def read_sslyze(folder):
    for server in (load_json(folder / "ssl" / "sslyze.json") or {}).get("server_scan_results") or []:
        location = server.get("server_location") or {}
        where = f"{location.get('hostname', '')}:{location.get('port', '')}"
        results = {name: (part or {}).get("result") or {} for name, part in (server.get("scan_result") or {}).items()}
        for name, label, severity in (("ssl_2_0", "SSL 2.0", "high"), ("ssl_3_0", "SSL 3.0", "high"),
                                      ("tls_1_0", "TLS 1.0", "low"), ("tls_1_1", "TLS 1.1", "low")):
            if results.get(f"{name}_cipher_suites", {}).get("accepted_cipher_suites"):
                yield _finding(severity, "sslyze", f"Outdated protocol accepted: {label}", where)
        if results.get("heartbleed", {}).get("is_vulnerable_to_heartbleed"):
            yield _finding("critical", "sslyze", "Vulnerable to Heartbleed", where, "CVE-2014-0160")
        if results.get("openssl_ccs_injection", {}).get("is_vulnerable_to_ccs_injection"):
            yield _finding("high", "sslyze", "Vulnerable to OpenSSL CCS injection", where, "CVE-2014-0224")
        if str(results.get("robot", {}).get("robot_result", "")).startswith("VULNERABLE"):
            yield _finding("high", "sslyze", "Vulnerable to ROBOT", where, results["robot"]["robot_result"])
        if results.get("tls_compression", {}).get("supports_compression"):
            yield _finding("medium", "sslyze", "TLS compression is on (CRIME)", where)
        if results.get("session_renegotiation", {}).get("is_vulnerable_to_client_renegotiation_dos"):
            yield _finding("medium", "sslyze", "Clients can renegotiate, which allows denial of service", where)
        for chain in results.get("certificate_info", {}).get("certificate_deployments") or []:
            checks = chain.get("path_validation_results") or []
            if checks and not any(check.get("was_validation_successful") for check in checks):
                reason = next((check.get("validation_error") for check in checks if check.get("validation_error")), "")
                yield _finding("high", "sslyze", "Browsers do not trust the certificate", where, reason)


def read_web_checks(folder):
    for row in load_json(folder / "vuln" / "web_checks.json") or []:
        yield _finding(row["severity"], "web_checks", row["title"], row["where"], row["detail"])


def _source_url(folder, path):
    """The address that a saved copy of a page or script came from."""
    names = load_json(folder / "recon" / "source" / "index.json") or {}
    return names.get("/".join(str(path).split("/")[-2:]), str(path))


def _retire_components(folder):
    for item in (load_json(folder / "vuln" / "retire.json") or {}).get("data") or []:
        for part in item.get("results") or []:
            yield _source_url(folder, item.get("file", "")), part


def read_retire(folder):
    for url, part in _retire_components(folder):
        for flaw in part.get("vulnerabilities") or []:
            names = flaw.get("identifiers") or {}
            number = ", ".join(names.get("CVE") or []) or names.get("githubID") or "known flaw"
            fixed = str(flaw.get("below", ""))
            fixed = f" Fixed in {fixed}." if fixed and "999" not in fixed else ""      # 999: no fixed version exists
            yield _finding(flaw.get("severity"), "retire", f"{part.get('component')} {part.get('version')}: {number}", url,
                           f"{names.get('summary', '').rstrip('.')}.{fixed}")


def read_gitleaks(folder):
    for row in load_json(folder / "vuln" / "gitleaks.json") or []:
        yield _finding("high", "gitleaks", f"Possible secret in page source: {row.get('RuleID')}",
                       _source_url(folder, row.get("File", "")),
                       f"{row.get('Description', '')} Line {row.get('StartLine')}, starts with {row.get('Secret', '')}")


def read_droopescan(folder):
    data = load_json(folder / "vuln" / "droopescan.json") or {}
    system = str(data.get("cms_name") or "CMS").capitalize()
    for kind, label in (("plugins", "module"), ("themes", "theme")):
        for item in (data.get(kind) or {}).get("finds") or []:
            yield _finding("info", "droopescan", f"{system} {label} found: {item.get('name')}", item.get("url", ""))
    for item in (data.get("interesting urls") or {}).get("finds") or []:
        yield _finding("info", "droopescan", f"{system}: {item.get('description')}", item.get("url", ""))


def read_joomscan(folder):
    """Messages come as a "[+] check" line, then "[++] result" lines. Only results that found something count."""
    text = "\n".join(_text_lines(folder / "vuln" / "joomscan.txt"))
    nothing = re.compile(r"\b(not (found|vulnerable|detected)|is not)\b|^Joomla \d|^\s*$", re.I)
    for block in re.split(r"\[\+\] ", text.split("Your Report")[0])[1:]:
        check, *results = re.split(r"\[\+\+\] ", block)
        for result in results:
            line = " ".join(result.split())
            if not nothing.search(line):
                risky = re.search(r"CVE-|vulnerab|exploit|backup|config|listing", f"{check} {line}", re.I)
                title = re.split(r" (?:EDB|CVE|Path) :", line)[0]
                yield _finding("medium" if risky else "info", "joomscan", f"{' '.join(check.split())}: {title}", "", line)


READERS = (read_slowloris, read_testssl, read_sslyze, read_web_checks, read_retire, read_gitleaks, read_wafw00f,
           read_droopescan, read_joomscan, read_nuclei, read_nikto, read_zap, read_wpscan, read_w3af,
           read_sqlmap, read_dalfox, read_commix)


def read_paths(folder):
    found = {}
    for row in (load_json(folder / "dir" / "ffuf.json") or {}).get("results") or []:
        found.setdefault(urlsplit(row.get("url", "")).path, (row.get("status"), []))[1].append("ffuf")
    for line in _text_lines(folder / "dir" / "gobuster.txt"):
        match = re.match(r"(\S+)\s+\(Status: (\d+)\)", line)
        if match:
            path = "/" + match.group(1).lstrip("/")
            found.setdefault(path, (int(match.group(2)), []))[1].append("gobuster")
    for row in load_json(folder / "dir" / "katana.json") or []:
        parts = urlsplit((row.get("request") or {}).get("endpoint") or "")
        status = (row.get("response") or {}).get("status_code")
        if parts.path and status and status != 404:
            found.setdefault(parts.path, (status, []))[1].append("katana")
    data = load_json(folder / "dir" / "dirsearch.json")
    for row in (data.get("results") or [] if isinstance(data, dict) else []):
        if row.get("status") != 404:
            path = urlsplit(row.get("url") or row.get("path") or "").path
            found.setdefault(path, (row.get("status"), []))[1].append("dirsearch")
    return [{"path": p, "status": s, "found_by": sorted(set(t))} for p, (s, t) in sorted(found.items())]


def read_params(folder):
    data = load_json(folder / "param" / "arjun.json")
    return [{"url": url, "method": row.get("method", "GET"), "params": row["params"]}
            for url, row in (data.items() if isinstance(data, dict) else [])
            if isinstance(row, dict) and row.get("params")]


SAME_PRODUCT = {"apache httpd": "apache", "apache http server": "apache", "jquery javascript library": "jquery",
                "vue.js": "vue", "bootstrap.bundle": "bootstrap"}


def read_versions(folder):
    """Every product version the target disclosed, from every tool, one row per product and version."""
    rows = list(load_json(folder / "recon" / "source_versions.json") or [])

    def add(product, version, source, where, evidence):
        rows.append({"product": str(product), "version": str(version), "source": source, "where": str(where),
                     "evidence": str(evidence)[:200]})

    try:
        services = ET.parse(folder / "nmap" / "nmap_scan.xml").getroot().iter("port")
    except (OSError, ET.ParseError):
        services = ()
    for port in services:
        service = port.find("service")
        if service is not None and service.get("product") and service.get("version"):
            add(service.get("product"), service.get("version"), "nmap service scan",
                f"port {port.get('portid')}/{port.get('protocol')}", service.get("extrainfo") or service.get("name", ""))
    for row in load_json_lines(folder / "recon" / "httpx.json"):
        for tech in row.get("tech") or []:
            product, _, version = str(tech).rpartition(":")
            if product and re.match(r"v?\d", version):
                add(product, version, "httpx", row.get("url", ""), tech)
    for row in load_json(folder / "recon" / "whatweb.json") or []:
        for product, plugin in (row.get("plugins") or {}).items():
            for version in plugin.get("version") or []:
                add(product, version, "whatweb", row.get("target", ""), f"{product} {version}")
    for url, part in _retire_components(folder):
        add(part.get("component"), part.get("version"), "retire", url, f"found by {part.get('detection')}")
    drupal = load_json(folder / "vuln" / "droopescan.json") or {}
    for version in ((drupal.get("version") or {}).get("finds") or [])[:5]:
        add(str(drupal.get("cms_name") or "CMS").capitalize(), version, "droopescan", drupal.get("host", ""),
            "one of the versions that fit the site's files")
    joomla = re.search(r"Joomla (\d+(?:\.\d+)+)", "\n".join(_text_lines(folder / "vuln" / "joomscan.txt")))
    if joomla:
        add("Joomla", joomla[1], "joomscan", "", joomla[0])
    data = load_json(folder / "vuln" / "wpscan.json") or {}
    if (data.get("version") or {}).get("number"):
        add("WordPress", data["version"]["number"], "wpscan", data.get("target_url", ""),
            data["version"].get("found_by", ""))
    parts = {**(data.get("plugins") or {}), **({"theme": data["main_theme"]} if data.get("main_theme") else {})}
    for name, part in parts.items():
        if (part.get("version") or {}).get("number"):
            add(part.get("slug") or name, part["version"]["number"], "wpscan", part.get("location", ""),
                part["version"].get("found_by", ""))
    for row in load_json(folder / "vuln" / "nuclei.json") or []:
        info = row.get("info") or {}
        if info.get("severity") == "info" and {"tech", "detect"} & set(info.get("tags") or []):
            for value in row.get("extracted-results") or []:
                match = re.fullmatch(r"\D{0,40}?v?(\d+(?:\.\d+)+[\w.-]*)", str(value))
                if match:
                    name = re.sub(r"\s*-?\s*(version )?detect(ion)?$", "", str(info.get("name")), flags=re.I)
                    add(name, match[1], "nuclei", row.get("matched-at", ""), value)

    merged = {}
    for row in rows:
        name = SAME_PRODUCT.get(row["product"].lower(), row["product"].lower())
        entry = merged.setdefault((name, row["version"].lower()),
                                  {"product": row["product"], "version": row["version"], "seen": []})
        seen = {k: row[k] for k in ("source", "where", "evidence")}
        if seen not in entry["seen"]:
            entry["seen"].append(seen)
    return [merged[key] for key in sorted(merged)]


def _safely(read, folder, problems, default):
    """One unreadable result file must not cost the user the whole report."""
    try:
        result = read(folder)
        return result if isinstance(result, list) else list(result)
    except Exception as error:      # noqa: BLE001 - formats belong to other projects and do change
        problems.append(f"{read.__name__.removeprefix('read_')} results could not be read: {type(error).__name__}")
        return default


def summarize(folder, meta, status):
    problems = []
    findings = [f for read in READERS for f in _safely(read, folder, problems, [])]
    findings = list({(f["tool"], f["title"], f["where"]): f for f in findings}.values())
    findings.sort(key=lambda f: SEVERITIES.index(f["severity"]))
    phases = status["phases"]
    hosts = [h for h in _text_lines(folder / "recon" / "hosts_in_scope.txt")]
    return {
        "tool": f"{NAME} {VERSION}", **meta,
        "phases": phases,
        "completed_phases": [n for n, p in phases.items() if p["status"] == runner.COMPLETED],
        "skipped_phases": [{"phase": n, "status": p["status"], "reason": p["reason"]}
                           for n, p in phases.items() if p["status"] != runner.COMPLETED],
        "out_of_scope_hosts": [{"host": h, **d} for h, d in status["out_of_scope_hosts"].items()],
        "severity_counts": {s: sum(f["severity"] == s for f in findings) for s in SEVERITIES},
        "findings": findings,
        "hosts_in_scope": hosts,
        "live_hosts": [{"url": r.get("url"), "status": r.get("status_code"), "title": r.get("title", ""),
                        "tech": r.get("tech") or []} for r in load_json_lines(folder / "recon" / "httpx.json")],
        "open_ports": _safely(read_ports, folder, problems, []),
        "paths": _safely(read_paths, folder, problems, []),
        "parameters": _safely(read_params, folder, problems, []),
        "versions": _safely(read_versions, folder, problems, []),
        "report_notes": problems,
    }


# --- HTML -------------------------------------------------------------------

STYLE = """
:root{--bg:#f6f7f8;--card:#fff;--text:#1c2126;--dim:#5b6670;--line:#dfe3e6;--accent:#0f6e74}
@media(prefers-color-scheme:dark){:root{--bg:#14181b;--card:#1c2226;--text:#e4e8ea;--dim:#9aa5ad;--line:#313a40;--accent:#5cc4c9}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.55 system-ui,sans-serif}
main{max-width:1080px;margin:auto;padding:32px 20px 64px}h1{font-size:26px;margin:0 0 4px}
h2{font-size:18px;margin:36px 0 10px}p{margin:6px 0}.dim{color:var(--dim)}
.counts{display:flex;flex-wrap:wrap;gap:10px;margin:22px 0}.counts div{background:var(--card);border:1px solid var(--line);
border-radius:6px;padding:10px 16px;min-width:96px}.counts b{display:block;font-size:22px}
.wrap{overflow-x:auto;background:var(--card);border:1px solid var(--line);border-radius:6px}
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:8px 12px;border-bottom:1px solid var(--line);
vertical-align:top;overflow-wrap:anywhere}tr:last-child td{border-bottom:0}
th{font-size:13px;color:var(--dim);white-space:nowrap}
.findings td:nth-child(2){white-space:nowrap}.findings td:nth-child(4){min-width:230px}
.versions td:nth-child(3){min-width:150px}.versions td:nth-child(4){min-width:220px}
code{font-size:13px}a{color:var(--accent)}
td:first-child{white-space:nowrap}.tag{font-size:13px;font-weight:600}
.critical{color:#c0264b}.high{color:#c2410c}.medium{color:#a16207}.low{color:#2563a8}.info{color:var(--dim)}
@media(prefers-color-scheme:dark){.critical{color:#ff7a97}.high{color:#ff9d66}.medium{color:#e6bd4f}.low{color:#7db7ee}}
"""


def _e(value):
    return html.escape(str(value if value is not None else ""))


def _table(title, headers, rows, empty):
    kind = title.split()[0].lower()
    if not rows:
        return f"<h2>{_e(title)}</h2><p class=dim>{_e(empty)}</p>"
    head = "".join(f"<th>{_e(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
    return f"<h2>{_e(title)}</h2><div class=wrap><table class={kind}><tr>{head}</tr>{body}</table></div>"


def _page(title, body):
    return "".join((
        "<!DOCTYPE html><html lang=en><head><meta charset=utf-8>",
        "<meta name=viewport content='width=device-width,initial-scale=1'>",
        # Everything in a report comes from a scanned site, so the page may not run or load anything.
        "<meta http-equiv=Content-Security-Policy content=\"default-src 'none'; style-src 'unsafe-inline'\">",
        f"<title>{_e(title)}</title><style>{STYLE}</style></head><body><main>{body}</main></body></html>\n"))


def render_versions(s):
    """The separate report of disclosed versions."""
    rows = []
    for item in s["versions"]:
        seen = item["seen"]
        sources = ", ".join(dict.fromkeys(place["source"] for place in seen))
        places = list(dict.fromkeys(place["where"] for place in seen))
        more = f"<p class=dim>and {len(places) - 3} more</p>" if len(places) > 3 else ""
        rows.append([_e(item["product"]), _e(item["version"]), _e(sources),
                     "<br>".join(_e(place) for place in places[:3]) + more, f"<code>{_e(seen[0]['evidence'])}</code>"])
    looked = s["phases"].get("source_versions", {})
    note = ("" if looked.get("status") == runner.COMPLETED else
            f"<p>Page source was not searched: {_e(looked.get('reason') or 'the scan did not run')}.</p>")
    return _page(f"{s['project']}: disclosed versions", "".join((
        f"<h1>Disclosed versions</h1><p class=dim>{_e(s['target'])}. Project {_e(s['project'])}. {_e(s['started'])}.</p>",
        f"<p>{len(rows)} product versions can be read from the outside. Compare them with the newest releases and with "
        "published flaws. A version can be wrong: servers can hide or fake it, and Linux distributions fix flaws "
        f"without changing the number.</p>{note}",
        _table("Versions", ("Product", "Version", "Found by", "Where", "Evidence"), rows, "No versions were found."),
        "<p class=dim><a href=report.html>Back to the main report</a></p>")))


def render_html(s):
    done, total = len(s["completed_phases"]), len(s["phases"])
    lead = (f"{done} of {total} phases completed." if done else
            "Nothing completed. No phase finished in this run, so an empty result here does not mean the target is safe.")
    counts = "".join(f"<div><b class={n}>{c}</b>{n.capitalize()}</div>" for n, c in s["severity_counts"].items())
    findings = [[f"<span class='tag {f['severity']}'>{f['severity'].capitalize()}</span>", _e(f["tool"]),
                 _e(f["title"]) + (f"<p class=dim>{_e(f['detail'])}</p>" if f["detail"] else ""), _e(f["where"])]
                for f in s["findings"]]
    skipped = [[_e(p["phase"]), _e(LABELS[p["status"]]), _e(p["reason"])] for p in s["skipped_phases"]]
    outside = [[_e(h["host"]), "Out of scope", _e(f"discovered but out of scope, skipped (found by {h['found_by']})")]
               for h in s["out_of_scope_hosts"]]
    notes = "".join(f"<p class=dim>{_e(n)}</p>" for n in s["report_notes"])
    return _page(f"{s['project']}: {NAME} report", "".join((
        f"<h1>{_e(s['target'])}</h1><p class=dim>Project {_e(s['project'])}. Scope: {_e(s['scope'])}. "
        f"Ports: {_e(s.get('ports', 'the usual ones'))}. "
        f"Intensity: {_e(s['intensity'])}. {_e(s['started'])} to {_e(s['finished'])}.</p>",
        f"<p>{_e(lead)} <a href=versions.html>{len(s['versions'])} software versions disclosed</a>, in a separate "
        f"report.</p>{notes}<div class=counts>{counts}</div>",
        _table("Findings", ("Severity", "Tool", "Finding", "Where"), findings,
               "No findings were recorded by the phases that completed."),
        _table("Skipped Phases", ("Phase or host", "Status", "Reason"), skipped + outside, "Every phase completed."),
        _table("Open ports", ("Port", "Service", "Version"),
               [[_e(f"{p['port']}/{p['protocol']}"), _e(p["service"]), _e(p["version"])] for p in s["open_ports"]],
               "None recorded."),
        _table("Live hosts", ("URL", "Status", "Title", "Technology"),
               [[_e(h["url"]), _e(h["status"]), _e(h["title"]), _e(", ".join(h["tech"]))] for h in s["live_hosts"]],
               "None recorded."),
        _table("Paths", ("Path", "Status", "Found by"),
               [[_e(p["path"]), _e(p["status"]), _e(", ".join(p["found_by"]))] for p in s["paths"]], "None recorded."),
        _table("Parameters", ("URL", "Method", "Names"),
               [[_e(p["url"]), _e(p["method"]), _e(", ".join(p["params"]))] for p in s["parameters"]], "None recorded."),
        _table("Completed phases", ("Phase", "Seconds", "Note", "Command"),
               [[_e(n), _e(s["phases"][n].get("seconds")), _e(s["phases"][n]["reason"]),
                 f"<code>{_e(s['phases'][n].get('command'))}</code>"]
                for n in s["completed_phases"]], "None."),
        f"<p class=dim>Raw output is in the project folder. Made by {_e(s['tool'])}.</p>",
    )))


def write_report(folder, meta, status):
    summary = summarize(folder, meta, status)
    runner.write_json(folder / "report" / "summary.json", summary)
    runner.write_json(folder / "report" / "versions.json", summary["versions"])
    for name, render in (("report.html", render_html), ("versions.html", render_versions)):
        temp = folder / "report" / f"{name}.tmp"
        temp.write_text(render(summary), encoding="utf-8")
        temp.replace(folder / "report" / name)
    return summary

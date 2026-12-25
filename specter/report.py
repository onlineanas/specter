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
            yield _finding(row["severity"], "testssl", f"{row.get('id')}: {row.get('finding')}",
                           f"{str(row.get('ip', '')).split('/')[0]}:{row.get('port', '')}", row.get("cve", ""))


def read_nuclei(folder):
    for row in load_json(folder / "vuln" / "nuclei.json") or []:
        info = row.get("info") or {}
        yield _finding(info.get("severity"), "nuclei", info.get("name") or row.get("template-id"),
                       row.get("matched-at") or row.get("host"), info.get("description") or "")


def read_nikto(folder):
    routine = ("Target", "Start Time", "End Time", "Server:", "SSL Info", "Nikto", "Root page", "Multiple IPs")
    for line in _text_lines(folder / "vuln" / "nikto.txt"):
        text = line.removeprefix("+ ")
        if not line.startswith("+ ") or text.startswith(routine) or re.match(r"\d+ host\(s\)|.*requests: ", text):
            continue
        yield _finding("info", "nikto", re.sub(r"^(OSVDB)?-\d+: ", "", text))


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


READERS = (read_slowloris, read_testssl, read_nuclei, read_nikto, read_zap, read_wpscan, read_w3af,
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
code{font-size:13px}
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
    return "".join((
        "<!DOCTYPE html><html lang=en><head><meta charset=utf-8>",
        "<meta name=viewport content='width=device-width,initial-scale=1'>",
        # Everything below comes from a scanned site, so the page may not run or load anything.
        "<meta http-equiv=Content-Security-Policy content=\"default-src 'none'; style-src 'unsafe-inline'\">",
        f"<title>{_e(s['project'])}: {_e(NAME)} report</title><style>{STYLE}</style></head><body><main>",
        f"<h1>{_e(s['target'])}</h1><p class=dim>Project {_e(s['project'])}. Scope: {_e(s['scope'])}. "
        f"Intensity: {_e(s['intensity'])}. {_e(s['started'])} to {_e(s['finished'])}.</p>",
        f"<p>{_e(lead)}</p>{notes}<div class=counts>{counts}</div>",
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
        f"<p class=dim>Raw output is in the project folder. Made by {_e(s['tool'])}.</p></main></body></html>\n",
    ))


def write_report(folder, meta, status):
    summary = summarize(folder, meta, status)
    runner.write_json(folder / "report" / "summary.json", summary)
    temp = folder / "report" / "report.html.tmp"
    temp.write_text(render_html(summary), encoding="utf-8")
    temp.replace(folder / "report" / "report.html")
    return summary

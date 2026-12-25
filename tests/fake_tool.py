"""Stands in for every real tool in the offline tests: writes small, realistic output files."""
import json
import os
import sys

name, args = sys.argv[1], sys.argv[2:]
mode = os.environ.get("FAKE_MODE", "")
with open(os.environ["FAKE_CALLS"], "a", encoding="utf-8") as calls:
    calls.write(json.dumps([name, args]) + "\n")
if mode == "fail" or mode == f"fail:{name}":
    print(f"{name}: error: connection refused")
    sys.exit(3)
if mode == f"empty:{name}":
    sys.exit(0)
if mode == f"hang:{name}":
    import time
    time.sleep(999)


def after(flag):
    return args[args.index(flag) + 1]


def save(path, data):
    with open(path, "w", encoding="utf-8") as out:
        out.write(data if isinstance(data, str) else json.dumps(data))


url = os.environ.get("FAKE_URL", "http://127.0.0.1/")
if name == "subfinder":
    save(after("-o"), "api.example.com\nevil.example.net\n")
elif name == "amass":
    save(after("-o"), "api.example.com\n")
elif name == "assetfinder":
    print("dev.example.com")
elif name == "whois":
    print("Domain Name: EXAMPLE.COM")
elif name == "theharvester":
    save(after("-f") + ".json", {"hosts": ["mail.example.com:192.0.2.1"]})
elif name in ("dnsx", "httpx"):
    save(after("-o"), json.dumps({"url": url, "status_code": 200, "title": "<script>alert(1)</script>",
                                  "tech": ["WordPress"]}) + "\n")
elif name == "masscan":
    save(after("-oJ"), [{"ip": "192.0.2.1", "ports": [{"port": 4444}]}])
elif name == "nmap":
    base = after("-oA")
    save(base + ".nmap", "80/tcp open http Apache\n")
    save(base + ".gnmap", "Host\n")
    save(base + ".xml", '<nmaprun><host><ports><port protocol="tcp" portid="80"><state state="open"/>'
                        '<service name="http" product="Apache" version="2.4.25"/></port></ports></host></nmaprun>')
elif name == "testssl":
    save(after("--jsonfile"), [{"id": "TLS1", "severity": "LOW", "finding": "offered"}])
    sys.exit(4)
elif name == "ffuf":
    save(after("-o"), {"results": [{"url": url + "admin", "status": 200}]})
elif name == "gobuster":
    save(after("-o"), "admin (Status: 200) [Size: 3]\n")
elif name == "dirsearch":
    save(after("-o"), {"results": [{"url": url + "login", "status": 200}]})
elif name == "arjun":
    save(after("-oJ"), {url: {"method": "GET", "params": ["debug"]}})
elif name == "source_versions":
    os.makedirs(after("--save") + "/001", exist_ok=True)
    save(after("--save") + "/001/jquery.js", "x")
    save(after("--save") + "/index.json", {"001/jquery.js": url + "jquery.js"})
    save(after("--output"), [{"product": "jQuery", "version": "1.12.4", "source": "page source", "where": url,
                              "evidence": "<script src=jquery-1.12.4.js>"}])
elif name == "paramspider":
    os.makedirs("results", exist_ok=True)
    save(f"results/{after('-d')}.txt", f"{url}old?ref=FUZZ\nhttps://evil.example.net/?x=FUZZ\n")
elif name == "whatweb":
    save(next(a for a in args if a.startswith("--log-json=")).split("=", 1)[1],
         [{"target": url, "plugins": {"PHP": {"version": ["7.4.3"]}, os.environ.get("FAKE_CMS", "Title"): {}}}])
elif name == "wafw00f":
    save(after("-o"), [{"detected": True, "firewall": "MockWall", "url": url}])
elif name == "sslyze":
    save(after("--json_out"), {"server_scan_results": [{
        "server_location": {"hostname": "127.0.0.1", "port": 443},
        "scan_result": {"tls_1_0_cipher_suites": {"result": {"accepted_cipher_suites": [{}]}},
                        "heartbleed": {"result": {"is_vulnerable_to_heartbleed": False}}, "robot": {"result": None}}}]})
    sys.exit(1)
elif name == "katana":
    rows = [{"request": {"method": "GET", "endpoint": url + path}, "response": {
        "status_code": 200, "headers": {"Content-Type": "text/html"}}} for path in ("about", "cart?item=1", "cart?item=2")]
    rows.append({"request": {"method": "GET", "endpoint": "https://evil.example.net/?a=1"}})
    save(after("-o"), "".join(json.dumps(row) + "\n" for row in rows))
elif name == "web_checks":
    save(after("--output"), [{"check": "csrf", "severity": "medium", "title": "Form without a CSRF token", "where": url,
                              "detail": "<b>x</b>"}])
elif name == "retire":
    save(after("--outputpath"), {"data": [{"file": "/x/001/jquery.js", "results": [{
        "component": "jquery", "version": "1.12.4", "vulnerabilities": [
            {"severity": "medium", "below": "3.5.0", "identifiers": {"CVE": ["CVE-2020-11022"], "summary": "XSS"}}]}]}]})
    sys.exit(13)
elif name == "gitleaks":
    save(after("--report-path"), [{"RuleID": "aws", "File": "001/jquery.js", "StartLine": 1, "Secret": "AKIA..."}])
elif name == "droopescan":
    print("[+] No themes found.\n" + json.dumps({"host": url, "cms_name": "drupal", "version": {"finds": ["7.57"]},
                                                 "plugins": {"finds": [{"name": "views", "url": url + "views"}]}}))
elif name == "joomscan":
    print("[+] Detecting Joomla Version\n[++] Joomla 3.4.4\n\n[+] Core Joomla Vulnerability\n"
          "[++] Joomla! 3.2.x < 3.4.4 - SQL Injection\nEDB : x\n\n[+] Finding common log files name\n"
          "[++] error log is not found")
elif name == "nuclei":
    save(after("-o"), json.dumps({"info": {"name": "<img src=x onerror=alert(1)>", "severity": "high"},
                                  "matched-at": url}) + '\n{"info": {"name": "cut sh')
    if mode == "dropped":
        host = url.split("/")[2]
        print(f"[INF] Skipped {host} from target list as found unresponsive\n[INF] Skipped x:4040 from target list closed")
elif name == "nikto":
    save(after("-output"), "- Nikto v2\n+ Target Host: x\n+ /admin: Interesting page.\n")
elif name == "zap":
    save(os.path.join(os.environ["FAKE_ZAP"], "zap_baseline.json"),
         {"site": [{"@name": url, "alerts": [{"name": "Missing header", "riskcode": "1", "instances": []}]}]})
    sys.exit(2)
elif name == "wpscan":
    save(after("-o"), {"target_url": url, "version": {"vulnerabilities": [{"title": "Old core"}]}})
    sys.exit(5)
elif name == "sqlmap":
    folder = os.path.join(after("--output-dir"), "127.0.0.1")
    os.makedirs(folder)
    save(os.path.join(folder, "log"), "Parameter: id (GET)\n    Type: boolean-based blind\n")
elif name == "dalfox":
    save(after("-o"), json.dumps({"type": "V", "param": "q", "data": url}) + "\n")
elif name == "commix":
    save(after("--report-json"), [{"url": url, "injections": [{"parameter": "host", "technique": "classic"}]}])

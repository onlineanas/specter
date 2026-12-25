"""Runs the real tools, through the real command line, against the vulnerable mock server.

Checks that every phase that applies to a local target completes and writes output. The passive recon
tools need a public domain, so they cannot be covered here. Takes 20 to 45 minutes, mostly nuclei.

    python3 tests/live_test.py
"""
import json
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(REPO), str(REPO / "tests")]

import mock_target  # noqa: E402

OUTPUT = {
    "httpx": "recon/httpx.json", "whatweb": "recon/whatweb.json", "wafw00f": "recon/wafw00f.json",
    "sslyze": "ssl/sslyze.json", "katana": "dir/katana.json", "web_checks": "vuln/web_checks.json",
    "retire": "vuln/retire.json", "gitleaks": "vuln/gitleaks.json",
    "nmap": "nmap/nmap_scan.xml", "slowloris_check": "nmap/slowloris_check.xml",
    "testssl": "ssl/testssl_result.json", "ffuf": "dir/ffuf.json", "gobuster": "dir/gobuster.txt",
    "dirsearch": "dir/dirsearch.json", "arjun": "param/arjun.json",
    "source_versions": "recon/source_versions.json", "nuclei": "vuln/nuclei.json",
    "nikto": "vuln/nikto.txt", "zap": "vuln/zap_baseline.json", "sqlmap": "exploit/sqlmap/127.0.0.1/log",
    "dalfox": "exploit/dalfox.json", "commix": "exploit/commix.json",
}


def main():
    _, secure = mock_target.start()
    name = f"live-test-{int(time.time())}"
    answers = ["yes", f"https://127.0.0.1:{secure.server_port}/", name, "127.0.0.1", "", "",
               "y", "y", "y", "y", "y", "y", "y", "exploit 127.0.0.1", "", "standard", "aggressive", "y"]
    subprocess.run([str(REPO / "ghostrecon.sh")], input="\n".join(answers) + "\n", text=True, check=True)
    folder = REPO / "projects" / name
    summary = json.loads((folder / "report" / "summary.json").read_text())
    problems = []
    for phase, output in OUTPUT.items():
        result = summary["phases"][phase]
        path = folder / output
        if result["status"] != "completed":
            problems.append(f"{phase}: {result['status']}, {result['reason']}")
        elif not path.exists() or path.stat().st_size < 5:
            problems.append(f"{phase}: completed, but {output} is empty")
    found = {f["tool"] for f in summary["findings"] if f["severity"] in ("critical", "high")}
    problems += [f"{tool} missed the vulnerability planted for it" for tool in ("sqlmap", "dalfox", "commix")
                 if tool not in found]
    versions = {(v["product"].lower(), v["version"]) for v in summary["versions"]}
    problems += [f"version of {product} not found" for product, version in
                 (("jquery", "1.12.4"), ("mockcms", "4.2.1"), ("express", "^4.16.0")) if (product, version) not in versions]
    print("\n" + ("\n".join(["FAILED", *problems]) if problems else f"PASSED: {len(OUTPUT)} phases gave real output"))
    return bool(problems)


if __name__ == "__main__":
    sys.exit(main())

# Specter

![Version](https://img.shields.io/badge/version-1.0.0-0f6e74) ![Python](https://img.shields.io/badge/python-3.10%2B-0f6e74) ![Platform](https://img.shields.io/badge/platform-Kali%20%7C%20Ubuntu%2022.04%2B-0f6e74)

Specter is a guided command-line tool that runs 22 security tools against one target and puts the results in a single
report. It covers recon, ports, TLS, path discovery, web vulnerabilities and, if you ask for it, exploitation. Every
phase has a time limit. A phase that fails, times out or is turned off is skipped, and the report says why.

> **Authorized testing only. You must have explicit written permission to scan this target.**
> Scanning systems without permission is a crime in most countries. You are responsible for how you use this tool.

[![A Specter scan in the terminal](docs/media/specter-demo.gif)](docs/media/specter-demo.mp4)

**[Watch the full video](docs/media/specter-demo.mp4)**: installing, scanning a local test server, and reading the
report. It has captions and no sound.

## Quick start

```bash
git clone https://github.com/onlineanas/specter.git && cd specter && ./install.sh && ./specter.sh
```

The first install takes about 10 minutes. Use `./specter.sh --dry-run` to see every command before you run anything, and
`sudo ./specter.sh` to include masscan and nmap's faster scan.

## Documentation

| Guide | What is in it |
|---|---|
| [Install guide](docs/INSTALL.md) | Requirements, step-by-step install, Docker, updating, uninstalling |
| [Usage guide](docs/USAGE.md) | Commands, every question explained, intensity, a safe practice target |
| [Configuration](docs/CONFIGURATION.md) | Every setting, time limits, wordlists, WPScan key |
| [Tools and phases](docs/TOOLS.md) | All 23 phases, tested versions, and how they feed each other |
| [Results and reports](docs/REPORTS.md) | Folder layout, status values, reading findings, using the JSON |
| [How it works](docs/ARCHITECTURE.md) | Code overview, adding a tool, tests |
| [Troubleshooting](docs/TROUBLESHOOTING.md) | Common messages and what to do |
| [Changelog](CHANGELOG.md), [Security](SECURITY.md), [Contributing](CONTRIBUTING.md) | Project information |

## What is included

| Module | Tools | Default |
|---|---|---|
| Recon | whois, subfinder, amass, assetfinder, theHarvester, dnsx, httpx | On |
| Ports | masscan, nmap, and a separate Slowloris check | On, Slowloris off |
| SSL/TLS | testssl.sh | On |
| Discovery | ffuf, gobuster, dirsearch, arjun | On |
| Vulnerabilities | nuclei, nikto, OWASP ZAP, WPScan, w3af (optional) | On, w3af off |
| Exploitation | sqlmap, dalfox, commix | Off |

## Report

![The HTML report](docs/media/report.png)

## Scope rules

- Nothing touches the network until you type `yes` under the disclaimer. This applies to every command.
- On every run you type the exact domain or IP address you are authorized to test. It must be the target itself or a
  parent domain. Ranges, wildcards, lists and shared suffixes such as `co.uk` or `github.io` are refused.
- Subdomains are in scope only if you say your permission covers them. They get a DNS lookup, an httpx probe and a
  nuclei scan. Every other tool runs on the target only.
- Hosts found through subdomain discovery, links or redirects are checked against the scope. Anything outside is listed
  in the report as "discovered but out of scope, skipped" and is never scanned.
- Recon tools send the domain name to public sources such as certificate logs and search engines.
- **Exploitation** is off by default. Choose the module, then type `exploit <target>`. These tools send real payloads
  and submit forms, which can change or damage data.
- **The Slowloris check** is related to denial of service, so it has its own question.

## Status

Version 1.0.0, released 25 December 2026. Tested on Ubuntu 22.04 and 24.04. It is built for Kali Linux too, but that
install has not been tested yet. The [changelog](CHANGELOG.md) lists what else is untested.

## License

[MIT](LICENSE). The tools that Specter installs have their own licenses.

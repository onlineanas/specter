# GhostRecon

![Version](https://img.shields.io/badge/version-1.0.1-0f6e74) ![Python](https://img.shields.io/badge/python-3.10%2B-0f6e74) ![Platform](https://img.shields.io/badge/platform-Kali%20%7C%20Parrot%20%7C%20Ubuntu%2022.04%2B-0f6e74)

GhostRecon is a guided command-line tool that runs 30 security tools and two checks of its own against one target, and
puts the results in a single report. It covers recon, ports, TLS, path discovery, web vulnerabilities and, if you ask for
it, exploitation. A second report lists every software version the target gives away. Every phase has a time limit. A
phase that fails, times out or is turned off is skipped, and the report says why.

GhostRecon was called Specter up to version 1.0.0.

> **Authorized testing only. You must have explicit written permission to scan this target.**
> Scanning systems without permission is a crime in most countries. You are responsible for how you use this tool.

[![A GhostRecon scan in the terminal](docs/media/ghostrecon-demo.gif)](docs/media/ghostrecon-demo.mp4)

**[Watch the full video](docs/media/ghostrecon-demo.mp4)**: installing, scanning a local test server, and reading the
report. It has captions and no sound.

## Quick start

```bash
git clone https://github.com/onlineanas/specter.git ghostrecon && cd ghostrecon && ./install.sh && ./ghostrecon.sh
```

The first install takes 10 to 20 minutes. Use `./ghostrecon.sh --dry-run` to see every command before you run anything, and
`sudo ./ghostrecon.sh` to include masscan and nmap's faster scan.

## Documentation

| Guide | What is in it |
|---|---|
| [Install guide](docs/INSTALL.md) | Requirements, step-by-step install, Docker, updating, uninstalling |
| [Usage guide](docs/USAGE.md) | Commands, every question explained, intensity, a safe practice target |
| [Configuration](docs/CONFIGURATION.md) | Every setting, ports, wordlists, time limits, WPScan key |
| [Tools and phases](docs/TOOLS.md) | All 34 phases, tested versions, and how they feed each other |
| [Results and reports](docs/REPORTS.md) | The two reports, folder layout, status values, using the JSON |
| [How it works](docs/ARCHITECTURE.md) | Code overview, adding a tool, tests |
| [Troubleshooting](docs/TROUBLESHOOTING.md) | Common messages and what to do |
| [Changelog](CHANGELOG.md), [Security](SECURITY.md), [Contributing](CONTRIBUTING.md) | Project information |

## What is included

| Module | Tools | Default |
|---|---|---|
| Recon | whois, subfinder, amass, assetfinder, theHarvester, ParamSpider, dnsx, httpx, WhatWeb, wafw00f | On |
| Ports | masscan, nmap with enumeration scripts, and a separate Slowloris check | On, Slowloris off |
| SSL/TLS | testssl.sh, sslyze. Skipped if the target offers no TLS | On |
| Discovery | katana, ffuf, gobuster, dirsearch, arjun, and a built-in version finder | On |
| Vulnerabilities | Built-in web checks, Retire.js, gitleaks, nuclei, nikto, OWASP ZAP, WPScan, droopescan, JoomScan, w3af (optional) | On, w3af off |
| Exploitation | sqlmap, dalfox, commix | Off |

The built-in web checks look for missing security headers, weak cookies, forms without a CSRF token, directory listings
and risky HTTP methods. WPScan, droopescan and JoomScan run only when WordPress, Drupal, SilverStripe, Moodle or Joomla is
detected.

You can also:

- scan only certain ports, or leave some out
- skip any single scan by name
- choose quick, standard or deep wordlists. The lists are included

## Reports

![The HTML report](docs/media/report.png)

The versions report collects what the target discloses in its headers, page source, scripts, network services and error
pages, with the place where each version was found:

![The versions report](docs/media/versions.png)

## Tools stay current

The installer has no list of fixed versions. It looks up the newest release of each tool when you run it, installs missing
dependencies, and leaves working tools alone. If a source is offline or a project has disappeared, that tool is skipped,
the rest is installed, and a list at the end names what is missing and why. `./ghostrecon.sh --update-tools` updates
everything later. The [install guide](docs/INSTALL.md#latest-versions) lists the few exceptions.

## Scope rules

- Nothing touches the network until you type `yes` under the disclaimer. This applies to every command.
- On every run you type the exact domain or IP address you are authorized to test. It must be the target itself or a
  parent domain. Ranges, wildcards, lists and shared suffixes such as `co.uk` or `github.io` are refused.
- Subdomains are in scope only if you say your permission covers them. They get a DNS lookup, an httpx probe, a
  version check and a nuclei scan. Every other tool runs on the target only.
- Hosts found through subdomain discovery, links or redirects are checked against the scope. Anything outside is listed
  in the report as "discovered but out of scope, skipped" and is never scanned.
- Recon tools send the domain name to public sources such as certificate logs, search engines and the Internet Archive.
- **Exploitation** is off by default. Choose the module, then type `exploit <target>`. These tools send real payloads
  and submit forms, which can change or damage data.
- **The Slowloris check** is related to denial of service, so it has its own question.

## Status

Version 1.0.1, released 25 December 2026. Tested on Ubuntu 22.04 and 24.04. It is built for Kali Linux and
Parrot OS too. It starts and scans there, but the tool installation on them has not been tested yet. The
[changelog](CHANGELOG.md) lists what else is untested.

## License

[MIT](LICENSE). The included SecLists wordlists are also [MIT](wordlists/seclists/LICENSE). The tools that GhostRecon
installs have their own licenses.

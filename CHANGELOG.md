# Changelog

Versions follow [Semantic Versioning](https://semver.org/).

## 1.0.1 - 2026-12-25

Specter is now called **GhostRecon**.

Added:

- Tools: ParamSpider, WhatWeb, wafw00f, sslyze, katana, Retire.js, gitleaks, droopescan (Drupal, SilverStripe, Moodle) and
  JoomScan. The scanners for one kind of site run only when it is detected.
- Built-in web checks: missing security headers, cookie flags, forms without a CSRF token, unsafe password forms,
  directory listings, CORS, and the TRACE, PUT and DELETE methods.
- A separate report of every disclosed software version, `versions.html` and `versions.json`.
- Optional questions to scan only certain ports, leave ports out, and skip single scans by name.
- Quick, standard and deep wordlists, with six lists from SecLists included.
- About 50 more nmap enumeration scripts, and more default ports.
- The installer lists every tool it could not install, with the reason, in `tools/install-summary.txt` too.

Changed:

- The installer finds the newest version of each tool when it runs, including new major versions of the Go tools. It
  installs a current Node.js or Go when the system's own is too old, and skips sources that no longer exist.
- Moving or renaming the main folder no longer breaks the tools: the next install repairs them.

Fixed:

- nuclei could stop testing the target early, after one of its templates failed to reach an unrelated website. Templates
  that contact other hosts are now left out, and the report says so if nuclei stops early for another reason.
- One broken package source no longer blocks the whole installation, and an unexpected error in one tool no longer stops
  the others. Leftovers of an interrupted install are replaced.
- Docker is installed completely on Debian 13, Kali and Parrot, where its command is a separate package.
- Each Python tool has its own environment, so their requirements cannot clash.

Upgrading from 1.0.0:

- `specter.sh` is now `ghostrecon.sh`. Run `./install.sh` once to get the new tools.
- In `config.yaml`, `wordlist` was replaced by `wordlists` and `wordlist_sets`.
- Your old results in `projects/` stay where they are.

Not included: **Grabber**. Its own author says not to use it, and it needs Python 2. dalfox, sqlmap, nuclei and dirsearch
cover its checks. **w3af** is listed but off, because it needs Python 2 as well.

Tested on Ubuntu 22.04 and 24.04, with Python 3.10 to 3.14. On Kali 2026.4 and Parrot OS 7.5, GhostRecon starts, handles
missing tools and writes its reports.

Not tested yet: installing the tools on Kali and Parrot, WPScan with its live database, and passive recon (including
ParamSpider) against a public domain.

## 1.0.0 - 2026-12-25

First release.

- Guided scan with 23 phases in six modules: recon, ports, SSL/TLS, discovery, vulnerabilities and exploitation.
- Disclaimer and typed scope on every run. Out-of-scope hosts are recorded and never scanned.
- Exploitation off by default, with a second typed confirmation. The Slowloris check is confirmed separately.
- Light, Normal and Aggressive intensity.
- A time limit for every phase, and a reason for every skipped phase.
- HTML and JSON reports.
- `--install`, `--update-tools`, `--doctor` and `--dry-run`.
- Dockerfile.

Tested on Ubuntu 22.04 and 24.04.

Not tested yet: installing on Kali Linux, WPScan with its live database, passive recon against a public domain, and ZAP
on Ubuntu 22.04.

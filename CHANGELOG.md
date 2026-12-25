# Changelog

Versions follow [Semantic Versioning](https://semver.org/).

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

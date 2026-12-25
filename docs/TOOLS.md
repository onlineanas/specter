# Tools and phases

Phases run in this order. "Tested version" is what the installer fetched on 25 December 2026 on Ubuntu 24.04. Except
where noted, the installer always takes the newest version.

| # | Phase | Module | What it does | Tested version | Installed from |
|---|---|---|---|---|---|
| 1 | whois | recon | Registration details | 5.5.22 | apt |
| 2 | subfinder | recon | Subdomains from public sources | 2.17.0 | Go |
| 3 | amass | recon | Subdomains, passive mode only | 4.2.0 (kept on v4) | Go |
| 4 | assetfinder | recon | Subdomains from public sources | 0.1.1 | Go |
| 5 | theharvester | recon | Hosts and email addresses from public sources | 4.11.1 (pinned) | GitHub, into the venv |
| 6 | dnsx | recon | Resolves the in-scope names | 1.3.1 | Go |
| 7 | httpx | recon | Finds live web servers and their technology | 1.13.1 | Go |
| 8 | masscan | ports | Checks all 65,535 ports. Needs root | 1.3.2 | apt |
| 9 | nmap | ports | Services, versions, headers, certificates | 7.94 | apt |
| 10 | slowloris_check | ports | Slowloris exposure. Asked separately | nmap script | apt |
| 11 | testssl | ssl | Protocols, ciphers, certificate, known TLS flaws | 3.3dev | GitHub |
| 12 | ffuf | discovery | Finds paths | 2.x | Go |
| 13 | gobuster | discovery | Finds paths | 3.8.2 | Go |
| 14 | dirsearch | discovery | Finds paths | 0.5.0 | PyPI |
| 15 | arjun | discovery | Finds hidden parameters on the discovered pages | 2.2.7 | PyPI |
| 16 | nuclei | vuln | Template-based checks | 3.11.1 | Go |
| 17 | nikto | vuln | Web server checks | 2.1.5 | apt |
| 18 | zap | vuln | OWASP ZAP baseline: spider and passive checks | 2.17.1 | Docker |
| 19 | wpscan | vuln | WordPress checks, only if WordPress is found | 4.2.1 | RubyGems |
| 20 | w3af | vuln | Optional, off by default | not working (needs Python 2) | GitHub |
| 21 | sqlmap | exploit | SQL injection | 1.10.12 | PyPI |
| 22 | dalfox | exploit | Cross-site scripting | 2.13.2 | Go |
| 23 | commix | exploit | Command injection | 4.3 | GitHub |

## How phases feed each other

- In-scope subdomains go to dnsx and httpx. Those with a live web server also go to nuclei.
- Ports found by masscan are added to nmap's list.
- Pages found by ffuf go to arjun.
- Links with parameters and arjun's results go to sqlmap, dalfox and commix.

## Choices that keep scans in bounds

- nuclei leaves out templates tagged `dos`, `intrusive` or `bruteforce`, and does not follow redirects.
- nikto leaves out its denial-of-service tests.
- nmap's web scripts would follow redirects to other hosts. A small script in `specter/nse/` stops that.
- ZAP runs silently: no telemetry and no add-on downloads during a scan.
- commix leaves out its file-based technique, which writes files to the target.
- sqlmap and commix are limited to the target's own host and port.

## Choices about versions

- **amass** stays on version 4. Version 5 needs a background service.
- **theHarvester** comes from GitHub, because the PyPI package with that name is an empty placeholder. The release
  depends on Python: 4.11.1 for 3.12 and newer, 4.8.0 for 3.11, 4.6.0 for 3.10.
- **httpx** is ProjectDiscovery's tool. A Python library installs a command with the same name, so Specter checks which
  one it found.
- On older systems, pip and gem pick the newest version that system supports. `--doctor` then keeps showing the tool as
  outdated.

Each tool has its own license and authors. Specter installs them, but does not include them.

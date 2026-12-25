# Tools and phases

Phases run in this order. "Tested version" is what the installer fetched on 25 December 2026 on Ubuntu 24.04. Except
where noted, the installer always takes the newest version.

| # | Phase | Module | What it does | Tested version | Installed from |
|---|---|---|---|---|---|
| 1 | whois | recon | Registration details | 5.5.22 | apt |
| 2 | subfinder | recon | Subdomains from public sources | 2.17.0 | Go |
| 3 | amass | recon | Subdomains, passive mode only | 4.2.0 (kept on v4) | Go |
| 4 | assetfinder | recon | Subdomains from public sources | 0.1.1 | Go |
| 5 | theharvester | recon | Hosts and email addresses from public sources | 4.11.1 | GitHub |
| 6 | paramspider | recon | Old addresses with parameters, from the Internet Archive | GitHub, December 2026 | GitHub |
| 7 | dnsx | recon | Resolves the in-scope names | 1.3.1 | Go |
| 8 | httpx | recon | Finds live web servers and their technology | 1.13.1 | Go |
| 9 | whatweb | recon | Server software, frameworks and content management system | 0.5.5 | apt |
| 10 | wafw00f | recon | Recognises web application firewalls | 2.4.2 | PyPI |
| 11 | masscan | ports | Checks all 65,535 ports. Needs root | 1.3.2 | apt |
| 12 | nmap | ports | Services, versions, and more than 50 enumeration scripts | 7.94 | apt |
| 13 | slowloris_check | ports | Slowloris exposure. Asked separately | nmap script | apt |
| 14 | testssl | ssl | Protocols, ciphers, certificate, known TLS flaws | 3.3dev | GitHub |
| 15 | sslyze | ssl | Certificate trust, and a comparison with Mozilla's advice | 7.0.1 | PyPI |
| 16 | katana | discovery | Crawls the site, including links in scripts | 1.9.0 | Go |
| 17 | ffuf | discovery | Finds paths | 2.x | Go |
| 18 | gobuster | discovery | Finds paths | 3.8.2 | Go |
| 19 | dirsearch | discovery | Finds paths | 0.5.0 | PyPI |
| 20 | arjun | discovery | Finds hidden parameters on the discovered pages | 2.2.7 | PyPI |
| 21 | source_versions | discovery | Software versions in pages, scripts, headers and error pages | built in | - |
| 22 | web_checks | vuln | Headers, cookies, CSRF tokens, directory listing, HTTP methods | built in | - |
| 23 | retire | vuln | JavaScript libraries with known flaws | 6.1.3 | npm |
| 24 | gitleaks | vuln | Passwords and keys in the page source | 8.30.1 | Go |
| 25 | nuclei | vuln | Template-based checks | 3.11.1 | Go |
| 26 | nikto | vuln | Web server checks | 2.1.5 | apt |
| 27 | zap | vuln | OWASP ZAP baseline: spider and passive checks | 2.17.1 | Docker |
| 28 | wpscan | vuln | Only if WordPress is found | 4.2.1 | RubyGems |
| 29 | droopescan | vuln | Only if Drupal, SilverStripe or Moodle is found | 1.45.1 | PyPI |
| 30 | joomscan | vuln | Only if Joomla is found | 0.0.7 | GitHub |
| 31 | w3af | vuln | Optional, off by default | not working (needs Python 2) | GitHub |
| 32 | sqlmap | exploit | SQL injection | 1.10.12 | PyPI |
| 33 | dalfox | exploit | Cross-site scripting | 2.13.2 | Go |
| 34 | commix | exploit | Command injection | 4.3 | GitHub |

## How phases feed each other

- In-scope subdomains go to dnsx and httpx. Those with a live web server also go to nuclei.
- Ports found by masscan are added to nmap's list.
- Pages found by katana and ffuf go to arjun, the version finder and the web checks.
- The version finder saves the pages and scripts it reads. Retire.js and gitleaks search those copies, so they send
  nothing to the target themselves.
- httpx, WhatWeb and the page itself decide which content management system scanner runs.
- Links with parameters, ParamSpider's addresses and arjun's results go to sqlmap, dalfox and commix.

## The built-in web checks

| Check | Reported when |
|---|---|
| Headers | Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy or, on HTTPS, Strict-Transport-Security is missing |
| Cookies | `Secure`, `HttpOnly` or `SameSite` is missing |
| CSRF | A form that sends data with POST has no field that looks like a token |
| Password forms | The password is sent without HTTPS, or ends up in the address |
| Directory listing | A folder shows its contents |
| HTTP methods | The server answers TRACE, or its OPTIONS answer offers PUT, DELETE or another method that changes data |
| CORS | Any website may read answers that belong to a signed-in user |

They only read pages. They never submit a form, and never send PUT or DELETE. A missing token field is a hint: the site
can protect the form in another way, so test it by hand.

## Choices that keep scans in bounds

- nuclei leaves out templates tagged `dos`, `intrusive` or `bruteforce`, and does not follow redirects.
- nuclei also leaves out templates that contact other websites, for example to try a leaked key at its provider.
- nikto leaves out its denial-of-service tests.
- nmap's web scripts would follow redirects to other hosts. A small script in `ghostrecon/nse/` stops that.
- ZAP runs silently: no telemetry and no add-on downloads during a scan.
- JoomScan runs with a small module that keeps it on the target, slows it to the chosen rate, and skips its two exploit
  attempts.
- commix leaves out its file-based technique, which writes files to the target.
- sqlmap and commix are limited to the target's own host and port.

## Choices about versions

- **amass** stays on version 4. Version 5 needs a background service.
- **theHarvester** comes from GitHub, because the PyPI package with that name is an empty placeholder. The
  installer picks the newest release that supports your Python version.
- **httpx** is ProjectDiscovery's tool. A Python library installs a command with the same name, so GhostRecon checks which
  one it found.
- On older systems, pip and gem pick the newest version that system supports. `--doctor` then keeps showing the tool as
  outdated.

## Left out on purpose

- **Grabber**: its author says not to use it, and it needs Python 2. dalfox, sqlmap, nuclei and dirsearch cover its checks.
- **Slowloris attack tools**: they exist to take servers down. GhostRecon only checks for the weakness.

Each tool has its own license and authors. GhostRecon installs them, but does not include them.

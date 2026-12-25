# Configuration

Defaults are in `config.yaml` in the main folder. Your answers for a run are saved, with the settings used, in
`projects/<name>/config.yaml`. The target and scope are never defaults: you type them on every run.

| Setting | Default | Meaning |
|---|---|---|
| `scan_intensity` | `normal` | The answer you get by pressing Enter at the intensity question |
| `rate_limits.<level>.nmap_timing` | `T2`, `T3`, `T4` | nmap's `-T` option, T0 to T4 |
| `rate_limits.<level>.ffuf_rate` | 10, 50, 150 | Requests per second for ffuf and the other web tools |
| `rate_limits.<level>.nuclei_rate_limit` | 10, 50, 150 | Requests per second for nuclei |
| `rate_limits.<level>.global_concurrency` | 2, 5, 10 | Parallel workers inside each tool |
| `rate_limits.<level>.masscan_rate` | 100, 500, 1500 | Packets per second for masscan |
| `modules.<name>` | all `true` except `exploit` | The default answer at each module question |
| `tools.<name>` | all `true` except `w3af` | `false` leaves the tool out even if its module is on |
| `timeouts.<phase>` | see below | Seconds before a phase is stopped |
| `ports` | about 50 common ports | Ports for nmap when you type none. The target's own port and ports found by masscan are added |
| `exclude_ports` | empty | Ports that no run may touch, such as `"25,9100"` |
| `nmap_enumeration` | `true` | `false` runs only the basic web and TLS scripts |
| `wordlists` | `standard` | The default answer: `quick`, `standard` or `deep` |
| `wordlist_sets.<set>.<tool>` | see `config.yaml` | The files that ffuf, gobuster and dirsearch use in each set |
| `zap_image` | `ghcr.io/zaproxy/zaproxy:stable` | The ZAP image to run |
| `nuclei_interactsh` | `false` | `true` allows out-of-band checks through public interactsh servers |

Setting `modules.exploit` to `true` only changes the default answer. The typed confirmation is still required.

## Time limits

| Seconds | Phases |
|---|---|
| 300 (`default`) | whois, subfinder, assetfinder, paramspider, dnsx, httpx, whatweb, wafw00f, sslyze, source_versions, web_checks, retire, gitleaks |
| 600 | amass, theharvester, katana, arjun, wpscan |
| 900 | masscan, testssl, nikto, zap, droopescan, joomscan, w3af |
| 1200 | nmap, slowloris_check, sqlmap, commix |
| 1800 | dalfox |
| 2700 | ffuf, gobuster, dirsearch |
| 3600 | nuclei |

## Wordlists

The files in `wordlists/` are listed in [its README](../wordlists/README.md). Each set names one or more files per tool.
GhostRecon merges them and removes duplicates. To add your own list, or one from the `seclists` package on Kali:

```yaml
wordlist_sets:
  deep:
    ffuf:
      - "wordlists/seclists/common.txt"
      - "/usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt"
```

Keep the other tools and sets as they are. `builtin` stands for dirsearch's own list and works only for dirsearch. Raise
the time limits of ffuf, gobuster and dirsearch for very large lists.

## WPScan API key

WPScan needs a key from wpscan.com to list known vulnerabilities. Set it before you start GhostRecon:

```bash
export WPSCAN_API_TOKEN=your-key
sudo --preserve-env=WPSCAN_API_TOKEN ./ghostrecon.sh
```

## File format

`config.yaml` uses a small part of YAML: nested keys, text, numbers, `true` and `false`, comments and simple lists.
Anchors, multi-line text and inline maps are not supported. A mistake stops GhostRecon with a message before any scan.

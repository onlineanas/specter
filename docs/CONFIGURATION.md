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
| `ports` | 26 common ports | Ports for nmap. The target's own port and ports found by masscan are added |
| `wordlist` | `wordlists/common.txt` | Used by ffuf, gobuster and dirsearch |
| `zap_image` | `ghcr.io/zaproxy/zaproxy:stable` | The ZAP image to run |
| `nuclei_interactsh` | `false` | `true` allows out-of-band checks through public interactsh servers |

Setting `modules.exploit` to `true` only changes the default answer. The typed confirmation is still required.

## Time limits

| Seconds | Phases |
|---|---|
| 300 (`default`) | whois, subfinder, assetfinder, dnsx, httpx |
| 600 | amass, theharvester, ffuf, gobuster, arjun, wpscan |
| 900 | masscan, nmap, testssl, dirsearch, nikto, zap, w3af |
| 1200 | slowloris_check, sqlmap, commix |
| 1800 | dalfox |
| 3600 | nuclei |

## Use a larger wordlist

The included list has about 300 entries. For example, with SecLists on Kali:

```bash
sudo apt-get install -y seclists
```

```yaml
wordlist: "/usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt"
```

Large lists take longer. Raise the time limits of ffuf, gobuster and dirsearch to match.

## WPScan API key

WPScan needs a key from wpscan.com to list known vulnerabilities. Set it before you start Specter:

```bash
export WPSCAN_API_TOKEN=your-key
sudo --preserve-env=WPSCAN_API_TOKEN ./specter.sh
```

## File format

`config.yaml` uses a small part of YAML: nested keys, text, numbers, `true` and `false`, comments and simple lists.
Anchors, multi-line text and inline maps are not supported. A mistake stops Specter with a message before any scan.

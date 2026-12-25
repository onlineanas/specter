# Results and reports

```
projects/<name>/
├── config.yaml            answers and settings of this run
├── recon/                 subfinder.txt, httpx.json, whatweb.json, source_versions.json, ...
│   └── source/            copies of the pages and scripts that were read
├── nmap/                  nmap_scan.nmap, .xml and .gnmap, masscan.json
├── ssl/                   testssl_result.json, sslyze.json
├── dir/                   katana.json, ffuf.json, gobuster.txt, dirsearch.json
├── param/                 arjun.json, paramspider.txt
├── vuln/                  web_checks.json, retire.json, gitleaks.json, nuclei.json, nikto.txt, ...
├── exploit/               sqlmap/, dalfox.json, commix.json
├── logs/                  run.log (all output), status.json (status of each phase)
└── report/                report.html, versions.html, summary.json, versions.json
```

## The HTML report

Open `report/report.html` in any browser. It is one file and loads nothing from the internet. It shows:

1. The target, scope, intensity and times.
2. How many findings there are at each severity.
3. Findings, most severe first.
4. Skipped phases and out-of-scope hosts, with the reason for each.
5. Open ports, live hosts, paths and parameters.
6. Completed phases, with the exact command and how long it took.

## The versions report

`report/versions.html` lists every software version the target gives away, one line per product and version:

- **Where it was found:** a header, the page source, a script's name or content, a public file such as `package.json`, an
  error page, or a network service.
- **Seen by:** the tools that reported it.

The main report links to it. `versions.json` holds the same list. GhostRecon does not check whether a version is outdated,
except for the JavaScript libraries that Retire.js knows. A version can also be wrong or hidden: some systems, such as
Debian, fix flaws without changing the number.

![The versions report](media/versions.png)

## Phase status

| Status | Meaning |
|---|---|
| `completed` | The tool finished. The note says if it returned no results |
| `skipped_timeout` | Stopped at its time limit. Partial results are kept |
| `skipped_error` | It failed, is not installed, or does not apply to this target |
| `skipped_by_user` | Turned off, not confirmed, or stopped with Ctrl-C |
| `skipped_out_of_scope` | Outside the scope you typed |

## Reading the findings

- Severity comes from each tool. nikto gives none, so its findings show as Info.
- Findings are automated and can be wrong. Confirm each one by hand before you report it.
- "Reflected, not verified" from dalfox is a hint, not proof.
- An empty report does not prove that a target is safe. Check the skipped phases first.

## Use the results in scripts

```bash
jq '.severity_counts' projects/<name>/report/summary.json
jq -r '.findings[] | select(.severity=="high") | [.tool,.title,.where] | @tsv' projects/<name>/report/summary.json
jq -r '.[] | [.product,.version] | @tsv' projects/<name>/report/versions.json
jq -r '.skipped_phases[] | [.phase,.status,.reason] | @tsv' projects/<name>/report/summary.json
```

Reports can contain sensitive details about your client. `projects/` is in `.gitignore`, so git does not pick it up.

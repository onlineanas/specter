# Results and reports

```
projects/<name>/
├── config.yaml            answers and settings of this run
├── recon/                 subfinder.txt, amass.txt, theharvester.json, httpx.json, ...
├── nmap/                  nmap_scan.nmap, .xml and .gnmap, masscan.json
├── ssl/                   testssl_result.json
├── dir/                   ffuf.json, gobuster.txt, dirsearch.json
├── param/                 arjun.json
├── vuln/                  nuclei.json, nikto.txt, zap_baseline.json, wpscan.json
├── exploit/               sqlmap/, dalfox.json, commix.json
├── logs/                  run.log (all output), status.json (status of each phase)
└── report/                report.html, summary.json
```

## The HTML report

Open `report/report.html` in any browser. It is one file and loads nothing from the internet. It shows:

1. The target, scope, intensity and times.
2. How many findings there are at each severity.
3. Findings, most severe first.
4. Skipped phases and out-of-scope hosts, with the reason for each.
5. Open ports, live hosts, paths and parameters.
6. Completed phases, with the exact command and how long it took.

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
jq -r '.skipped_phases[] | [.phase,.status,.reason] | @tsv' projects/<name>/report/summary.json
```

Reports can contain sensitive details about your client. `projects/` is in `.gitignore`, so git does not pick it up.

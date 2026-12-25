# Usage guide

## Commands

| Command | What it does |
|---|---|
| `./ghostrecon.sh` | Asks the questions, then scans |
| `./ghostrecon.sh --dry-run` | Asks the questions, then prints every command without running any |
| `./ghostrecon.sh --doctor` | Reports missing, broken and outdated tools without scanning |
| `./ghostrecon.sh --update-tools` | Updates every tool, then exits |
| `./ghostrecon.sh --install` | Installs missing tools, then exits. Same as `./install.sh` |
| `./ghostrecon.sh --version` | Prints the version |
| `./ghostrecon.sh --help` | Prints the options |
| `--no-shell-rc` | With an install or update, leaves your shell start-up file alone |

Every command except `--version` and `--help` shows the disclaimer first and stops unless you type `yes`.

## The questions, in order

1. **Confirmation.** Type `yes`.
2. **Target.** A URL, a domain or one IP address, such as `https://app.example.com/shop/`. If you leave out `http://`
   or `https://`, GhostRecon tries HTTPS first.
3. **Project name.** Used as the folder name. Characters other than letters, digits, `-` and `_` become `-`.
4. **Authorized scope.** Type the target's own host name, or a parent domain that your permission covers. GhostRecon then
   asks if the subdomains are covered too.
5. **Ports**, optional. First the only ports to scan, then ports to leave out. Enter skips both. See below.
6. **Modules.** Answer `y` or `n` for each. Enter keeps the default.
7. **Slowloris check**, if the port module is on. Off by default.
8. **Exploitation confirmation**, if you chose that module. Type `exploit <target>` exactly.
9. **Skip any?** GhostRecon lists the scans in this run. Type the names you want to leave out, such as `amass, nikto`.
10. **Wordlists.** `quick`, `standard` or `deep`.
11. **Intensity.** `light`, `normal` or `aggressive`.
12. **Summary.** Nothing starts until you answer `y`.

![The questions in the terminal](media/questions.png)

## Ports

Write ports as `80,443,8000-8100`. The limits apply to every tool that connects to the target, not only to nmap:

- masscan and nmap get only the allowed ports.
- Links and redirects to other ports are not followed.
- nuclei leaves out its network templates and the web templates with a fixed port of their own.

The port in the target URL is always scanned and cannot be left out. For ports that must never be touched, in any run, set
`exclude_ports` in `config.yaml`.

## Wordlists

| | Quick | Standard | Deep |
|---|---|---|---|
| ffuf | 299 | about 5,100 | about 16,500 |
| gobuster | 299 | about 2,600 | about 22,500 |
| dirsearch | 299 | its own list, about 9,700 | its own list, about 9,700 |

Each tool uses a different list, so they do not repeat the same work. Deep at Light intensity takes hours.

## Intensity

| | Light | Normal | Aggressive |
|---|---|---|---|
| Web requests per second | 10 | 50 | 150 |
| nuclei requests per second | 10 | 50 | 150 |
| Parallel workers | 2 | 5 | 10 |
| nmap timing | T2 | T3 | T4 |
| masscan packets per second | 100 | 500 | 1500 |

Start with Light on production systems. nuclei sends about 90,000 requests per site, so at Light it will reach its
one-hour limit. Raise `timeouts.nuclei` in `config.yaml` if you want it to finish.

## During a scan

![A finished scan in the terminal](media/scan.png)

- Ctrl-C skips the current phase.
- Ctrl-C twice within two seconds stops the run. The report is still written.
- All tool output goes to `projects/<name>/logs/run.log`. Follow it from another terminal with `tail -f`.

## Try it safely

The repository has a deliberately vulnerable server that only listens on your own machine:

```bash
python3 tests/mock_target.py
```

In a second terminal, run `./ghostrecon.sh` with the target `http://127.0.0.1:8180/` and the scope `127.0.0.1`.
Stop the server with Ctrl-C when you are done.

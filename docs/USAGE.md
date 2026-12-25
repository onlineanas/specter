# Usage guide

## Commands

| Command | What it does |
|---|---|
| `./specter.sh` | Asks the questions, then scans |
| `./specter.sh --dry-run` | Asks the questions, then prints every command without running any |
| `./specter.sh --doctor` | Reports missing, broken and outdated tools without scanning |
| `./specter.sh --update-tools` | Updates every tool, then exits |
| `./specter.sh --install` | Installs missing tools, then exits. Same as `./install.sh` |
| `./specter.sh --version` | Prints the version |
| `./specter.sh --help` | Prints the options |
| `--no-shell-rc` | With an install or update, leaves your shell start-up file alone |

Every command except `--version` and `--help` shows the disclaimer first and stops unless you type `yes`.

## The questions, in order

1. **Confirmation.** Type `yes`.
2. **Target.** A URL, a domain or one IP address, such as `https://app.example.com/shop/`. If you leave out `http://`
   or `https://`, Specter tries HTTPS first.
3. **Project name.** Used as the folder name. Characters other than letters, digits, `-` and `_` become `-`.
4. **Authorized scope.** Type the target's own host name, or a parent domain that your permission covers. Specter then
   asks if the subdomains are covered too.
5. **Modules.** Answer `y` or `n` for each. Enter keeps the default.
6. **Slowloris check**, if the port module is on. Off by default.
7. **Exploitation confirmation**, if you chose that module. Type `exploit <target>` exactly.
8. **Intensity.** `light`, `normal` or `aggressive`.
9. **Summary.** Nothing starts until you answer `y`.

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

- Ctrl-C skips the current phase.
- Ctrl-C twice within two seconds stops the run. The report is still written.
- All tool output goes to `projects/<name>/logs/run.log`. Follow it from another terminal with `tail -f`.

## Try it safely

The repository has a deliberately vulnerable server that only listens on your own machine:

```bash
python3 tests/mock_target.py
```

In a second terminal, run `./specter.sh` with the target `http://127.0.0.1:8180/` and the scope `127.0.0.1`.
Stop the server with Ctrl-C when you are done.

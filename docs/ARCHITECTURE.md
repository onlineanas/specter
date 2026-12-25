# How it works

GhostRecon is a Python package that uses only the standard library. That matters because the disclaimer must appear before
anything is downloaded.

| File | Job |
|---|---|
| `ghostrecon.sh`, `install.sh` | Find Python 3.10 or newer and start the package |
| `ghostrecon/cli.py` | Disclaimer, questions, summary, and the run itself |
| `ghostrecon/scope.py` | Reads the target and decides what is in scope. Never uses the network |
| `ghostrecon/tools.py` | The list of tools: how to find and check each one |
| `ghostrecon/installer.py` | `install_tool()`, updates, and `--doctor` |
| `ghostrecon/phases.py` | The command for each phase, when it applies, and what it passes on |
| `ghostrecon/runner.py` | Runs every command: time limit, logging, status, stopping |
| `ghostrecon/report.py` | Reads the tools' output and writes both reports |
| `ghostrecon/versions.py` | Finds software versions in pages, scripts and headers. Runs as its own process |
| `ghostrecon/webchecks.py` | Headers, cookies, CSRF tokens, directory listing, HTTP methods. Runs as its own process |
| `ghostrecon/miniyaml.py` | Reads and writes `config.yaml` |
| `ghostrecon/nse/no-redirects.nse` | Keeps nmap's web scripts on the scanned host |
| `ghostrecon/perl/StayInScope.pm` | Keeps JoomScan on the scanned host and within the rate |

## One run

1. Disclaimer, then the questions.
2. **Preflight.** Resolve the target, request its page once, and note where it redirects. Redirects to another host are
   recorded, not followed.
3. **For each phase:** check the scope again, check that the target is reachable, build the command, run it.
4. **Report.** Written even if every phase was skipped.

## Running a command

- Commands are argument lists. No shell is involved, so a target name cannot inject a command.
- Each tool runs in its own process group. At the time limit the whole group is stopped, including child processes.
- `status.json` is written through a temporary file, so it is never half written.
- Exit codes are read per tool. For example, testssl.sh exits with the number of problems it found.

## Add a tool

1. Add a `Tool` to `TOOLS` in `tools.py`, without a version number, so the installer takes the newest one. List the
   options you use in `options`: `--doctor` then notices when a later version drops one.
2. Add a function that returns its arguments, a `Phase`, and a `RESULT_FILES` entry in `phases.py`.
3. Add a reader to `report.py` if it produces findings.
4. Add a stand-in to `tests/fake_tool.py`, and a line under `tools:` and `timeouts:` in `config.yaml`.

## Tests

```bash
python3 -m unittest discover -s tests     # 71 offline tests, about a minute
python3 tests/live_test.py                # the real tools against a local vulnerable server, about 40 minutes
```

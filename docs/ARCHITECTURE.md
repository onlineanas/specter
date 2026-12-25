# How it works

Specter is a Python package that uses only the standard library. That matters because the disclaimer must appear before
anything is downloaded.

| File | Job |
|---|---|
| `specter.sh`, `install.sh` | Find Python 3.10 or newer and start the package |
| `specter/cli.py` | Disclaimer, questions, summary, and the run itself |
| `specter/scope.py` | Reads the target and decides what is in scope. Never uses the network |
| `specter/tools.py` | The list of tools: how to find and check each one |
| `specter/installer.py` | `install_tool()`, updates, and `--doctor` |
| `specter/phases.py` | The command for each phase, when it applies, and what it passes on |
| `specter/runner.py` | Runs every command: time limit, logging, status, stopping |
| `specter/report.py` | Reads the tools' output and writes the report |
| `specter/miniyaml.py` | Reads and writes `config.yaml` |
| `specter/nse/no-redirects.nse` | Keeps nmap's web scripts on the scanned host |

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

1. Add a `Tool` to `TOOLS` in `tools.py`.
2. Add a function that returns its arguments, a `Phase`, and a `RESULT_FILES` entry in `phases.py`.
3. Add a reader to `report.py` if it produces findings.
4. Add a stand-in to `tests/fake_tool.py`, and a line under `tools:` and `timeouts:` in `config.yaml`.

## Tests

```bash
python3 -m unittest discover -s tests     # 40 offline tests, about 30 seconds
python3 tests/live_test.py                # the real tools against a local vulnerable server, about 30 minutes
```

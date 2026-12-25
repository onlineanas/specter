"""The wrapper every external command goes through: timeout, skip reasons, logging."""
import json
import os
import re
import shlex
import signal
import subprocess
import time
from datetime import datetime, timezone

COMPLETED = "completed"
TIMEOUT = "skipped_timeout"
ERROR = "skipped_error"
BY_USER = "skipped_by_user"
OUT_OF_SCOPE = "skipped_out_of_scope"

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07|[\x00-\x08\x0b-\x1f\x7f]")


class AbortRun(Exception):
    """The user pressed Ctrl-C twice."""


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def clean(text):
    return ANSI.sub("", text)


def write_json(path, data):
    """Write through a temporary file so an interrupted run never leaves half a file."""
    temp = path.with_name(path.name + ".tmp")
    temp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(temp, path)


def stop_group(process):
    """Stop a tool and everything it started. Returns at once when nothing is left."""
    try:
        for sig, wait in ((signal.SIGTERM, 5), (signal.SIGKILL, 5)):
            os.killpg(process.pid, sig)
            try:
                process.wait(wait)
            except subprocess.TimeoutExpired:
                continue
            if sig == signal.SIGTERM:
                time.sleep(0.2)      # the leader is gone; its children still get the SIGKILL
    except ProcessLookupError:
        process.wait()
    except KeyboardInterrupt:        # a second Ctrl-C must not leave the tool running
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        raise


class Runner:
    def __init__(self, project_dir, env=None, say=print):
        self.dir = project_dir
        self.log_path = project_dir / "logs" / "run.log"
        self.status_path = project_dir / "logs" / "status.json"
        self.env = env
        self.say = say
        self.status = {"phases": {}, "out_of_scope_hosts": {}}
        self.last_output = ""

    def log(self, message):
        with self.log_path.open("a", encoding="utf-8") as log:
            log.write(f"[{now()}] {message}\n")

    def update_status(self, phase, status, reason="", **details):
        self.status["phases"][phase] = {"status": status, "reason": reason, **details}
        write_json(self.status_path, self.status)
        self.log(f"phase {phase}: {status}" + (f" ({reason})" if reason else ""))

    def out_of_scope(self, host, source):
        if host in self.status["out_of_scope_hosts"]:
            return
        self.status["out_of_scope_hosts"][host] = {"status": OUT_OF_SCOPE, "found_by": source}
        write_json(self.status_path, self.status)
        self.log(f"{host}: discovered but out of scope, skipped (found by {source})")

    def skip(self, phase, status, reason, **details):
        self.update_status(phase, status, reason, **details)
        self.say(f"  [-] {phase}: {reason}")

    def run_phase(self, phase, argv, timeout=300, ok_codes=(0,), failure=None, cleanup=None,
                  env=None, **details):
        """Run one command and record how it ended. Returns True when it completed.

        failure: optional function(output) -> reason, for tools that exit 0 after failing.
        cleanup: optional function called after a timeout or interruption.
        """
        self.say(f"  [*] {phase}: running (limit {timeout}s)")
        self.log("$ " + shlex.join(argv))
        details.update(command=shlex.join(argv), started=now())
        self.last_output = ""
        begin = time.monotonic()
        interrupted = timed_out = False
        with self.log_path.open("ab") as log:
            start = log.tell()
            try:
                process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                           cwd=self.dir, env={**(self.env or os.environ), **(env or {})},
                                           start_new_session=True)
            except OSError as error:
                self.skip(phase, ERROR, f"could not start {argv[0]}: {error.strerror}", **details)
                return False
            try:
                process.wait(timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
            except KeyboardInterrupt:
                interrupted = True
            finally:
                try:
                    stop_group(process)
                finally:
                    if cleanup:
                        cleanup()
        details["seconds"] = round(time.monotonic() - begin, 1)
        with self.log_path.open("rb") as log:
            log.seek(start)
            output = self.last_output = clean(log.read(2_000_000).decode("utf-8", "replace"))
        self.log("")

        if interrupted:
            self.skip(phase, BY_USER, "stopped with Ctrl-C", **details)
            self.say("      Press Ctrl-C again within 2 seconds to end the whole run.")
            try:
                time.sleep(2)
            except KeyboardInterrupt:
                raise AbortRun from None
            return False
        if timed_out:
            self.skip(phase, TIMEOUT, f"stopped after its {timeout}s limit", **details)
            self.say(f"  [!] {phase} did not complete, moving to the next phase")
            return False
        details["exit_code"] = process.returncode
        reason = failure(output) if failure else None
        if process.returncode < 0:
            reason = f"killed by signal {-process.returncode} from outside GhostRecon, for example out of memory"
        elif process.returncode not in ok_codes:
            reason = f"exited with code {process.returncode}: {reason or last_message(output)}"
        if reason:
            self.skip(phase, ERROR, reason, **details)
            self.say(f"  [!] {phase} did not complete, moving to the next phase")
            return False
        self.update_status(phase, COMPLETED, "", **details)
        self.say(f"  [+] {phase}: completed in {details['seconds']}s")
        return True


def last_message(output):
    """Pick the most useful line of a failed tool's output."""
    lines = [line.strip() for line in output.splitlines() if re.search(r"\w", line)
             and "A complete log of this run" not in line]          # npm's last line never names the problem
    errors = [line for line in lines if re.search(r"error|fail|unable|cannot|could not|denied|refused|fatal", line, re.I)]
    line = (errors or lines or ["no output"])[-1]
    return line[:200]

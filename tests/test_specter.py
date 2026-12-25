"""Offline tests: no real tool runs and nothing leaves this machine.

    python3 -m unittest discover -s tests -v
"""
import builtins
import contextlib
import http.server
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from html.parser import HTMLParser
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(REPO), str(REPO / "tests")]

import mock_target  # noqa: E402
from specter import cli, installer, miniyaml, phases, runner, tools  # noqa: E402
from specter.scope import Scope, ScopeError, Target  # noqa: E402

FAKE = [sys.executable, str(REPO / "tests" / "fake_tool.py")]
ALL_ON = ["", "", "", "", "", "y"]


class Answers:
    """Feeds the prompts, and records them so tests can check the order."""

    def __init__(self, *answers):
        self.answers, self.prompts = list(answers), []

    def __call__(self, prompt=""):
        self.prompts.append(prompt)
        if not self.answers:
            raise EOFError
        return self.answers.pop(0)


class TempRoot(unittest.TestCase):
    """Runs the real command line against a temporary project folder with fake tools."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        shutil.copy(REPO / "config.yaml", self.root)
        shutil.copytree(REPO / "wordlists", self.root / "wordlists")
        (self.root / "tools").mkdir()
        (self.root / "tools" / ".installed").touch()
        self.calls = self.root / "calls"
        self.zap_share = self.root / "zap"
        self.zap_share.mkdir()

        def fake_zap(ctx):
            ctx.zap_share = str(self.zap_share)

        def fake_command(phase, ctx):
            arguments = phase.build(ctx)
            return FAKE + [phase.tool_name] + arguments

        for target, name, value in (
            (cli, "ROOT", self.root), (phases, "ROOT", self.root),
            (installer, "MARKER", self.root / "tools" / ".installed"),
            (phases, "command", fake_command), (phases, "_prepare_zap", fake_zap),
            (phases, "_help_text", lambda tool: "--output-formats"),
        ):
            patcher = mock.patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        env = mock.patch.dict(os.environ, {"FAKE_CALLS": str(self.calls), "FAKE_ZAP": str(self.zap_share)})
        env.start()
        self.addCleanup(env.stop)

    def set_config(self, old, new):
        path = self.root / "config.yaml"
        text = path.read_text()
        self.assertIn(old, text)
        path.write_text(text.replace(old, new))

    def run_cli(self, *answers, argv=(), root_user=True):
        self.asked = Answers(*answers)
        out = io.TextIOWrapper(io.BytesIO(), encoding="utf-8", write_through=True)
        with mock.patch.object(builtins, "input", self.asked), \
                mock.patch.object(os, "geteuid", lambda: 0 if root_user else 1000), \
                contextlib.redirect_stdout(out):
            code = cli.main(list(argv))
        out.seek(0)
        self.output = out.read()
        return code

    def called(self):
        rows = [json.loads(line) for line in self.calls.read_text().splitlines()] if self.calls.exists() else []
        return {name: args for name, args in rows}

    def project(self, name="demo"):
        folder = self.root / "projects" / name
        return (folder, json.loads((folder / "logs" / "status.json").read_text()),
                json.loads((folder / "report" / "summary.json").read_text()),
                (folder / "report" / "report.html").read_text())


class LegalGate(TempRoot):
    def test_nothing_happens_without_yes(self):
        with mock.patch.object(socket, "getaddrinfo", side_effect=AssertionError("network used")):
            for answer in ("", "y", "no"):
                self.assertEqual(self.run_cli(answer), 1)
                self.assertIn(cli.DISCLAIMER, self.output)
                self.assertEqual(len(self.asked.prompts), 1)
        self.assertFalse((self.root / "projects").exists())

    def test_gate_guards_every_action(self):
        with mock.patch.object(installer, "install_all", side_effect=AssertionError), \
                mock.patch.object(installer, "doctor", side_effect=AssertionError):
            for flag in ("--install", "--update-tools", "--doctor", "--dry-run"):
                self.assertEqual(self.run_cli("no", argv=[flag]), 1)

    def test_first_run_installs_only_after_the_gate(self):
        (self.root / "tools" / ".installed").unlink()
        with mock.patch.object(installer, "install_all") as install:
            self.run_cli("no")
            install.assert_not_called()
            self.run_cli("yes")
            install.assert_called_once()

    def test_prompt_order(self):
        self.run_cli("yes", "example.com", "demo", "example.com", "n", *ALL_ON[:5], "n", "n", "", "n")
        order = ["yes", "Target", "Project", "Authorized scope", "subdomains", "Recon", "Port", "SSL", "Path",
                 "Web vuln", "Exploitation", "Slowloris", "Intensity", "Start?"]
        self.assertEqual(len(self.asked.prompts), len(order))
        for expected, prompt in zip(order, self.asked.prompts, strict=True):
            self.assertIn(expected, prompt)
        self.assertFalse((self.root / "projects").exists())


class ScopeRules(unittest.TestCase):
    def test_targets_that_are_refused(self):
        for text in ("", "10.0.0.0/8", "10.0.0.1-50", "*.example.com", "a.com,b.com", "0.0.0.0",
                     "224.0.0.1", "ftp://example.com", "http://user:pw@example.com", "-oN.example.com",
                     "example.com;id", "exa mple.com", "http://example.com/$(id)'", "2130706433", "127.1",
                     "0x7f.0x1", "example.com:0", "example.com:99999", "http://[::1"):
            with self.subTest(text), self.assertRaises(ScopeError):
                Target.parse(text)

    def test_targets_that_are_accepted(self):
        for text, host, url in (
            ("Example.COM.", "example.com", "https://example.com/"),
            ("http://example.com:8080/app/x?id=1", "example.com", "http://example.com:8080/app/x?id=1"),
            ("192.0.2.7", "192.0.2.7", "https://192.0.2.7/"),
            ("2001:db8::1", "2001:db8::1", "https://[2001:db8::1]/"),
            ("https://bücher.example", "xn--bcher-kva.example", "https://xn--bcher-kva.example/"),
        ):
            target = Target.parse(text)
            self.assertEqual((target.host, target.url), (host, url))
        self.assertEqual(Target.parse("http://example.com/app/x").base, "http://example.com/app/")

    def test_scope_must_cover_the_target(self):
        for typed, target in (("other.com", "example.com"), ("ample.com", "example.com"), ("com", "example.com"),
                              ("co.uk", "shop.co.uk"), ("github.io", "me.github.io"), ("www.example.com", "example.com"),
                              ("192.0.2.1", "example.com"), ("192.0.2.1", "192.0.2.2"), ("192.0.2.0/24", "192.0.2.2"),
                              ("*.example.com", "a.example.com"), ("", "example.com")):
            with self.subTest(typed), self.assertRaises(ScopeError):
                Scope.for_target(typed, target)

    def test_containment(self):
        exact = Scope.for_target("example.com", "example.com")
        self.assertTrue(exact.contains("EXAMPLE.com."))
        self.assertFalse(exact.contains("www.example.com"))
        parent = Scope.for_target("example.com", "a.example.com")
        self.assertTrue(parent.contains("b.example.com"))
        for host in ("badexample.com", "example.com.evil.net", "192.0.2.1", ""):
            self.assertFalse(parent.contains(host), host)
        self.assertFalse(parent.contains_url("http://example.com@evil.net/"))


class FullRun(TempRoot):
    def setUp(self):
        super().setUp()
        self.plain, self.secure = mock_target.start()
        self.addCleanup(self.plain.server_close)
        self.addCleanup(self.plain.shutdown)
        self.addCleanup(self.secure.server_close)
        self.addCleanup(self.secure.shutdown)
        self.url = f"http://127.0.0.1:{self.plain.server_port}/"
        os.environ["FAKE_URL"] = self.url

    def answers(self, modules=ALL_ON, slowloris="y", exploit="exploit 127.0.0.1", intensity=""):
        extra = ([slowloris] if modules[1] != "n" else []) + ([exploit] if modules[5] == "y" else [])
        return ["yes", self.url, "demo", "127.0.0.1", *modules, *extra, intensity, "y"]

    def test_everything_on(self):
        self.assertEqual(self.run_cli(*self.answers()), 0)
        folder, status, summary, page = self.project()
        self.assertEqual(set(status["phases"]), {p.name for p in phases.PHASES})
        skipped = {n for n, p in status["phases"].items() if p["status"] != "completed"}
        # A private IP address has no subdomains or whois record, masscan cannot scan loopback, w3af is off by default,
        # and testssl has nothing to test because the target is plain HTTP.
        self.assertEqual(skipped, {"subfinder", "amass", "assetfinder", "theharvester", "dnsx", "masscan", "whois",
                                   "testssl", "w3af"})
        self.assertEqual({p["phase"] for p in summary["skipped_phases"]}, skipped)
        self.assertIn("outside.example.net", status["out_of_scope_hosts"])
        self.assertIn("outside.example.net: discovered but out of scope, skipped",
                      (folder / "logs" / "run.log").read_text())
        for name in ("config.yaml", "nmap/nmap_scan.nmap", "nmap/nmap_scan.xml", "nmap/nmap_scan.gnmap",
                     "dir/ffuf.json", "dir/gobuster.txt", "dir/dirsearch.json", "param/arjun.json", "vuln/nuclei.json",
                     "vuln/nikto.txt", "vuln/zap_baseline.json", "exploit/sqlmap", "exploit/dalfox.json",
                     "exploit/commix.json", "logs/run.log", "logs/status.json"):
            self.assertTrue((folder / name).exists(), name)
        found = {f["tool"] for f in summary["findings"]}
        self.assertLessEqual({"nuclei", "nikto", "zap", "wpscan", "sqlmap", "dalfox", "commix"}, found)
        self.assertEqual([p["port"] for p in summary["open_ports"]], ["80"])
        self.assertIn("Skipped Phases", page)
        self.assertNotIn("<script>alert", page)
        self.assertNotIn("<img src=x", page)
        self.assertEqual(miniyaml.loads((folder / "config.yaml").read_text())["scope"], "127.0.0.1")

    def test_parameters_reach_the_exploit_tools(self):
        self.run_cli(*self.answers())
        urls = (self.project()[0] / "exploit" / "urls.txt").read_text().splitlines()
        self.assertIn(self.url + "item?id=1", urls)
        self.assertIn(self.url + "?debug=1", urls)
        self.assertTrue(all(u.startswith(self.url) for u in urls))

    def test_exploitation_needs_two_confirmations(self):
        self.run_cli(*self.answers(ALL_ON[:5] + [""]))
        self.assertFalse({"sqlmap", "dalfox", "commix"} & set(self.called()))
        for wrong in ("", "yes", "exploit example.com"):
            shutil.rmtree(self.root / "projects")
            self.run_cli(*self.answers(exploit=wrong))
            status = self.project()[1]["phases"]
            self.assertEqual(status["sqlmap"]["status"], "skipped_by_user")
            self.assertIn("not confirmed", status["sqlmap"]["reason"])
            self.assertFalse({"sqlmap", "dalfox", "commix"} & set(self.called()))
        self.set_config("exploit: false", "exploit: true")
        shutil.rmtree(self.root / "projects")
        self.run_cli(*self.answers(ALL_ON[:5] + ["y"], exploit=""))
        self.assertFalse({"sqlmap", "dalfox", "commix"} & set(self.called()))

    def test_slowloris_needs_its_own_confirmation(self):
        self.run_cli(*self.answers(slowloris=""))
        status = self.project()[1]["phases"]
        self.assertEqual(status["slowloris_check"]["status"], "skipped_by_user")
        self.assertEqual(status["nmap"]["status"], "completed")
        self.assertNotIn("slowloris", self.calls.read_text())

    def test_hanging_phase_times_out_and_the_run_continues(self):
        os.environ["FAKE_MODE"] = "hang:ffuf"
        self.addCleanup(os.environ.pop, "FAKE_MODE", None)
        self.set_config("  ffuf: 600", "  ffuf: 1")
        begin = time.monotonic()
        self.assertEqual(self.run_cli(*self.answers()), 0)
        self.assertLess(time.monotonic() - begin, 60)
        status = self.project()[1]["phases"]
        self.assertEqual(status["ffuf"]["status"], "skipped_timeout")
        self.assertIn("1s limit", status["ffuf"]["reason"])
        self.assertEqual(status["gobuster"]["status"], "completed")

    def test_every_tool_failing_still_gives_a_report(self):
        os.environ["FAKE_MODE"] = "fail"
        self.addCleanup(os.environ.pop, "FAKE_MODE", None)
        self.assertEqual(self.run_cli(*self.answers()), 0)
        _, status, summary, page = self.project()
        self.assertEqual(summary["completed_phases"], [])
        self.assertEqual(status["phases"]["nmap"]["status"], "skipped_error")
        self.assertIn("exited with code 3: nmap: error: connection refused", status["phases"]["nmap"]["reason"])
        self.assertIn("Nothing completed", page)
        self.assertNotIn("Traceback", self.output)

    def test_empty_results_are_pointed_out(self):
        os.environ["FAKE_MODE"] = "empty:gobuster"
        self.addCleanup(os.environ.pop, "FAKE_MODE", None)
        self.run_cli(*self.answers())
        _, status, _, page = self.project()
        self.assertEqual(status["phases"]["gobuster"]["reason"], "finished without any results")
        self.assertEqual(status["phases"]["ffuf"]["reason"], "")
        self.assertIn("finished without any results", page)

    def test_every_phase_names_its_result_file(self):
        self.assertEqual(set(phases.RESULT_FILES), {p.name for p in phases.PHASES})

    def test_zap_gets_a_second_try_when_it_does_not_start(self):
        os.environ["FAKE_MODE"] = "fail:zap"
        self.addCleanup(os.environ.pop, "FAKE_MODE", None)
        self.run_cli(*self.answers())
        self.assertEqual(self.calls.read_text().count('["zap"'), 2)
        self.assertEqual(self.project()[1]["phases"]["zap"]["status"], "skipped_error")

    def test_everything_turned_off(self):
        self.assertEqual(self.run_cli(*self.answers(["n"] * 6)), 0)
        _, status, summary, page = self.project()
        self.assertEqual({p["status"] for p in status["phases"].values()}, {"skipped_by_user"})
        self.assertIn("Nothing completed", page)
        self.assertFalse(self.calls.exists())
        HTMLParser().feed(page)

    def test_intensity_reaches_each_tool(self):
        self.run_cli(*self.answers(intensity="light"))
        calls = self.called()
        self.assertIn("-T2", calls["nmap"])
        for tool, flag, value in (("ffuf", "-rate", "10"), ("ffuf", "-t", "2"), ("nuclei", "-rl", "10"),
                                  ("dirsearch", "--max-rate", "10"), ("arjun", "--rate-limit", "10"),
                                  ("gobuster", "--delay", "200ms"), ("sqlmap", "--delay", "0.100")):
            self.assertEqual(calls[tool][calls[tool].index(flag) + 1], value, tool)

    def test_without_root(self):
        self.run_cli(*self.answers(), root_user=False)
        self.assertIn("-sT", self.called()["nmap"])
        self.assertIn("sudo", self.project()[1]["phases"]["masscan"]["reason"])
        self.assertIn("Not running as root", self.output)

    def test_same_project_name_never_mixes_results(self):
        self.run_cli(*self.answers())
        first = (self.project()[0] / "report" / "summary.json").read_text()
        self.run_cli(*self.answers())
        self.assertEqual((self.project()[0] / "report" / "summary.json").read_text(), first)
        self.assertTrue((self.root / "projects" / "demo-2" / "report" / "report.html").exists())

    def test_project_name_cannot_leave_the_folder(self):
        answers = self.answers(["n"] * 6)
        answers[2] = "../../etc/x y"
        self.run_cli(*answers)
        self.assertEqual([p.name for p in (self.root / "projects").iterdir()], ["etc-x-y"])

    def test_https_target_runs_testssl(self):
        self.url = f"https://127.0.0.1:{self.secure.server_port}/"
        self.run_cli(*self.answers())
        self.assertEqual(self.project()[1]["phases"]["testssl"]["status"], "completed")   # it exits with 4
        self.assertIn(f"127.0.0.1:{self.secure.server_port}", self.called()["testssl"])

    def test_ctrl_c_twice_still_writes_a_report(self):
        real = subprocess.Popen.wait

        def interrupted(process, timeout=None):
            if timeout and timeout > 100:
                raise KeyboardInterrupt
            return real(process, timeout)

        def second_press(seconds):
            if seconds == 2:
                raise KeyboardInterrupt

        with mock.patch.object(subprocess.Popen, "wait", interrupted), \
                mock.patch.object(runner.time, "sleep", second_press):
            self.assertEqual(self.run_cli(*self.answers()), 130)
        status = self.project()[1]["phases"]
        self.assertEqual(status["httpx"]["reason"], "stopped with Ctrl-C")
        self.assertEqual(status["commix"]["reason"], "the run was stopped before this phase")


class Discovery(TempRoot):
    """A domain target, with name lookups and the first request faked."""

    def scan(self, scope, *subdomains):
        os.environ["FAKE_URL"] = "https://www.example.com/"
        reply = (200, "https://elsewhere.example.org/", "<a href=/x?a=1>x</a>")
        with mock.patch.object(phases.socket, "getaddrinfo", return_value=[(2, 1, 6, "", ("192.0.2.1", 0))]), \
                mock.patch.object(phases, "_fetch", return_value=reply), \
                mock.patch.object(phases, "_port_open", return_value=False):
            self.run_cli("yes", "www.example.com", "demo", scope, *subdomains, *ALL_ON[:5], "", "", "", "y")
        return self.project()

    def test_exact_scope_drops_subdomains(self):
        folder, status, _, page = self.scan("www.example.com", "n")
        outside = status["out_of_scope_hosts"]
        self.assertEqual(set(outside), {"api.example.com", "dev.example.com", "mail.example.com",
                                        "evil.example.net", "elsewhere.example.org"})
        self.assertEqual((folder / "recon" / "hosts_in_scope.txt").read_text(), "www.example.com\n")
        self.assertIn("evil.example.net", page)
        active = {n: a for n, a in self.called().items() if n in ("nmap", "nuclei", "ffuf", "nikto", "httpx")}
        self.assertNotIn("api.example.com", json.dumps(active))

    def test_parent_scope_keeps_subdomains(self):
        folder, status, _, _ = self.scan("example.com", "y")
        self.assertEqual(set(status["out_of_scope_hosts"]), {"evil.example.net", "elsewhere.example.org"})
        self.assertIn("api.example.com", (folder / "recon" / "web_in_scope.txt").read_text())

    def test_masscan_ports_reach_nmap(self):
        self.scan("example.com", "y")
        self.assertIn("4444", self.called()["nmap"][self.called()["nmap"].index("-p") + 1].split(","))


class BadTargets(TempRoot):
    def test_name_that_does_not_resolve(self):
        self.run_cli("yes", "nothing-here.invalid", "demo", "nothing-here.invalid", "n", *ALL_ON,
                     "y", "exploit nothing-here.invalid", "", "y")
        _, status, _, _ = self.project()
        for name in ("httpx", "nmap", "testssl", "ffuf", "nuclei", "zap", "sqlmap"):
            self.assertEqual(status["phases"][name]["status"], "skipped_error")
            self.assertIn("does not resolve", status["phases"][name]["reason"])
        self.assertFalse({"nmap", "nuclei", "sqlmap"} & set(self.called()))
        self.assertNotIn("Traceback", self.output)

    def test_closed_port(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        self.run_cli("yes", f"http://127.0.0.1:{port}", "demo", "127.0.0.1", *ALL_ON[:5], "", "", "", "y")
        status = self.project()[1]["phases"]
        self.assertEqual(status["nmap"]["status"], "completed")
        self.assertIn("no web server answered", status["ffuf"]["reason"])


class DryRun(TempRoot):
    def test_prints_commands_and_does_nothing(self):
        with mock.patch.object(socket, "getaddrinfo", side_effect=AssertionError("network used")), \
                mock.patch.object(subprocess, "Popen", side_effect=AssertionError("command executed")):
            code = self.run_cli("yes", "example.com", "demo", "example.com", "n", *ALL_ON, "y",
                                "exploit example.com", "", "y", argv=["--dry-run"])
        self.assertEqual(code, 0)
        self.assertFalse((self.root / "projects").exists())
        for phase in phases.PHASES:
            self.assertIn(f"# {phase.name}", self.output)
        self.assertNotIn("internal error", self.output)


class Wrapper(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        (self.dir / "logs").mkdir()
        self.runner = runner.Runner(self.dir, say=lambda text: None)

    def test_sleep_999_is_stopped_with_its_children(self):
        begin = time.monotonic()
        marker = self.dir / "pid"
        done = self.runner.run_phase("hang", [
            "bash", "-c", f"trap '' TERM; sleep 999 & echo $! > {marker}; wait; sleep 999"], 1)
        self.assertFalse(done)
        self.assertLess(time.monotonic() - begin, 10)
        self.assertEqual(self.runner.status["phases"]["hang"]["status"], "skipped_timeout")
        time.sleep(0.3)
        state = Path(f"/proc/{marker.read_text().strip()}/stat")
        self.assertTrue(not state.exists() or state.read_text().split()[2] == "Z")
        self.assertTrue(self.runner.run_phase("next", ["true"]))

    def test_statuses(self):
        self.runner.run_phase("missing", ["/no/such/tool"])
        self.runner.run_phase("hidden", ["echo", "0 hosts up"], failure=lambda out: "no host" if "0 hosts" in out else None)
        self.runner.run_phase("findings", ["bash", "-c", "exit 2"], ok_codes=(0, 2))
        got = {n: p["status"] for n, p in json.loads(self.runner.status_path.read_text())["phases"].items()}
        self.assertEqual(got, {"missing": "skipped_error", "hidden": "skipped_error", "findings": "completed"})


class Install(unittest.TestCase):
    def install(self, states, **options):
        calls, states = [], iter(states)
        result = installer.install_tool("x", lambda: (next(states), "detail"), lambda: calls.append("install"),
                                        lambda: calls.append("update"), say=lambda text: None, **options)
        return result, calls

    def test_install_only_when_missing(self):
        self.assertEqual(self.install(["ok"]), ("present", []))
        self.assertEqual(self.install(["missing", "ok"]), ("installed", ["install"]))
        self.assertEqual(self.install(["broken", "ok"]), ("installed", ["install"]))
        self.assertEqual(self.install(["ok", "ok"], update=True), ("updated", ["update"]))
        self.assertEqual(self.install(["missing", "missing"]), ("failed", ["install"]))

    def test_path_line_is_added_once(self):
        with tempfile.TemporaryDirectory() as home, \
                mock.patch.object(Path, "home", lambda: Path(home)), \
                mock.patch.object(installer, "gopath_bin", lambda: Path(home) / "go" / "bin"):
            rc = Path(home) / ".bashrc"
            rc.write_text("alias ll='ls -l'")
            for _ in range(3):
                installer.check_go_path(say=lambda text: None)
            self.assertEqual(rc.read_text().count("go/bin"), 1)
            self.assertTrue(rc.read_text().startswith("alias ll='ls -l'\n"))

    def test_child_path_has_no_duplicates(self):
        first = tools.tool_env()["PATH"]
        with mock.patch.dict(os.environ, {"PATH": first}):
            self.assertEqual(tools.tool_env()["PATH"], first)
        self.assertEqual(len(first.split(":")), len(set(first.split(":"))))

    def test_every_phase_has_a_tool(self):
        self.assertLessEqual({p.tool_name for p in phases.PHASES}, set(tools.TOOLS))


@unittest.skipUnless(shutil.which("nmap"), "nmap is not installed")
class NmapRedirects(unittest.TestCase):
    def test_http_scripts_stay_on_the_target(self):
        hits = []

        class Outside(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append(self.path)
                self.send_error(404)
            do_HEAD = do_GET
            log_message = mock.Mock()

        outside = http.server.ThreadingHTTPServer(("127.0.0.2", 0), Outside)

        class Redirect(Outside):
            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.2:{outside.server_port}/leak")
                self.send_header("Content-Length", "0")
                self.end_headers()
            do_HEAD = do_GET

        target = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Redirect)
        for server in (outside, target):
            server.handle_error = lambda *args: None
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)

        def leaks(scripts):
            hits.clear()
            done = subprocess.run(["nmap", "-sT", "-Pn", "-p", str(target.server_port), "--script", scripts,
                                   "--script-args", "http-security-headers.path=/", "127.0.0.1"],
                                  capture_output=True, text=True)
            self.assertNotIn("ERROR", done.stdout + done.stderr)
            return len(hits)

        # The first line shows that the test can see a leak at all.
        self.assertGreater(leaks("+http-title,+http-security-headers"), 0)
        self.assertEqual(leaks(f"+{phases.NO_REDIRECTS},+http-title,+http-security-headers"), 0)


class Yaml(unittest.TestCase):
    def test_round_trip(self):
        data = {"a": {"b": 1, "c": [1, "x: y # z"], "d": {}}, "e": 'say "hi" \\', "f": False, "g": "yes", "h": []}
        self.assertEqual(miniyaml.loads(miniyaml.dumps(data)), {**data, "a": {**data["a"], "d": None}})

    def test_errors_name_the_line(self):
        for text in ("a: 1\n  b: 2", "just words", "a:\n\tb: 1", 'a: "open'):
            with self.assertRaises(miniyaml.YamlError):
                miniyaml.loads(text)

    def test_shipped_config_loads(self):
        cli.load_config()


if __name__ == "__main__":
    unittest.main()

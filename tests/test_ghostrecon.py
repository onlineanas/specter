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
from ghostrecon import cli, installer, miniyaml, phases, report, runner, tools, versions, webchecks  # noqa: E402
from ghostrecon.scope import Scope, ScopeError, Target, format_ports, parse_ports  # noqa: E402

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

        stub = self.root / "bin" / "docker"          # ZAP's clean-up calls it, and not every machine has it
        stub.parent.mkdir()
        stub.write_text("#!/bin/sh\n")
        stub.chmod(0o755)
        path = mock.patch.dict(os.environ, {"PATH": f"{stub.parent}{os.pathsep}{os.environ['PATH']}"})
        path.start()
        self.addCleanup(path.stop)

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
        self.run_cli("yes", "example.com", "demo", "example.com", "n", "", "", *ALL_ON[:5], "n", "n", "", "", "",
                     "n")
        order = ["yes", "Target", "Project", "Authorized scope", "subdomains", "Only these", "Leave out", "Recon", "Port",
                 "SSL", "Path",
                 "Web vuln", "Exploitation", "Slowloris", "Skip any", "Quick", "Intensity", "Start?"]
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

    def answers(self, modules=ALL_ON, slowloris="y", exploit="exploit 127.0.0.1", intensity="",
                only="", leave_out="", skip="", words=""):
        extra = ([slowloris] if modules[1] != "n" else []) + ([exploit] if modules[5] == "y" else [])
        extra += ([skip] if set(modules) != {"n"} else []) + ([words] if modules[3] != "n" else [])
        return ["yes", self.url, "demo", "127.0.0.1", only, leave_out, *modules, *extra, intensity, "y"]

    def test_everything_on(self):
        self.assertEqual(self.run_cli(*self.answers()), 0)
        folder, status, summary, page = self.project()
        self.assertEqual(set(status["phases"]), {p.name for p in phases.PHASES})
        skipped = {n for n, p in status["phases"].items() if p["status"] != "completed"}
        # A private IP address has no subdomains or whois record, masscan cannot scan loopback, w3af is off by default,
        # and testssl has nothing to test because the target is plain HTTP.
        self.assertEqual(skipped, {"subfinder", "amass", "assetfinder", "theharvester", "dnsx", "masscan", "whois",
                                   "paramspider", "testssl", "sslyze", "droopescan", "joomscan", "w3af"})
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
        self.assertLessEqual({"nuclei", "nikto", "zap", "wpscan", "sqlmap", "dalfox", "commix",
                              "wafw00f", "web_checks", "retire", "gitleaks"}, found)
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
        self.set_config("  ffuf: 2700", "  ffuf: 1")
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

    def test_nuclei_giving_up_early_is_pointed_out(self):
        os.environ["FAKE_MODE"] = "dropped"
        self.addCleanup(os.environ.pop, "FAKE_MODE", None)
        self.run_cli(*self.answers())
        reason = self.project()[1]["phases"]["nuclei"]["reason"]
        self.assertIn("incomplete: nuclei stopped testing 127.0.0.1", reason)
        self.assertNotIn("4040", reason)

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

    def test_cms_scanners_only_run_for_their_cms(self):
        for name, scanner in (("Drupal", "droopescan"), ("Joomla", "joomscan"), ("Moodle", "droopescan")):
            shutil.rmtree(self.root / "projects", ignore_errors=True)
            self.calls.unlink(missing_ok=True)
            with mock.patch.dict(os.environ, {"FAKE_CMS": name}):
                self.run_cli(*self.answers())
            status = self.project()[1]["phases"]
            self.assertEqual({n for n in ("droopescan", "joomscan") if status[n]["status"] == "completed"}, {scanner})
        self.assertIn("was not detected", status["joomscan"]["reason"])

    def test_crawled_addresses_feed_the_next_tools(self):
        self.run_cli(*self.answers())
        folder = self.project()[0]
        self.assertIn(self.url + "about", (folder / "vuln" / "web_check_urls.txt").read_text().splitlines())
        urls = (folder / "exploit" / "urls.txt").read_text()
        self.assertIn("cart?item=1", urls)
        self.assertNotIn("cart?item=2", urls)       # the same page and parameter again
        self.assertNotIn("evil", urls)

    def test_damaged_result_files_never_cost_the_report(self):
        self.run_cli(*self.answers())
        folder, status, _, _ = self.project()
        meta = {"project": "demo", "target": "x", "scope": "x", "intensity": "light", "started": "a", "finished": "b"}
        whole = {p: p.read_bytes() for part in ("recon", "nmap", "ssl", "dir", "param", "vuln", "exploit")
                 for p in (folder / part).rglob("*") if p.is_file()}
        for damage in (b"", b"[", b"null", b"[1, null, \"x\"]", b'{"data": 5, "site": 1, "results": [null]}',
                       b"\xff\xfe\x00", None):
            for path, data in whole.items():
                path.write_bytes(data[:len(data) // 2] if damage is None else damage)
            summary = report.write_report(folder, meta, status)
            self.assertEqual(len(summary["phases"]), len(phases.PHASES))

    def test_skipping_single_scans(self):
        self.run_cli(*self.answers(skip="nikto, ZAP"))
        status = self.project()[1]["phases"]
        for name in ("nikto", "zap"):
            self.assertEqual((status[name]["status"], status[name]["reason"]), ("skipped_by_user", "you chose to skip it"))
            self.assertNotIn(name, self.called())
        self.assertIn("nuclei", self.called())

    def test_unknown_scan_names_are_asked_again(self):
        answers = self.answers()
        answers.insert(-4, "nikto,nope")
        self.assertEqual(self.run_cli(*answers), 0)
        self.assertIn("Not in the list: nope", self.output)
        self.assertIn("nikto", self.called())

    def test_chosen_ports_are_the_only_ones(self):
        own = self.plain.server_port
        self.run_cli(*self.answers(only="22,8000-8002", leave_out="8001"))
        nmap = self.called()["nmap"]            # the last nmap call is the Slowloris check, on the target's port
        self.assertEqual(nmap[nmap.index("-p") + 1], str(own))
        first = next(a for n, a in map(json.loads, self.calls.read_text().splitlines()) if n == "nmap")
        self.assertEqual(parse_ports(first[first.index("-p") + 1]), {22, 8000, 8002, own})
        self.assertNotIn("nfs-showmount", first[first.index("--script") + 1])
        nuclei = self.called()["nuclei"]
        self.assertEqual(nuclei[nuclei.index("-ept") + 1], "tcp,javascript")
        self.assertIn("without 8001", self.project()[3])

    def test_own_port_cannot_be_left_out(self):
        answers = self.answers(leave_out=str(self.plain.server_port))
        answers.insert(6, "")
        self.assertEqual(self.run_cli(*answers), 0)
        self.assertIn("cannot be left out", self.output)

    def test_ports_left_out_in_the_config_always_apply(self):
        self.set_config('exclude_ports: ""', 'exclude_ports: "443,3306"')
        self.run_cli(*self.answers())
        first = next(a for n, a in map(json.loads, self.calls.read_text().splitlines()) if n == "nmap")
        ports = parse_ports(first[first.index("-p") + 1])
        self.assertFalse({443, 3306} & ports)
        self.assertIn(8443, ports)

    def test_each_tool_gets_its_wordlists(self):
        for level, sizes in (("quick", (299, 299)), ("", (5000, 2500)), ("deep", (16000, 22000))):
            shutil.rmtree(self.root / "projects", ignore_errors=True)
            self.run_cli(*self.answers(words=level))
            calls = self.called()
            for tool, least in zip(("ffuf", "gobuster"), sizes, strict=True):
                words = Path(calls[tool][calls[tool].index("-w") + 1]).read_text().splitlines()
                self.assertGreaterEqual(len(words), least, (level, tool))
                self.assertEqual(len(words), len(set(words)))
                self.assertFalse([w for w in words if not w or w.startswith(("/", "#"))])
            self.assertEqual("-w" in calls["dirsearch"], level == "quick")

    def test_versions_get_their_own_report(self):
        self.run_cli(*self.answers())
        folder, _, summary, page = self.project()
        found = {(v["product"], v["version"]) for v in summary["versions"]}
        self.assertEqual(found, {("jQuery", "1.12.4"), ("Apache", "2.4.25"), ("PHP", "7.4.3")})
        self.assertEqual(json.loads((folder / "report" / "versions.json").read_text()), summary["versions"])
        separate = (folder / "report" / "versions.html").read_text()
        self.assertIn("1.12.4", separate)
        self.assertNotIn("<script", separate)
        self.assertIn("versions.html", page)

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
        self.assertEqual(self.project()[1]["phases"]["sslyze"]["status"], "completed")    # it exits with 1
        self.assertIn("Outdated protocol accepted: TLS 1.0", self.project()[3])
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

    def scan(self, scope, *subdomains, ports=("", "")):
        os.environ["FAKE_URL"] = "https://www.example.com/"
        reply = (200, "https://elsewhere.example.org/", "<a href=/x?a=1>x</a>")
        with mock.patch.object(phases.socket, "getaddrinfo", return_value=[(2, 1, 6, "", ("192.0.2.1", 0))]), \
                mock.patch.object(phases, "_fetch", return_value=reply), \
                mock.patch.object(phases, "_port_open", return_value=False):
            self.run_cli("yes", "www.example.com", "demo", scope, *subdomains, *ports, *ALL_ON[:5], "", "", "", "", "",
                         "y")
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

    def test_left_out_ports_reach_every_tool(self):
        folder, _, _, _ = self.scan("example.com", "y", ports=("", "80,4444"))
        calls = self.called()
        self.assertEqual([a for a in calls["masscan"] if a.startswith("-p")], ["-p1-79,81-4443,4445-65535"])
        self.assertFalse({80, 4444} & parse_ports(calls["nmap"][calls["nmap"].index("-p") + 1]))
        self.assertIn("https://api.example.com\n", (folder / "recon" / "web_in_scope.txt").read_text())

    def test_no_web_scan_when_web_ports_are_not_chosen(self):
        _, status, _, _ = self.scan("example.com", "y", ports=("22", ""))
        self.assertIn("not in the ports you chose", status["phases"]["ffuf"]["reason"])
        self.assertFalse({"ffuf", "nuclei", "httpx", "testssl"} & set(self.called()))
        self.assertEqual(self.called()["nmap"][self.called()["nmap"].index("-p") + 1], "22")


class BadTargets(TempRoot):
    def test_name_that_does_not_resolve(self):
        self.run_cli("yes", "nothing-here.invalid", "demo", "nothing-here.invalid", "n", "", "", *ALL_ON,
                     "y", "exploit nothing-here.invalid", "", "", "", "y")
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
        self.run_cli("yes", f"http://127.0.0.1:{port}", "demo", "127.0.0.1", "", "", *ALL_ON[:5], "", "", "", "", "",
                     "y")
        status = self.project()[1]["phases"]
        self.assertEqual(status["nmap"]["status"], "completed")
        self.assertIn("no web server answered", status["ffuf"]["reason"])


class DryRun(TempRoot):
    def test_prints_commands_and_does_nothing(self):
        with mock.patch.object(socket, "getaddrinfo", side_effect=AssertionError("network used")), \
                mock.patch.object(subprocess, "Popen", side_effect=AssertionError("command executed")):
            code = self.run_cli("yes", "example.com", "demo", "example.com", "n", "", "", *ALL_ON, "y",
                                "exploit example.com", "", "", "", "y", argv=["--dry-run"])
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
    def test_go_tools_follow_new_major_versions(self):
        exists = {"github.com/x/y/v3", "github.com/x/y/v4"}
        tool = tools.Tool("y", "go", "github.com/x/y/v2/cmd/y@latest", (), "")
        with mock.patch.object(installer, "_module_exists", lambda module: module in exists):
            self.assertEqual(installer.go_sources(tool), [f"github.com/x/y/v{n}/cmd/y@latest" for n in (4, 3, 2)])
            plain = tools.Tool("z", "go", "github.com/x/z@latest", (), "")
            self.assertEqual(installer.go_sources(plain), ["github.com/x/z@latest"])
            self.assertEqual(len(installer.go_sources(tools.TOOLS["amass"])), 1)

    def test_a_new_major_version_that_does_not_fit_is_replaced(self):
        tool, ran = tools.Tool("y", "go", "github.com/x/y/v2@latest", (), ""), []
        states = iter([("broken", "no longer has -rate"), ("ok", "")])
        with mock.patch.object(installer, "_module_exists", lambda module: module.endswith("v3")), \
                mock.patch.object(installer, "run", ran.append), \
                mock.patch.object(installer, "check", lambda t: next(states)):
            installer._install_go(tool)
        self.assertEqual([argv[-1] for argv in ran], ["github.com/x/y/v3@latest", "github.com/x/y/v2@latest"])

    def test_dropped_options_are_noticed(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "faketool"
            path.write_text("#!/bin/sh\necho 'faketool 1.2.3  -rate-limit  -o file'\n")
            path.chmod(0o755)
            with mock.patch.dict(os.environ, {"PATH": f"{folder}:{os.environ['PATH']}"}):
                make = lambda *options: tools.Tool("faketool", "apt", "x", ("-V",), "faketool", options=options)  # noqa: E731
                self.assertEqual(tools.check(make("-o", "-rate-limit"))[0], "ok")
                state, detail = tools.check(make("-o", "-rate"))
        self.assertEqual(state, "broken")
        self.assertIn("no longer has -rate,", detail)

    def test_the_summary_names_every_missing_tool_and_why(self):
        said = []

        def apply(tool, update):
            raise installer.InstallError("E: Unable to locate package x" if tool.kind == "apt" else "Could not resolve host")

        with tempfile.TemporaryDirectory() as folder, \
                mock.patch.object(installer, "check", lambda t, **_: ("missing", "not installed")), \
                mock.patch.object(installer, "_apply", apply), mock.patch.object(installer, "check_go_path"), \
                mock.patch.object(installer, "TOOLS_DIR", Path(folder)), \
                mock.patch.object(installer, "MARKER", Path(folder) / ".installed"):
            self.assertEqual(installer.install_all({"zap_image": "x"}, say=said.append), 1)
            text = (Path(folder) / "install-summary.txt").read_text()
        for name in tools.TOOLS:
            self.assertIn(f"  {name}", text)
        self.assertIn("no longer offers it", text)
        self.assertIn("cannot be reached right now", text)
        self.assertIn(text.strip(), "\n".join(said))

    def test_a_crash_in_one_tool_does_not_stop_the_others(self):
        for error in (OSError(28, "No space left on device"), KeyError("lts"), PermissionError(13, "Permission denied")):
            with self.subTest(error), tempfile.TemporaryDirectory() as folder, \
                    mock.patch.object(installer, "TOOLS_DIR", Path(folder)):
                result = installer.install_tool("x", lambda: ("missing", "not installed"),
                                                mock.Mock(side_effect=error), None, say=lambda text: None)
                self.assertEqual(result, "failed")
                self.assertIn(type(error).__name__, installer.reasons["x"])
                self.assertIn("Traceback", (Path(folder) / "install.log").read_text())

    def apt(self, run):
        with mock.patch.object(installer, "run", run), mock.patch.object(installer, "as_root", lambda argv: argv), \
                mock.patch.object(installer, "_dpkg_installed", lambda name: False), \
                mock.patch.object(installer, "_apt_updated", False), mock.patch.object(installer, "_apt_problem", None), \
                mock.patch.object(installer.shutil, "which", lambda name: name):
            installer.apt_install("nmap")

    def test_one_broken_apt_source_does_not_block_the_install(self):
        ran = []

        def run(argv, env):
            ran.append(argv)
            if "update" in argv:
                raise installer.InstallError("E: Failed to fetch http://old.example.com 404 Not Found")
        self.apt(run)
        self.assertIn("nmap", ran[-1])

    def test_an_unreachable_mirror_is_named_as_the_cause(self):
        def run(argv, env):
            raise installer.InstallError("E: Failed to fetch http://mirror.example.com Connection refused"
                                         if "update" in argv else "E: Unable to locate package nmap")
        with self.assertRaises(installer.InstallError) as caught:
            self.apt(run)
        self.assertIn("cannot be reached right now", installer.explain(str(caught.exception)))

    def test_leftovers_of_an_interrupted_download_are_replaced(self):
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name) / "commix"
            (folder / ".git").mkdir(parents=True)
            ran = []
            with mock.patch.object(installer, "TOOLS_DIR", Path(name)), \
                    mock.patch.object(installer, "run", lambda argv, env=None: ran.append(argv)):
                installer._apply(tools.TOOLS["commix"], False)
        self.assertEqual(ran[0][:2], ["git", "clone"])

    def test_templates_that_leave_the_target_are_found(self):
        head = "id: x\ninfo:\n  reference:\n    - https://example.org/advisory\nhttp:\n  - method: GET\n"
        templates = {
            "own": head + '    path:\n      - "{{BaseURL}}/a"\n    matchers:\n      - "https://vendor.example"\n',
            "lookup": head + '    path:\n      - "{{BaseURL}}/a"\n      - "https://www.example.net/{{Host}}"\n',
            "leaked-key": head + "  - raw:\n      - |\n        @Host: https://api.example.com:443\n        GET / HTTP/1.1\n",
            "port": head + '    path:\n      - "http://{{Host}}:9000/"\n',
            "base-port": head + '    path:\n      - "{{BaseURL}}:4040/jobs/"\n',
            "never-runs": "self-contained: true\n" + head + '    path:\n      - "https://www.example.net/"\n'}
        with tempfile.TemporaryDirectory() as name, mock.patch.object(phases, "TEMPLATES", Path(name)):
            (Path(name) / "http").mkdir()
            for title, text in templates.items():
                (Path(name) / "http" / f"{title}.yaml").write_text(text)
            found = [{Path(path).stem for path in phases.off_target_templates(limits)} for limits in (False, True)]
        self.assertEqual(found, [{"lookup", "leaked-key"}, {"lookup", "leaked-key", "port", "base-port"}])

    def test_unknown_nmap_scripts_are_left_out(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(phases, "NMAP_FOLDERS", (Path(folder),)):
            self.assertEqual(phases.known_scripts("a,http-title"), "a,http-title")      # cannot tell: leave as is
            (Path(folder) / "http-title.nse").touch()
            self.assertEqual(phases.known_scripts("a,http-title"), "http-title")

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
        self.assertLessEqual({p.tool_name for p in phases.PHASES} - set(phases.BUILT_IN), set(tools.TOOLS))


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
        web = [name for name in phases.ENUM_SCRIPTS.split(",") if name.startswith("http-")]
        self.assertGreater(len(web), 10)
        self.assertEqual(leaks(f"+{phases.NO_REDIRECTS}," + ",".join("+" + name for name in web)), 0)


class Ports(unittest.TestCase):
    def test_parse_and_format(self):
        self.assertEqual(parse_ports(" 80, 443,8000-8002 "), {80, 443, 8000, 8001, 8002})
        self.assertEqual(format_ports({8001, 80, 8000, 443, 8002}), "80,443,8000-8002")
        self.assertEqual(parse_ports(""), set())
        for text in ("0", "65536", "90-80", "http", "80;id", "-1", "80 443", "U:53"):
            with self.subTest(text), self.assertRaises(ScopeError):
                parse_ports(text)

    def test_urls_follow_the_port_limits(self):
        scope = Scope("example.com", ports={443, 8443}, excluded_ports={8443})
        self.assertTrue(scope.contains_url("https://example.com/"))
        for url in ("http://example.com/", "https://example.com:8443/", "https://example.com:99999/"):
            self.assertFalse(scope.contains_url(url), url)


class WebChecks(unittest.TestCase):
    def test_mock_target(self):
        plain, secure = mock_target.start()
        for server in (plain, secure):
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
        base = f"https://127.0.0.1:{secure.server_port}/"
        with contextlib.redirect_stdout(io.StringIO()):
            rows, _ = webchecks.run([base, base + "login"], 500)
        titles = {r["title"] for r in rows}
        self.assertLessEqual({
            "Missing header: Strict-Transport-Security", "Missing header: Content-Security-Policy", "Cookie without Secure",
            "Cookie without HttpOnly", "Form without a CSRF token", "Directory listing", "HTTP TRACE is on"}, titles)
        self.assertEqual(sum(r["check"] == "csrf" for r in rows), 1)          # the form with a token is fine
        self.assertNotIn("csrftoken", " ".join(r["where"] for r in rows if "HttpOnly" in r["title"]))
        self.assertNotIn("mock123", json.dumps(rows))                         # cookie values stay out of the report

    def test_a_well_configured_site_has_no_findings(self):
        found = webchecks.Report()
        webchecks.check_headers(found, "https://x/", [
            ("Strict-Transport-Security", "max-age=31536000"), ("Content-Security-Policy", "frame-ancestors 'none'"),
            ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"),
            ("Permissions-Policy", "camera=()")], "")
        webchecks.check_cookies(found, "https://x/", [
            ("Set-Cookie", "__Host-sid=1; Path=/; Secure; HttpOnly; SameSite=Lax")])
        self.assertEqual(found.rows, {})


class Versions(unittest.TestCase):
    def test_mock_target(self):
        plain, secure = mock_target.start()
        for server in (plain, secure):
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
        with contextlib.redirect_stdout(io.StringIO()) as log:
            rows, reached = versions.collect([f"https://127.0.0.1:{secure.server_port}/"], 500)
        self.assertEqual(reached, 1)
        found = {(r["product"], r["version"], r["source"]) for r in rows}
        self.assertLessEqual({
            ("Apache", "2.4.25", "response header"), ("MockCMS", "4.2.1", "page source"),
            ("ShopTheme", "3.1.7", "comment in page source"), ("jquery", "1.12.4", "script or style address"),
            ("bootstrap", "4.5.0", "script or style address"), ("app.js", "2.3.0", "script or style address"),
            ("jQuery", "1.12.4", "script or style content"), ("lodash", "4.17.15", "script or style content"),
            ("express", "^4.16.0", "exposed file"), ("mock-shop", "2.3.0", "exposed file")}, found)
        self.assertNotIn("2.0", {r["version"] for r in rows})
        self.assertNotIn("cdn.example.net", log.getvalue())      # read from the page, never requested

    def test_redirects_to_other_hosts_are_not_followed(self):
        client = versions.Client({("http", "example.com")}, 1000)
        with mock.patch.object(versions.http.client, "HTTPConnection", side_effect=AssertionError("network used")):
            self.assertIsNone(client.get("http://elsewhere.example.org/"))
            self.assertIsNone(client.get("http://example.com:8080/"))

    def test_headers_and_messages(self):
        finder = versions.Finder()
        finder.headers([("Server", "Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips PHP/5.4.16"),
                        ("X-AspNet-Version", "4.0.30319"), ("Date", "Fri, 25 Dec 2026 10:00:00 GMT")], "u")
        finder.text("Apache Tomcat/9.0.30 answered. Open 10.30 to 18.00, call 555.1234. Price 4.99", "error page", "u")
        self.assertEqual({(r["product"], r["version"]) for r in finder.rows.values()}, {
            ("Apache", "2.4.6"), ("OpenSSL", "1.0.2k"), ("PHP", "5.4.16"), ("ASP.NET", "4.0.30319"),
            ("Apache Tomcat", "9.0.30")})

    def test_every_source_is_merged(self):
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            for part in ("recon", "nmap", "vuln"):
                (folder / part).mkdir()
            (folder / "recon" / "httpx.json").write_text(json.dumps({"url": "u", "tech": ["PHP:7.4.3", "Nginx"]}))
            (folder / "nmap" / "nmap_scan.xml").write_text(
                '<nmaprun><port portid="80" protocol="tcp"><service product="Apache httpd" version="2.4.25"/></port>'
                '</nmaprun>')
            (folder / "vuln" / "wpscan.json").write_text(json.dumps({
                "version": {"number": "5.8"}, "plugins": {"forms": {"version": {"number": "1.2"}}}}))
            (folder / "vuln" / "nuclei.json").write_text(json.dumps([{
                "info": {"name": "Gitea Version Detect", "severity": "info", "tags": ["tech"]},
                "extracted-results": ["1.20.1"]}]))
            (folder / "recon" / "source_versions.json").write_text(json.dumps([{
                "product": "Apache", "version": "2.4.25", "source": "response header", "where": "u", "evidence": "x"}]))
            merged = report.read_versions(folder)
        self.assertEqual([(m["product"], m["version"], len(m["seen"])) for m in merged],
                         [("Apache", "2.4.25", 2), ("forms", "1.2", 1), ("Gitea", "1.20.1", 1), ("PHP", "7.4.3", 1),
                          ("WordPress", "5.8", 1)])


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

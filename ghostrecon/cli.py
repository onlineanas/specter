"""Command line, legal gate and input flow."""
import argparse
import os
import re
import shlex
import sys
import textwrap

from . import NAME, ROOT, TAGLINE, VERSION, installer, miniyaml, phases, runner, tools
from .report import write_report
from .scope import Scope, ScopeError, Target, format_ports, parse_ports

BANNER = r"""
    ██████╗ ██╗  ██╗ ██████╗ ███████╗████████╗
   ██╔════╝ ██║  ██║██╔═══██╗██╔════╝╚══██╔══╝
   ██║  ███╗███████║██║   ██║███████╗   ██║
   ██║   ██║██╔══██║██║   ██║╚════██║   ██║
   ╚██████╔╝██║  ██║╚██████╔╝███████║   ██║
    ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚══════╝   ╚═╝
   ██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗
   ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║
   ██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║
   ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║
   ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║
   ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝
"""
DISCLAIMER = "Authorized testing only. You must have explicit written permission to scan this target."
WORDLISTS = ("quick", "standard", "deep")


class Cancelled(Exception):
    pass


def ask(prompt, default=""):
    try:
        return input(prompt).strip() or default
    except EOFError:
        raise Cancelled("input ended before every question was answered") from None


def ask_yes_no(prompt, default):
    while True:
        answer = ask(f"{prompt} [{'Y/n' if default else 'y/N'}] ", "y" if default else "n").lower()
        if answer in ("y", "yes", "n", "no"):
            return answer.startswith("y")
        print("  Answer y or n.")


def legal_gate():
    """Shown before anything else on every run. Nothing touches the network until 'yes' is typed."""
    print(BANNER)
    print(f"   {NAME} v{VERSION}  |  {TAGLINE}\n")
    print(f"   {DISCLAIMER}\n")
    if ask('Type "yes" to confirm: ').lower() != "yes":
        raise Cancelled("not confirmed")


def load_config():
    try:
        config = miniyaml.loads((ROOT / "config.yaml").read_text(encoding="utf-8"))
        for level in ("light", "normal", "aggressive"):
            for key in ("ffuf_rate", "nuclei_rate_limit", "global_concurrency", "masscan_rate"):
                value = config["rate_limits"][level][key]
                if not isinstance(value, int) or value < 1:
                    raise ValueError(f"rate_limits.{level}.{key} must be a whole number above 0")
            if config["rate_limits"][level]["nmap_timing"] not in ("T0", "T1", "T2", "T3", "T4"):
                raise ValueError(f"rate_limits.{level}.nmap_timing must be T0 to T4")
        config["timeouts"]["default"]
        for name, seconds in config["timeouts"].items():
            if not isinstance(seconds, int) or seconds < 1:
                raise ValueError(f"timeouts.{name} must be a whole number above 0")
        for group in ("modules", "tools"):
            for name, value in config[group].items():
                if not isinstance(value, bool):
                    raise ValueError(f"{group}.{name} must be true or false")
        for key in ("ports", "exclude_ports"):
            parse_ports("" if config[key] is None else config[key])
        if not isinstance(config["nmap_enumeration"], bool):
            raise ValueError("nmap_enumeration must be true or false")
        for level in WORDLISTS:
            for tool in ("ffuf", "gobuster", "dirsearch"):
                names = config["wordlist_sets"][level][tool]
                if not isinstance(names, list) or not names or not all(isinstance(n, str) for n in names):
                    raise ValueError(f"wordlist_sets.{level}.{tool} must be a list of files")
                if "builtin" in names and (tool != "dirsearch" or len(names) > 1):
                    raise ValueError("'builtin' only works for dirsearch, and only on its own")
        if config["wordlists"] not in WORDLISTS:
            raise ValueError("wordlists must be quick, standard or deep")
        if config["scan_intensity"] not in config["rate_limits"]:
            raise ValueError("scan_intensity must be light, normal or aggressive")
        for key in ("zap_image", "nuclei_interactsh"):
            config[key]
        return config
    except OSError as error:
        raise Cancelled(f"cannot read config.yaml: {error.strerror}") from None
    except KeyError as error:
        raise Cancelled(f"config.yaml is missing {error}") from None
    except (ValueError, TypeError, AttributeError) as error:
        raise Cancelled(f"config.yaml is not valid: {error}") from None


def ask_target():
    while True:
        try:
            return Target.parse(ask("Target URL or domain: "))
        except ScopeError as error:
            print(f"  [!] {error}")


def ask_project():
    while True:
        name = re.sub(r"[^A-Za-z0-9_-]+", "-", ask("Project name: ")).strip("-_")[:64]
        if name:
            break
        print("  Use at least one letter or number.")
    folder, number = ROOT / "projects" / name, 2
    while folder.exists():          # never mix a new run with old results
        folder = ROOT / "projects" / f"{name}-{number}"
        number += 1
    if folder.name != name:
        print(f"  '{name}' already has results, so this run is saved as '{folder.name}'.")
    return folder


def ask_scope(target):
    print("\nScope: type the exact domain or IP address you are authorized to test.")
    print(f"It must be {target.host}, or a parent domain that your authorization covers.")
    while True:
        try:
            scope = Scope.for_target(ask("Authorized scope: "), target.host)
        except ScopeError as error:
            print(f"  [!] {error}")
            continue
        if scope.include_subdomains:
            question = f"Does your written permission cover {scope.entry} and all of its subdomains?"
            if not ask_yes_no(f"  {question}", False):
                print(f"  Then type {target.host} to test only that host.")
                continue
        elif "." in scope.entry and not phases.is_ip(scope.entry):
            scope.include_subdomains = ask_yes_no(
                f"  Does it also cover the subdomains of {scope.entry}?", False)
        return scope


def ask_port_list(prompt):
    while True:
        try:
            return parse_ports(ask(prompt))
        except ScopeError as error:
            print(f"  [!] {error}")


def ask_ports(config, target, scope):
    """Optional limits. They apply to every tool that connects to the target, not only to nmap."""
    print("\nPorts, both optional. Example: 80,443,8000-8100")
    own = target.port if target.scheme or target.explicit_port else None
    always = parse_ports(config["exclude_ports"] or "")
    if own in always:
        raise Cancelled(f"port {own} is the target's own port, and exclude_ports in config.yaml leaves it out")
    chosen = ask_port_list("  Only these ports (Enter for the usual ones): ")
    if chosen and own and own not in chosen:
        print(f"  Port {own} is added, because it is in the target URL.")
        chosen.add(own)
    while True:
        excluded = always | ask_port_list("  Leave out these ports (Enter for none): ")
        if own in excluded:
            print(f"  [!] Port {own} is the target's own port, so it cannot be left out.")
        elif chosen and not chosen - excluded:
            print("  [!] That leaves no ports to scan.")
        else:
            break
    scope.ports, scope.excluded_ports = chosen or None, excluded


def describe_ports(scope):
    text = format_ports(scope.ports) if scope.ports else "the usual ones"
    return text + (f", without {format_ports(scope.excluded_ports)}" if scope.excluded_ports else "")


def ask_skips(config, chosen):
    """Single scans to leave out of the chosen modules."""
    names = [p.name for p in phases.PHASES if chosen[p.module] and config["tools"].get(p.tool_name, True)
             and p.name != "slowloris_check"]
    if not names:
        return set()
    print("\nScans in this run:")
    print(textwrap.fill(", ".join(names), 90, initial_indent="  ", subsequent_indent="  "))
    while True:
        skips = set(filter(None, re.split(r"[\s,]+", ask("Skip any? Type their names (Enter for none): ").lower())))
        unknown = sorted(skips - set(names))
        if not unknown:
            return skips
        print(f"  [!] Not in the list: {', '.join(unknown)}")


def ask_wordlists(config):
    print("\nWordlists for path discovery:")
    print("  quick     300 paths, the same for each tool")
    print("  standard  about 5,000 for ffuf, 2,500 for gobuster and 9,700 for dirsearch")
    print("  deep      about 16,000 for ffuf, 22,000 for gobuster and 9,700 for dirsearch")
    while True:
        answer = ask(f"Quick / Standard / Deep [{config['wordlists']}]: ", config["wordlists"]).lower()
        match = [level for level in WORDLISTS if answer in (level[0], level)]
        if match:
            return match[0]
        print("  Type quick, standard or deep.")


def ask_modules(config, target):
    print("\nModules:")
    chosen = {name: ask_yes_no(f"  {title}?", config["modules"].get(name, False))
              for name, title in phases.MODULES.items()}
    slowloris = unconfirmed = False
    if chosen["ports"] and config["tools"].get("nmap", True):
        print("\n  The Slowloris check holds two slow connections open. It is denial-of-service related,")
        print("  and it can disturb a very small server.")
        slowloris = ask_yes_no("  Run the Slowloris check?", False)
    if chosen["exploit"]:
        print("\n  Exploitation tools send real attack payloads and submit forms. They can change or")
        print("  damage data. Your written permission must cover exploitation, not only scanning.")
        phrase = f"exploit {target.host}"
        if ask(f'  Type "{phrase}" to turn them on, or press Enter to leave them off: ') != phrase:
            chosen["exploit"] = False
            unconfirmed = True
            print("  Exploitation stays off.")
    return chosen, slowloris, unconfirmed


def ask_intensity(config):
    levels = {"l": "light", "n": "normal", "a": "aggressive"}
    default = config["scan_intensity"]
    while True:
        answer = ask(f"\nIntensity, Light / Normal / Aggressive [{default}]: ", default).lower()
        match = [level for key, level in levels.items() if answer in (key, level)]
        if match:
            return match[0]
        print("  Type light, normal or aggressive.")


def warn_if_not_root(is_root, chosen):
    if chosen["ports"] and not is_root:
        print("\n[!] Not running as root: nmap will use the slower -sT scan instead of -sS, and masscan")
        print("    will be skipped. To include them, stop here and run: sudo ./ghostrecon.sh")


def reasons_off(config, chosen, exploit_unconfirmed, skips=()):
    """Phase name -> why the user's choices leave it out."""
    off = {}
    for phase in phases.PHASES:
        if not chosen[phase.module]:
            off[phase.name] = ("exploitation was not confirmed" if phase.module == "exploit" and exploit_unconfirmed
                               else f"the {phase.module} module was turned off")
        elif not config["tools"].get(phase.tool_name, True):
            off[phase.name] = f"{phase.tool_name} is set to false in config.yaml"
        elif phase.name in skips:
            off[phase.name] = "you chose to skip it"
    return off


def dry_run(ctx, off):
    print("\nDry run: these commands would run. Nothing is executed and nothing is saved.\n")
    for phase in phases.PHASES:
        reason = off.get(phase.name)
        if not reason:
            try:
                argv = phases.command(phase, ctx)
            except phases.Skip as skip:
                reason = skip.reason
        if reason:
            print(f"# {phase.name}: skipped, {reason}")
        else:
            print(f"# {phase.name}, limit {ctx.timeout(phase.name)}s")
            print(f"{shlex.join(argv)}")
    print("\nThe live run also adds what it finds: open ports, in-scope hosts, pages and parameters.")
    if not ctx.target.scheme:
        print("It uses http:// instead if the target does not answer on https://.")


def give_back_ownership(folder):
    """Files made under sudo should still belong to the person who ran it."""
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if os.geteuid() == 0 and uid and gid:
        for path in (folder.parent, folder, *folder.rglob("*")):
            os.chown(path, int(uid), int(gid), follow_symlinks=False)


def scan(args):
    config = load_config()
    if not args.dry_run and not installer.MARKER.exists():
        print("\nFirst run: checking the tools before the scan.\n")
        installer.install_all(config, edit_shell_rc=not args.no_shell_rc)
        print()

    target = ask_target()
    folder = ask_project()
    scope = ask_scope(target)
    ask_ports(config, target, scope)
    chosen, slowloris, unconfirmed = ask_modules(config, target)
    skips = ask_skips(config, chosen)
    off = reasons_off(config, chosen, unconfirmed, skips)
    if any(name not in off for name in ("ffuf", "gobuster", "dirsearch")):
        config["wordlists"] = ask_wordlists(config)
    config["scan_intensity"] = ask_intensity(config)
    is_root = os.geteuid() == 0
    warn_if_not_root(is_root, chosen)

    rates = config["rate_limits"][config["scan_intensity"]]
    covers = scope.entry + (" and its subdomains" if scope.include_subdomains else " only")
    print("\nSummary")
    print(f"  Target     {target.url if target.scheme else target.host}")
    print(f"  Scope      {covers}")
    print(f"  Ports      {describe_ports(scope)}")
    print(f"  Modules    {', '.join(n for n, on in chosen.items() if on) or 'none'}")
    if skips:
        print(f"  Skipping   {', '.join(sorted(skips))}")
    print(f"  Slowloris  {'yes' if slowloris else 'no'}")
    print(f"  Intensity  {config['scan_intensity']} ({rates['ffuf_rate']} requests/s, nmap {rates['nmap_timing']})")
    print(f"  Results    {folder}")
    if not ask_yes_no("Show the commands?" if args.dry_run else "Start?", args.dry_run):
        raise Cancelled("nothing was started")

    ctx = phases.Context(target, scope, config, folder, is_root, slowloris, args.dry_run)
    if args.dry_run:
        dry_run(ctx, off)
        return 0
    return run_scan(ctx, off, chosen)


def run_scan(ctx, off, chosen):
    folder, config = ctx.dir, ctx.config
    for name in phases.SUBDIRS:
        (folder / name).mkdir(parents=True, exist_ok=True)
    meta = {"project": folder.name, "target": ctx.target.host, "intensity": config["scan_intensity"],
            "scope": ctx.scope.entry + (" and its subdomains" if ctx.scope.include_subdomains else " only"),
            "ports": describe_ports(ctx.scope), "started": runner.now()}
    saved = {"target": ctx.target.url if ctx.target.scheme else ctx.target.host, "scope": ctx.scope.entry,
             "scope_includes_subdomains": ctx.scope.include_subdomains,
             "only_ports": format_ports(ctx.scope.ports or ()), "skipped_by_you": sorted(
                 n for n, why in off.items() if why == "you chose to skip it"),
             "slowloris_check": ctx.slowloris,
             **config, "exclude_ports": format_ports(ctx.scope.excluded_ports), "modules": chosen}
    (folder / "config.yaml").write_text(miniyaml.dumps(saved), encoding="utf-8")

    ctx.runner = runner.Runner(folder, tools.tool_env())
    ctx.runner.log(f"{NAME} {VERSION}: target {saved['target']}, scope {meta['scope']}")
    print(f"\nScanning. Full output: {ctx.runner.log_path}")
    print("Press Ctrl-C to skip a phase, twice to stop.\n")
    aborted = False
    try:
        if any(phase.name not in off for phase in phases.PHASES):
            phases.preflight(ctx)
        module = None
        for phase in phases.PHASES:
            if phase.module != module:
                module = phase.module
                print(f"\n{phases.MODULES[module]}")
            if phase.name in off:
                ctx.runner.skip(phase.name, runner.BY_USER, off[phase.name])
                continue
            try:
                phases.execute(ctx, phase)
            except runner.AbortRun:
                raise
            except Exception as error:      # noqa: BLE001 - one bad phase must not end the run
                ctx.runner.log(f"internal error in {phase.name}: {error!r}")
                if ctx.runner.status["phases"].get(phase.name, {}).get("status") != runner.COMPLETED:
                    ctx.runner.skip(phase.name, runner.ERROR, f"internal error: {type(error).__name__}: {error}")
    except (runner.AbortRun, KeyboardInterrupt):
        aborted = True
        print("\n[!] Run stopped. Writing the report with what is there.")
    for phase in phases.PHASES:
        if phase.name not in ctx.runner.status["phases"]:
            ctx.runner.update_status(phase.name, runner.BY_USER, "the run was stopped before this phase")
    meta["target"] = ctx.target.url if ctx.target.scheme else ctx.target.host
    meta["finished"] = runner.now()
    summary = write_report(folder, meta, ctx.runner.status)
    give_back_ownership(folder)
    counts = ", ".join(f"{n} {s}" for s, n in summary["severity_counts"].items() if n) or "none"
    print(f"\nPhases: {len(summary['completed_phases'])} completed, {len(summary['skipped_phases'])} skipped.")
    print(f"Findings: {counts}")
    print(f"Versions disclosed: {len(summary['versions'])}")
    print(f"Report:   {folder / 'report' / 'report.html'}")
    print(f"Versions: {folder / 'report' / 'versions.html'}")
    return 130 if aborted else 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="ghostrecon", description="Guided recon and vulnerability scanning for targets you are authorized to test.")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--dry-run", action="store_true", help="ask the questions, then only print the commands")
    action.add_argument("--doctor", action="store_true", help="report missing, broken and outdated tools without scanning")
    action.add_argument("--install", action="store_true", help="install the missing tools and exit (same as ./install.sh)")
    action.add_argument("--update-tools", action="store_true", help="update every tool and exit")
    parser.add_argument("--no-shell-rc", action="store_true", help="do not add Go's bin folder to your shell start-up file")
    parser.add_argument("--version", action="version", version=f"{NAME} {VERSION}")
    args = parser.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(errors="replace", line_buffering=True)
    try:
        legal_gate()
        if args.doctor:
            print("\nChecking tools\n")
            return installer.doctor(load_config())
        if args.install or args.update_tools:
            print()
            return installer.install_all(load_config(), args.update_tools, not args.no_shell_rc)
        return scan(args)
    except Cancelled as reason:
        print(f"\nStopped: {reason}.")
        return 1
    except KeyboardInterrupt:
        print("\nStopped.")
        return 130

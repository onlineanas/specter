# Install guide

## What you need

| | Requirement |
|---|---|
| System | Kali Linux, Parrot OS 7, or Ubuntu 22.04 or newer, on amd64. WSL 2 with Ubuntu or Kali should work too, but is not tested |
| Python | 3.10 or newer (already on these systems) |
| Rights | A user who can run `sudo`, or root. `apt-get` needs it |
| Disk | About 10 GB free: Go modules and builds, Node.js packages, the ZAP image (3.5 GB) and nuclei's templates |
| Network | Access to your apt mirror, GitHub, proxy.golang.org, PyPI, npm, nodejs.org, RubyGems, ghcr.io and data.wpscan.org. A blocked source only costs you its tools |

You do not need to install Go, Ruby, Node.js or Docker first. The installer adds what is missing.

## Step by step

1. Get the code.

   ```bash
   sudo apt-get update && sudo apt-get install -y git python3
   git clone https://github.com/onlineanas/specter.git ghostrecon
   cd ghostrecon
   ```

2. Install the tools. Type `yes` at the disclaimer. A first install takes 10 to 20 minutes, depending on
   your machine.

   ```bash
   ./install.sh
   ```

   Every line shows one tool: `[+]` installed now, `[=]` already there, `[-]` not available. The last lines name each
   missing tool and the reason.

   ![The end of an install](media/install.png)

3. Check the result.

   ```bash
   ./ghostrecon.sh --doctor
   ```

4. Preview a scan. This prints the commands and runs none of them.

   ```bash
   ./ghostrecon.sh --dry-run
   ```

5. Scan a target you are authorized to test.

   ```bash
   sudo ./ghostrecon.sh     # with masscan and nmap's -sS scan
   ./ghostrecon.sh          # without root: nmap uses -sT, masscan is skipped
   ```

If you skip step 2, the first `./ghostrecon.sh` installs the tools after the disclaimer.

## What the installer changes

| Where | What |
|---|---|
| System packages (`apt`) | nmap, masscan, nikto, whois, whatweb, git, Perl modules for JoomScan, and build packages. Go, Ruby and `docker.io` only if missing |
| `$(go env GOPATH)/bin` | The Go tools |
| `./venv` | theHarvester, ParamSpider, wafw00f, sslyze, dirsearch, arjun, droopescan, sqlmap. Each in its own Python environment |
| `./tools` | testssl.sh, commix, WPScan, JoomScan, Retire.js, nuclei templates, Node.js if the system has none or an old one, `install.log` and `install-summary.txt` |
| Docker | The `ghcr.io/zaproxy/zaproxy:stable` image |
| `~/.bashrc`, `~/.zshrc` | One marked block that adds Go's bin folder to PATH, only if it is missing. `--no-shell-rc` prevents this |

Running the installer again leaves everything that already works alone, and tries the missing tools once more.

## Latest versions

The installer asks each source for its newest version at the moment you run it, so an install next year gets next year's
tools.

- **A source is unreachable or gone:** the tool is skipped, the others continue, and the summary says why.
- **A dependency is missing:** it is installed first. If the system's Go or Node.js is too old, a current one is added.
- **A new version no longer supports an option GhostRecon uses:** `--doctor` names the tool and the option.

Exceptions, because the newest version does not work here:

- **amass** stays on version 4. Version 5 needs a background service.
- **theHarvester** and other Python tools: the newest release that supports your Python version.
- **apt tools** (nmap, masscan, nikto, whois, whatweb): the version your system offers.

## ZAP and Docker rights

Kali does not start Docker by itself. After a restart, run `sudo systemctl start docker`, or
`sudo systemctl enable --now docker` to start it every time.

A normal user often may not use Docker. Run GhostRecon with `sudo`, or add yourself to the `docker` group and log in again:

```bash
sudo usermod -aG docker "$USER"
```

Members of the `docker` group effectively have root rights on that machine.

## If something goes wrong

- **One tool fails:** the others are still installed. Read the reason in the last lines, or in `tools/install-summary.txt`.
- **You stop the installer, or the computer restarts:** run it again. Half-finished downloads are replaced.
- **A package source of your system is broken:** the installer uses the others and names the problem.
- **You upgrade Python or move the folder:** run `./install.sh` again. It rebuilds what no longer starts.
- **You scan with tools missing:** each missing tool is skipped, and the report says so.

## Update

This also upgrades from Specter 1.0.0. The old folder name can stay.

```bash
git pull
./ghostrecon.sh --update-tools
```

## Run it in Docker instead

This installs nothing on the host. ZAP is not available inside the image, because it needs a container of its own.

```bash
docker build -t ghostrecon .
docker run --rm -it -v "$PWD/projects:/opt/ghostrecon/projects" ghostrecon
docker run --rm -it ghostrecon --doctor
```

## Uninstall

1. Delete the `ghostrecon` folder. This also deletes your scan results in `projects/`, so copy those first.
2. Delete the block between `# >>> ghostrecon go tools >>>` and `# <<< ghostrecon go tools <<<` in `~/.bashrc` or `~/.zshrc`.
3. Optional: remove the ZAP image with `docker rmi ghcr.io/zaproxy/zaproxy:stable`, the Go tools from
   `$(go env GOPATH)/bin`, and the `apt` packages you do not want.

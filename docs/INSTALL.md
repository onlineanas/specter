# Install guide

## What you need

| | Requirement |
|---|---|
| System | Kali Linux, or Ubuntu 22.04 or newer, on amd64. WSL 2 with Ubuntu or Kali should work too, but is not tested |
| Python | 3.10 or newer (already on these systems) |
| Rights | A user who can run `sudo`, or root. `apt-get` needs it |
| Disk | About 10 GB free: Go modules and builds, the ZAP image (3.5 GB) and nuclei's templates |
| Network | Access to your apt mirror, GitHub, proxy.golang.org, PyPI, RubyGems, ghcr.io and data.wpscan.org |

You do not need to install Go, Ruby or Docker first. The installer adds them from `apt` if they are missing.

## Step by step

1. Get the code.

   ```bash
   sudo apt-get update && sudo apt-get install -y git python3
   git clone https://github.com/onlineanas/specter.git
   cd specter
   ```

2. Install the tools. Type `yes` at the disclaimer. A first install takes about 10 minutes, depending on your machine.

   ```bash
   ./install.sh
   ```

3. Check the result.

   ```bash
   ./specter.sh --doctor
   ```

4. Preview a scan. This prints the commands and runs none of them.

   ```bash
   ./specter.sh --dry-run
   ```

5. Scan a target you are authorized to test.

   ```bash
   sudo ./specter.sh     # with masscan and nmap's -sS scan
   ./specter.sh          # without root: nmap uses -sT, masscan is skipped
   ```

If you skip step 2, the first `./specter.sh` installs the tools after the disclaimer.

## What the installer changes

| Where | What |
|---|---|
| System packages (`apt`) | nmap, masscan, nikto, whois, git, and build packages. Go, Ruby and `docker.io` only if missing |
| `$(go env GOPATH)/bin` | The Go tools |
| `./venv` | theHarvester, dirsearch, arjun, sqlmap |
| `./tools` | testssl.sh, commix, WPScan, nuclei templates, and `install.log` |
| Docker | The `ghcr.io/zaproxy/zaproxy:stable` image |
| `~/.bashrc`, `~/.zshrc` | One marked block that adds Go's bin folder to PATH, only if it is missing. `--no-shell-rc` prevents this |

Running the installer again changes nothing that already works. The one exception is w3af, which it retries each time.

## ZAP and Docker rights

A normal user often may not use Docker. Run Specter with `sudo`, or add yourself to the `docker` group and log in again:

```bash
sudo usermod -aG docker "$USER"
```

Members of the `docker` group effectively have root rights on that machine.

## Update

```bash
git pull
./specter.sh --update-tools
```

## Run it in Docker instead

This installs nothing on the host. ZAP is not available inside the image, because it needs a container of its own.

```bash
docker build -t specter .
docker run --rm -it -v "$PWD/projects:/opt/specter/projects" specter
docker run --rm -it specter --doctor
```

## Uninstall

1. Delete the `specter` folder. This also deletes your scan results in `projects/`, so copy those first.
2. Delete the block between `# >>> specter go tools >>>` and `# <<< specter go tools <<<` in `~/.bashrc` or `~/.zshrc`.
3. Optional: remove the ZAP image with `docker rmi ghcr.io/zaproxy/zaproxy:stable`, the Go tools from
   `$(go env GOPATH)/bin`, and the `apt` packages you do not want.

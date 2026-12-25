# Troubleshooting

Start with `./ghostrecon.sh --doctor`. For a failed install, read `tools/install.log`. For a failed phase, read
`projects/<name>/logs/run.log`.

| Message or problem | What to do |
|---|---|
| `its source cannot be reached right now` | Your network blocks that site, or it is down. Run `./install.sh` again later. The other tools work without it |
| `its source no longer offers it for this system` | The project was removed or renamed. Set it to `false` under `tools` in `config.yaml`, and open an issue |
| `Go 1.21 or newer could not be installed` | Install Go from go.dev, then run `./install.sh` again |
| `needs root, and sudo is not available` | Run `./install.sh` as root |
| `no access to Docker` | Use `sudo ./ghostrecon.sh`, or join the `docker` group (see the install guide) |
| `the Docker service is not running` | `sudo systemctl start docker` |
| `nuclei has no templates` | Run `./install.sh` again. It downloads them |
| `masscan: needs raw sockets` | Run `sudo ./ghostrecon.sh` |
| `gobuster ... the server returns a status code that matches` | The site answers every path the same way. ffuf filters these on its own, so use its results |
| `wpscan: Unable to get https://data.wpscan.org/...` | Your network blocks WPScan's database. Allow that host |
| `target unreachable: ... does not resolve` | Check the spelling, your DNS and your VPN |
| `no web server answered` | Give the full URL with the port, such as `http://host:8080/` |
| `... was not detected on the target` | Normal. WPScan, droopescan and JoomScan run only on their own kind of site |
| `the target does not offer HTTPS` | Normal. The TLS checks have nothing to test |
| `the Internet Archive did not answer` | ParamSpider depends on it. Try again later |
| A phase shows `skipped_timeout` | Raise its limit under `timeouts` in `config.yaml` |
| `Scope '...' does not match the target` | Type the target's own host name or a parent domain |
| The target redirects to another host | GhostRecon does not follow it. If you are authorized for that host, run GhostRecon on it |
| w3af is reported as broken | Expected. It needs Python 2, and it is optional |

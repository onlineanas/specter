# Troubleshooting

Start with `./specter.sh --doctor`. For a failed install, read `tools/install.log`. For a failed phase, read
`projects/<name>/logs/run.log`.

| Message or problem | What to do |
|---|---|
| `Go 1.21 or newer could not be installed` | Install Go from go.dev, then run `./install.sh` again |
| `needs root, and sudo is not available` | Run `./install.sh` as root |
| `no access to Docker` | Use `sudo ./specter.sh`, or join the `docker` group (see the install guide) |
| `the Docker service is not running` | `sudo systemctl start docker` |
| `nuclei has no templates` | Run `./install.sh` again. It downloads them |
| `masscan: needs raw sockets` | Run `sudo ./specter.sh` |
| `gobuster ... the server returns a status code that matches` | The site answers every path the same way. ffuf filters these on its own, so use its results |
| `wpscan: Unable to get https://data.wpscan.org/...` | Your network blocks WPScan's database. Allow that host |
| `target unreachable: ... does not resolve` | Check the spelling, your DNS and your VPN |
| `no web server answered` | Give the full URL with the port, such as `http://host:8080/` |
| A phase shows `skipped_timeout` | Raise its limit under `timeouts` in `config.yaml` |
| `Scope '...' does not match the target` | Type the target's own host name or a parent domain |
| The target redirects to another host | Specter does not follow it. If you are authorized for that host, run Specter on it |
| w3af is reported as broken | Expected. It needs Python 2, and it is optional |

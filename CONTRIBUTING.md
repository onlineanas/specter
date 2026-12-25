# Contributing

Bug reports, new tools, fixes to the guides and tests are welcome.

## Report a bug

Open an issue with your system and its version, the output of `./ghostrecon.sh --doctor`, and the lines from
`logs/run.log` that show the problem. Remove targets, client names and other private details first. For security problems,
see [SECURITY.md](SECURITY.md).

## Suggest a tool

Say what it finds that the current tools do not, and link to its source. It should be open source, still maintained, run
without questions, and have a way to limit its speed and to stay on one host.

## Change the code

1. Open an issue first for larger changes, then fork the repository and make a branch.
2. Keep the package free of dependencies: standard library only.
3. Every new command must go through `Runner.run_phase` and respect the scope.
4. Add or update tests, then run `python3 -m unittest discover -s tests` and `shellcheck *.sh`.
5. Do not write tool versions into the code. The installer must find the newest one by itself.
6. Describe the change in `CHANGELOG.md`, update the guides, and open a pull request.

[How it works](docs/ARCHITECTURE.md) explains the code and how to add a tool. Changes that scan without a typed scope, or
that weaken the confirmations, will not be accepted.

# Contributing

1. Open an issue first for larger changes.
2. Keep the package free of dependencies: standard library only.
3. Every new command must go through `Runner.run_phase` and respect the scope.
4. Add or update tests, then run `python3 -m unittest discover -s tests` and `shellcheck *.sh`.
5. Describe the change in `CHANGELOG.md`.

[How it works](docs/ARCHITECTURE.md) explains the code and how to add a tool. Changes that scan without a typed scope, or
that weaken the confirmations, will not be accepted.

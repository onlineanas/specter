# Security

## Report a problem in GhostRecon

Please report security problems privately through the repository's **Security** tab ("Report a vulnerability"), not in a
public issue. Problems that let a scan leave the typed scope, or start without a confirmation, count as security problems.

Never include client data, targets or scan results in a report or an issue.

## Use

Use GhostRecon only on systems you have explicit written permission to test.

`tests/mock_target.py` is vulnerable on purpose. It listens only on 127.0.0.1. Do not change that, and stop it after use.

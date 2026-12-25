#!/usr/bin/env bash
# Checks every tool and installs the missing ones. Same as: ./specter.sh --install
set -euo pipefail
ROOT="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
exec "$ROOT/specter.sh" --install "$@"

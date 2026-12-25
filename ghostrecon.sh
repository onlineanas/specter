#!/usr/bin/env bash
# Entry point. Finds Python, then hands over to the ghostrecon package.
set -euo pipefail
ROOT="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"

for candidate in python3 python3.13 python3.12 python3.11 python3.10; do
  if command -v "$candidate" >/dev/null 2>&1 &&
     "$candidate" -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>/dev/null; then
    PYTHON="$candidate"
    break
  fi
done
if [ -z "${PYTHON:-}" ]; then
  echo "[!] GhostRecon needs Python 3.10 or newer. Install it with: sudo apt-get install -y python3" >&2
  exit 1
fi

export PYTHONPATH="$ROOT" PYTHONDONTWRITEBYTECODE=1
exec "$PYTHON" -m ghostrecon "$@"

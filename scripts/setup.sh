#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/setup.sh [--help]

Prepares the project: creates a virtual environment, installs the packages in
requirements-dev.txt and copies .env.example to .env. An existing .env is kept.
Safe to run again.
EOF
}

case "${1:-}" in
  "") ;;
  -h | --help) usage; exit 0 ;;
  *) usage >&2; exit 2 ;;
esac

# shellcheck source=scripts/_common.sh
source "$(dirname "${BASH_SOURCE[0]}")/_common.sh"

if ! PYTHON="$(venv_python)"; then
  system_python=""
  for candidate in python3 python; do
    if "$candidate" -c 'import sys; sys.exit(sys.version_info < (3, 10))' >/dev/null 2>&1; then
      system_python="$candidate"
      break
    fi
  done
  [ -n "$system_python" ] || fail "Python 3.10 or newer was not found."
  echo "Creating $VENV"
  if ! "$system_python" -m venv "$VENV"; then
    rm -rf "$VENV" # half made, and it would look finished the next time
    fail "could not create $VENV. On Ubuntu, run: sudo apt install python3-venv"
  fi
  PYTHON="$(venv_python)" || fail "$VENV has no Python in it."
fi

echo "Installing packages"
"$PYTHON" -m pip install --quiet --disable-pip-version-check -r requirements-dev.txt || fail "pip could not install the packages."

if [ -f .env ]; then
  echo "Keeping your .env"
else
  cp .env.example .env
  echo "Created .env from .env.example"
fi
echo "Ready. Start the app with scripts/dev.sh"

#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/dev.sh [--port N] [--help]

Runs the app at http://localhost:8000 and restarts it when a file in api/
changes. Settings come from .env if there is one.

  --port N   use another port
EOF
}

port=8000
while [ $# -gt 0 ]; do
  case "$1" in
    -h | --help) usage; exit 0 ;;
    --port)
      [[ "${2:-}" =~ ^[0-9]+$ ]] || { echo "error: --port needs a number" >&2; exit 2; }
      port="$2"
      shift 2
      ;;
    *) usage >&2; exit 2 ;;
  esac
done

# shellcheck source=scripts/_common.sh
source "$(dirname "${BASH_SOURCE[0]}")/_common.sh"
need_setup

settings=()
if [ -f .env ]; then settings=(--env-file .env); fi

# An open dashboard keeps its event stream open. Without a time limit uvicorn
# would wait for it for ever instead of restarting.
exec "$PYTHON" -m uvicorn api.index:app --reload --reload-dir api --port "$port" \
  --timeout-graceful-shutdown 1 ${settings[@]+"${settings[@]}"}

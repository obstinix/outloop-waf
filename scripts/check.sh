#!/usr/bin/env bash
set -uo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/check.sh [--fast] [--help]

Runs ruff, mypy and pytest, and fails if any of them does. All three always run.

  --fast   leave out the browser tests
EOF
}

tests=(-n 4)
case "${1:-}" in
  "") ;;
  --fast) tests=(--ignore tests/e2e) ;;
  -h | --help) usage; exit 0 ;;
  *) usage >&2; exit 2 ;;
esac

# shellcheck source=scripts/_common.sh
source "$(dirname "${BASH_SOURCE[0]}")/_common.sh"
need_setup

failed=()
run() {
  local name="$1"
  shift
  echo "== $name"
  "$PYTHON" -m "$@" || failed+=("$name")
}

run ruff ruff check api scripts
run mypy mypy api
run pytest pytest -q "${tests[@]}"

if [ ${#failed[@]} -gt 0 ]; then
  echo "Failed: ${failed[*]}" >&2
  exit 1
fi
echo "All checks passed."

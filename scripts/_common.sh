# Shared by setup.sh, dev.sh and check.sh. Not meant to be run by itself.

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

fail() {
  echo "error: $*" >&2
  exit 1
}

# Windows and Linux cannot share a virtual environment. When this folder is used
# from both, WSL gets its own next to the Windows one.
VENV=.venv
if [ -d .venv/Scripts ]; then
  case "$(uname -s)" in
    MINGW* | MSYS* | CYGWIN*) ;;
    *) VENV=.venv-linux ;;
  esac
fi

venv_python() {
  if [ -x "$VENV/bin/python" ]; then
    echo "$VENV/bin/python"
  elif [ -x "$VENV/Scripts/python.exe" ]; then
    echo "$VENV/Scripts/python.exe"
  else
    return 1
  fi
}

need_setup() {
  PYTHON="$(venv_python)" || fail "no virtual environment in $VENV. Run scripts/setup.sh first."
}

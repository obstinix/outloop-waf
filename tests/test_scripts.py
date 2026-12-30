"""
The Python scripts, against a running copy of the app.
"""
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
import uvicorn

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


def run(name: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(SCRIPTS / name), *args], capture_output=True, text=True, encoding="utf-8")


@pytest.fixture(scope="module")
def base():
    config = uvicorn.Config("api.index:app", port=0, log_level="error", timeout_graceful_shutdown=1)
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        time.sleep(0.05)
    yield f"http://127.0.0.1:{server.servers[0].sockets[0].getsockname()[1]}"
    server.should_exit = True
    thread.join(timeout=5)


def test_smoke_passes_on_a_working_app(base):
    result = run("smoke.py", base)
    assert result.returncode == 0, result.stdout
    assert "blocked by SQLI-002" in result.stdout


def test_attack_demo_prints_every_verdict(base):
    result = run("attack-demo.py", base)
    assert result.returncode == 0, result.stdout
    assert "8 of 8 as expected" in result.stdout


@pytest.mark.parametrize("name", ["smoke.py", "attack-demo.py"])
def test_scripts_fail_clearly(name):
    assert run(name, "http://127.0.0.1:9").returncode == 1
    assert run(name, "not-a-url").returncode == 2


@pytest.mark.parametrize("name", ["smoke.py", "attack-demo.py", "build-terminal-files.py"])
def test_help(name):
    result = run(name, "--help")
    assert result.returncode == 0
    assert "usage:" in result.stdout

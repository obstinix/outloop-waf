"""
The files the browser terminal starts with, and the sandbox payloads.
"""
import json
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
PAYLOADS = json.loads((ROOT / "api/static/payloads.json").read_text(encoding="utf-8"))


def test_terminal_files_are_up_to_date():
    script = ROOT / "scripts" / "build-terminal-files.py"
    result = subprocess.run([sys.executable, str(script), "--check"], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_rules_conf_has_no_patterns():
    from api.waf.engine import waf_engine

    files = json.loads((ROOT / "api/static/terminal-files.json").read_text(encoding="utf-8"))
    conf = files["/etc/outloop/rules.conf"]
    for rule in waf_engine.rules.get_all_rules():
        assert rule.id in conf
        assert rule.pattern.pattern not in conf


@pytest.mark.parametrize("preset", PAYLOADS, ids=lambda preset: preset["key"])
def test_sandbox_presets_do_what_they_say(client: TestClient, preset):
    response = client.get("/api/secure/test", params={"payload": preset["payload"]})
    assert response.status_code == {"blocked": 403, "allowed": 200}[preset["expect"]]

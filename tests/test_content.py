"""
Facts stated on the page, checked against the code.
"""
import html
import os
import re
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.core import assets
from api.waf.engine import waf_engine
from api.waf.rate_limiter import rate_limiter

ROOT = Path(__file__).resolve().parents[1]
PAGE = assets.render("index.html")
RULE_IDS = [rule.id for rule in waf_engine.rules.get_all_rules()]
BUILT_IN = {"IP-001", "HDR-001", "HDR-002", "MTD-001"}

ATTACKS = re.findall(
    r'<li class="attack" data-attack="(\w+)" data-matches="([^"]+)">.*?'
    r'<code class="attack-payload">(.*?)</code>\s*<p>(.*?)</p>', PAGE, re.S
)


def inspect(client: TestClient, payload: str):
    rate_limiter._windows.clear()
    return client.get("/api/secure/test", params={"payload": payload})


@pytest.mark.parametrize("name,matches,payload,note", ATTACKS, ids=[attack[0] for attack in ATTACKS])
def test_attack_samples_match_the_stated_rules(client: TestClient, name, matches, payload, note):
    response = inspect(client, html.unescape(payload))
    assert response.status_code == 403
    assert {violation["rule_id"] for violation in response.json()["violations"]} == set(matches.split())
    assert set(matches.split()) <= set(re.findall(r"[A-Z]+-\d{3}", note))


def test_attack_list_covers_every_rule_once():
    covered = []
    for _, _, _, note in ATTACKS:
        stated = note.split(". This sample")[0].split(", which")[0]
        ids = re.findall(r"[A-Z]+-\d{3}", stated)
        prefix = ids[0].split("-")[0]
        covered += [f"{prefix}-{number:03d}" for number in range(int(ids[0][-3:]), int(ids[-1][-3:]) + 1)]
    assert sorted(covered) == sorted(RULE_IDS)


def test_every_rule_id_on_the_page_exists():
    assert set(re.findall(r"\b(?:SQLI|XSS|PATH|CMDI|OTH|IP|HDR|MTD)-\d{3}\b", PAGE)) <= set(RULE_IDS) | BUILT_IN


def test_rule_count():
    assert len(RULE_IDS) == 57
    assert "with 57 rules" in PAGE


@pytest.mark.parametrize("payload", [
    "PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==", "3c7363726970743e", "&lt;script&gt;", "\\u003cscript\\u003e",
    "file:///etc/hosts", "/proc/self/environ",
])
def test_stated_gaps_are_real(client: TestClient, payload):
    assert inspect(client, payload).status_code == 200


def test_user_agent_is_not_inspected(client: TestClient):
    assert client.get("/api/secure/info", headers={"User-Agent": "<script>"}).status_code == 200


@pytest.mark.parametrize("payload,rule", [("find me a hotel", "CMDI-009"), ("my top 10", "CMDI-009"), ("192.168.1.1", "OTH-004")])
def test_stated_false_positives_are_real(client: TestClient, payload, rule):
    assert [violation["rule_id"] for violation in inspect(client, payload).json()["violations"]] == [rule]


def test_configuration_table_lists_every_variable():
    code = "\n".join(file.read_text(encoding="utf-8") for file in (ROOT / "api").rglob("*.py"))
    used = set(re.findall(r'getenv\(\s*"([A-Z_]+)"', code))
    rows = dict(re.findall(r'<th scope="row"><code>([A-Z_]+)</code></th><td>(.*?)</td>', PAGE))
    assert set(rows) == used
    example = (ROOT / ".env.example").read_text(encoding="utf-8")
    assert set(re.findall(r"^([A-Z_]+)=", example, re.M)) == used
    for name, default in re.findall(r'getenv\(\s*"([A-Z_]+)",\s*"([^"]+)"', code):
        assert re.sub(r"<[^>]+>|\s", "", rows[name]) == default.replace(" ", ""), name


def test_links_point_to_something(client: TestClient):
    ids = set(re.findall(r'\bid="([^"]+)"', PAGE))
    for link in set(re.findall(r'href="([^"]+)"', PAGE)):
        if "#" in link and not link.startswith("http"):
            assert link.split("#")[1] in ids, link
        elif link.startswith("/"):
            assert client.get(link).status_code == 200, link
        elif "/blob/main/" in link:
            assert (ROOT / link.split("/blob/main/")[1]).exists(), link


def test_middleware_example_works():
    source = next(block for block in re.findall(r"<code>(from fastapi.*?)</code>", PAGE, re.S))
    scope: dict = {}
    exec(html.unescape(source), scope)  # noqa: S102 - our own page
    app: FastAPI = scope["app"]

    @app.get("/hello")
    def hello():
        return {"hello": "world"}

    client = TestClient(app)
    assert client.get("/hello").status_code == 200
    assert client.get("/hello", params={"q": "<script>"}).status_code == 403


def test_page_has_no_inline_styles():
    assert 'style="' not in PAGE


def test_python_example_works(client: TestClient, monkeypatch):
    """Run the example with its two requests sent to this copy of the app."""
    import httpx

    monkeypatch.setitem(os.environ, "WAF_ADMIN_KEY", "key")
    answers = []

    def send(method):
        def call(url, **options):
            answers.append(getattr(client, method)(url.split("/", 3)[3].join(["/", ""]), **options))
            return answers[-1]
        return call

    monkeypatch.setattr(httpx, "get", send("get"))
    monkeypatch.setattr(httpx, "post", send("post"))
    source = re.search(r'id="panel-python".*?<code>(.*?)</code>', PAGE, re.S).group(1)
    exec(html.unescape(source), {})  # noqa: S102 - our own page
    assert [answer.status_code for answer in answers] == [403, 200]
    assert answers[0].json()["violations"][0]["rule_id"] == "SQLI-002"
    assert answers[1].json() == {"blocked": "203.0.113.42", "reason": "scanner"}


def test_readme_has_every_architecture_diagram():
    readme, architecture = ((ROOT / name).read_text(encoding="utf-8") for name in ("README.md", "docs/architecture.md"))
    blocks = re.findall(r"```mermaid\n.*?```", architecture, re.S)
    assert len(blocks) == 4
    assert all(block in readme for block in blocks)


README_PAYLOADS = re.findall(
    r"^\| `(.+?)` \| .+? \| ((?:`[A-Z]+-\d{3}` ?)+) \|$", (ROOT / "README.md").read_text(encoding="utf-8"), re.M
)


@pytest.mark.parametrize("payload,rules", README_PAYLOADS, ids=lambda value: value[:24])
def test_readme_payloads_match_the_listed_rules(client: TestClient, payload, rules):
    violations = inspect(client, payload.replace("\\|", "|")).json()["violations"]
    assert {violation["rule_id"] for violation in violations} == set(re.findall(r"[A-Z]+-\d{3}", rules))


def test_readme_covers_every_kind_of_payload():
    assert len(README_PAYLOADS) == 29


def test_readme_lists_every_endpoint_and_variable():
    from api.index import app

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for path in app.openapi()["paths"]:
        assert f"`{path}" in readme, path
    for name in re.findall(r'<th scope="row"><code>([A-Z_]+)</code>', PAGE):
        assert f"| `{name}` |" in readme
    for link in re.findall(r"\]\((?!http|#)([^)]+)\)", readme):
        assert (ROOT / link).exists(), link

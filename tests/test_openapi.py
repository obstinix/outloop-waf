"""
API documentation: the pages, the schema and the answers it describes.
"""
import re
import warnings

import pytest
from fastapi.testclient import TestClient

from api.index import app

ADMIN_PATHS = {"/api/admin/blocklist", "/api/admin/blocklist/{ip}", "/api/admin/stats", "/api/admin/rules"}
UNINSPECTED = {"/api/health", "/api/metrics", "/api/events/threats"}


@pytest.fixture(scope="module")
def schema() -> dict:
    app.openapi_schema = None
    with warnings.catch_warnings():
        warnings.simplefilter("error")  # FastAPI warns about duplicate operation IDs
        return app.openapi()


def operations(schema):
    return [(path, method, op) for path, item in schema["paths"].items() for method, op in item.items()]


@pytest.mark.parametrize("path", ["/api/docs", "/api/redoc"])
def test_docs_pages_are_self_hosted(client: TestClient, path: str):
    response = client.get(path)
    assert response.status_code == 200
    links = re.findall(r'<(?:script|link)[^>]+(?:src|href)="([^"]+)"', response.text)
    assert links
    for link in links:
        assert link.startswith("/static/") and "?v=" in link
        assert client.get(link).status_code == 200
    assert 'href="/"' in response.text


def test_schema_lists_only_the_api(schema):
    assert all(path.startswith("/api/") for path in schema["paths"])
    assert not [path for path in schema["paths"] if "static" in path or path in ("/api/docs", "/api/redoc")]


def test_operation_ids_are_unique(schema):
    ids = [op["operationId"] for _, _, op in operations(schema)]
    assert len(ids) == len(set(ids)) == 17


def test_every_operation_is_described(schema):
    for path, method, op in operations(schema):
        where = f"{method} {path}"
        assert op.get("summary"), where
        assert op.get("description"), where
        content = op["responses"]["200"]["content"]
        assert content, where
        for media in content.values():
            model = schema["components"]["schemas"].get(media.get("schema", {}).get("$ref", "").split("/")[-1], {})
            assert "example" in media or "example" in model, f"{where} has no example"


def test_admin_routes_use_the_security_scheme(schema):
    scheme = schema["components"]["securitySchemes"]["AdminKey"]
    assert (scheme["type"], scheme["in"], scheme["name"]) == ("apiKey", "header", "X-Admin-Key")
    for path, method, op in operations(schema):
        if path in ADMIN_PATHS:
            assert op["security"] == [{"AdminKey": []}], f"{method} {path}"
            assert {"401", "403", "422", "503"} <= set(op["responses"])
            assert "429" not in op["responses"]
        else:
            assert "security" not in op, f"{method} {path}"


def test_inspected_routes_document_403_and_429(schema):
    for path, method, op in operations(schema):
        if path in ADMIN_PATHS:
            continue
        documented = {"403", "429"} & set(op["responses"])
        assert documented == (set() if path in UNINSPECTED else {"403", "429"}), f"{method} {path}"


def test_threat_stream_is_documented_as_an_event_stream(schema):
    content = schema["paths"]["/api/events/threats"]["get"]["responses"]["200"]["content"]
    assert list(content) == ["text/event-stream"]
    example = content["text/event-stream"]["example"]
    for field in ("client_ip", "rule_id", "rule_name", "threat_level", "timestamp", "path"):
        assert f'"{field}"' in example


def test_admin_answers_match_the_documentation(client: TestClient, monkeypatch):
    monkeypatch.delenv("WAF_ADMIN_KEY", raising=False)
    response = client.get("/api/admin/stats", headers={"X-Admin-Key": "any"})
    assert (response.status_code, response.json()) == (503, {"detail": "Admin API not configured"})

    monkeypatch.setenv("WAF_ADMIN_KEY", "right")
    response = client.get("/api/admin/stats", headers={"X-Admin-Key": "wrong"})
    assert (response.status_code, response.json()) == (401, {"detail": "Invalid admin key"})

    response = client.get("/api/admin/stats")
    assert response.status_code == 422
    assert response.json()["detail"][0] == {
        "type": "missing", "loc": ["header", "X-Admin-Key"], "msg": "Field required", "input": None
    }

    response = client.post("/api/admin/blocklist", json={"ip": "nope"}, headers={"X-Admin-Key": "right"})
    assert (response.status_code, response.json()) == (422, {"detail": "Invalid IP address"})

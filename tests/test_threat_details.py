"""
Threat event fields, and which routes may name the matched rule.
"""
from datetime import datetime

import pytest
from fastapi.testclient import TestClient

from api.core import abuseipdb
from api.waf.engine import waf_engine

EVENT_FIELDS = {
    "type", "timestamp", "request_id", "client_ip", "method",
    "path", "rule_id", "rule_name", "threat_level",
}
XSS = "<iframe src=x>"


def last_event() -> dict:
    return waf_engine._event_queue[-1]


def test_rule_block_emits_every_field(client: TestClient):
    response = client.get("/api/secure/test", params={"payload": XSS}, headers={"X-Real-IP": "203.0.113.7"})
    event = last_event()
    assert set(event) == EVENT_FIELDS
    assert event["client_ip"] == "203.0.113.7"
    assert event["rule_id"] == "XSS-004"
    assert event["rule_name"] == "XSS: Iframe injection"
    assert event["threat_level"] == "high"
    assert event["path"] == "/api/secure/test"
    assert event["request_id"] == response.json()["request_id"]
    assert datetime.fromisoformat(event["timestamp"]).utcoffset() is not None


def test_abuseipdb_block_emits_every_field(client: TestClient, monkeypatch):
    async def bad_reputation(ip: str) -> int:
        return 99

    monkeypatch.setattr(abuseipdb.abuse_ipdb_client, "get_abuse_score", bad_reputation)
    response = client.get("/api/secure/info")
    assert response.status_code == 403
    event = last_event()
    assert set(event) == EVENT_FIELDS
    assert event["rule_id"] == "ABUSEIPDB"
    assert event["threat_level"] == "high"
    assert event["request_id"] == response.json()["request_id"]


def test_sandbox_names_the_matched_rules(client: TestClient):
    body = client.get("/api/secure/test", params={"payload": XSS}).json()
    assert body["client_ip"]
    violation = body["violations"][0]
    assert set(violation) == {"rule_id", "rule_name", "threat_level", "matched_content"}
    assert violation["rule_id"] == "XSS-004"


@pytest.mark.parametrize("path", ["/api/secure/info", "/api/secure/process", "/api/version", "/", "/api/secure/test/"])
def test_other_routes_reveal_nothing(client: TestClient, path: str):
    response = client.get(path, params={"payload": XSS})
    assert response.status_code == 403
    assert set(response.json()) == {"error", "message", "request_id"}


def test_redis_rate_limiter_uses_the_real_client_api(monkeypatch):
    """The Upstash pipeline is run with exec(); execute() needs a command and raises."""
    from upstash_redis import Redis
    from upstash_redis.client import Pipeline

    from api.waf import rate_limiter

    monkeypatch.setattr(rate_limiter, "_redis", Redis(url="https://redis.invalid", token="x"))
    monkeypatch.setattr(Pipeline, "exec", lambda self: [0, 20, 1, True])
    assert rate_limiter.RateLimiter().is_rate_limited("203.0.113.7") == (True, "burst")

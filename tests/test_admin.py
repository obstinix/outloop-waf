"""
Admin API tests.
"""
import pytest
from fastapi.testclient import TestClient

@pytest.fixture(autouse=True)
def setup_admin_key(monkeypatch):
    monkeypatch.setenv("WAF_ADMIN_KEY", "test_admin_key")

def test_admin_auth_required(client: TestClient):
    res = client.get("/api/admin/stats")
    assert res.status_code == 422  # missing header validation error
    
    res = client.get("/api/admin/stats", headers={"X-Admin-Key": "wrong"})
    assert res.status_code == 401
    
    res = client.get("/api/admin/stats", headers={"X-Admin-Key": "test_admin_key"})
    assert res.status_code == 200

def test_admin_blocklist_flow(client: TestClient):
    headers = {"X-Admin-Key": "test_admin_key"}
    
    res = client.post("/api/admin/blocklist", json={"ip": "1.2.3.4", "reason": "malicious"}, headers=headers)
    assert res.status_code == 200
    assert res.json()["blocked"] == "1.2.3.4"
    
    res = client.get("/api/admin/blocklist", headers=headers)
    assert res.status_code == 200
    assert "1.2.3.4" in res.json()["blocked_ips"]
    
    res = client.delete("/api/admin/blocklist/1.2.3.4", headers=headers)
    assert res.status_code == 200
    assert res.json()["unblocked"] == "1.2.3.4"
    assert res.json()["was_present"] is True

def test_admin_rules(client: TestClient):
    headers = {"X-Admin-Key": "test_admin_key"}
    res = client.get("/api/admin/rules", headers=headers)
    assert res.status_code == 200
    data = res.json()
    assert "rules" in data
    assert data["count"] > 0

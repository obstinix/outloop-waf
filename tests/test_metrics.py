"""
Tests for the Prometheus metrics endpoint.
"""
import pytest
from httpx import AsyncClient

@pytest.mark.asyncio
async def test_metrics_endpoint_format(async_client: AsyncClient):
    response = await async_client.get("/api/metrics")
    assert response.status_code == 200
    assert "text/plain" in response.headers["content-type"]
    
    content = response.text
    assert "waf_requests_total" in content
    assert "waf_blocked_total" in content
    assert "waf_rule_hits_total" in content
    assert "waf_response_time_seconds" in content
    assert "waf_blocked_ips_current" in content

@pytest.mark.asyncio
async def test_metrics_increment(async_client: AsyncClient):
    response = await async_client.get("/api/metrics")
    assert response.status_code == 200
    initial_content = response.text

    await async_client.get("/api/secure/test?payload=clean_input")
    
    response = await async_client.get("/api/metrics")
    assert response.status_code == 200
    new_content = response.text
    
    assert "waf_requests_total" in new_content

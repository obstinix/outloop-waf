"""
Response models and shared error descriptions for the API documentation.
"""
from typing import Any, Literal, Union

from pydantic import BaseModel, ConfigDict, Field

ThreatLevelName = Literal["low", "medium", "high", "critical"]
Responses = dict[Union[int, str], dict[str, Any]]


def example(**values: Any) -> ConfigDict:
    return ConfigDict(json_schema_extra={"example": values})


# ── Errors ────────────────────────────────────────────────────────────

class BlockedResponse(BaseModel):
    """The firewall refused the request before it reached a route."""
    error: str
    message: str
    request_id: str = Field(description="Also sent in the X-WAF-Request-ID header")

    model_config = example(
        error="Forbidden",
        message="Request blocked by Web Application Firewall",
        request_id="REQ-20260619102201-000042",
    )


class Violation(BaseModel):
    rule_id: str
    rule_name: str
    threat_level: ThreatLevelName
    matched_content: str = Field(description="The part of the request that matched, at most 100 characters")


class SandboxBlockedResponse(BlockedResponse):
    """Only the sandbox names the rules that matched."""
    client_ip: Union[str, None] = Field(default=None, description="Missing when AbuseIPDB blocked the address")
    violations: Union[list[Violation], None] = Field(default=None, description="Missing when AbuseIPDB blocked the address")

    model_config = example(
        error="Forbidden",
        message="Request blocked by Web Application Firewall",
        request_id="REQ-20260619102201-000042",
        client_ip="203.0.113.7",
        violations=[{
            "rule_id": "SQLI-002",
            "rule_name": "SQL Injection: OR-based SQL injection",
            "threat_level": "critical",
            "matched_content": "OR 1=1",
        }],
    )


class RateLimitedResponse(BaseModel):
    error: str
    limit: Literal["burst", "global"] = Field(description="burst: 20 requests a second. global: 300 a minute.")

    model_config = example(error="Rate limit exceeded", limit="burst")


class ErrorDetail(BaseModel):
    detail: str


def _error(description: str, model: type[BaseModel], **extra: Any) -> dict[str, Any]:
    return {"description": description, "model": model, **extra}


BLOCKED = _error("Blocked by the firewall, by the IP blocklist or by AbuseIPDB.", BlockedResponse)
RATE_LIMITED = _error(
    "More than 20 requests in a second, or 300 in a minute, from one IP address.",
    RateLimitedResponse,
    headers={
        "Retry-After": {"description": "Seconds to wait", "schema": {"type": "integer", "example": 60}},
        "X-WAF-Rate-Limited": {"description": "Always true", "schema": {"type": "string", "example": "true"}},
    },
)

# Every route that the middleware inspects can answer with these two
INSPECTED: Responses = {403: BLOCKED, 429: RATE_LIMITED}

# Admin routes are inspected but not rate limited
ADMIN: Responses = {
    401: _error("The admin key is wrong.", ErrorDetail,
                content={"application/json": {"example": {"detail": "Invalid admin key"}}}),
    403: _error("Blocked by the firewall or the IP blocklist. The key does not exempt a request from inspection.", BlockedResponse),
    422: {
        "description": "The X-Admin-Key header is missing, or a value is not valid. For an invalid IP address, `detail` is a sentence.",
        "content": {"application/json": {
            "schema": {"$ref": "#/components/schemas/HTTPValidationError"},
            "example": {"detail": [
                {"type": "missing", "loc": ["header", "X-Admin-Key"], "msg": "Field required", "input": None}
            ]},
        }},
    },
    503: _error("The server has no WAF_ADMIN_KEY, so the admin API is off.", ErrorDetail,
                content={"application/json": {"example": {"detail": "Admin API not configured"}}}),
}


# ── Health ────────────────────────────────────────────────────────────

class HealthResponse(BaseModel):
    status: str
    timestamp: str = Field(description="UTC")
    service: str
    version: str

    model_config = example(status="healthy", timestamp="2026-06-19T10:22:01.442193", service="waf-api", version="1.0.0")


ENGINE_STATS_EXAMPLE = {
    "requests_analyzed": 1024, "blocked_requests": 31, "blocked_ips": 2, "backend": "memory",
    "total_rules": 57, "rule_count": 57, "rules_by_level": {"low": 0, "medium": 0, "high": 30, "critical": 27},
}


class EngineStats(BaseModel):
    requests_analyzed: int = Field(description="Every request the middleware counted, including paths it does not inspect")
    blocked_requests: int
    blocked_ips: int
    backend: Literal["redis", "memory"] = Field(description="Where the counters and the blocklist are stored")
    total_rules: int
    rule_count: int = Field(description="Same as total_rules")
    rules_by_level: dict[ThreatLevelName, int]

    model_config = example(**ENGINE_STATS_EXAMPLE)


class EngineComponent(BaseModel):
    status: str
    stats: EngineStats


class DatabaseComponent(BaseModel):
    status: str
    message: str


class Components(BaseModel):
    waf_engine: EngineComponent
    database: DatabaseComponent


class DetailedHealthResponse(HealthResponse):
    uptime_seconds: float = Field(description="Seconds since this server process started")
    components: Components

    model_config = example(
        status="healthy", timestamp="2026-06-19T10:22:01.442193", service="waf-api", version="1.0.0", uptime_seconds=3600.12,
        components={
            "waf_engine": {"status": "operational", "stats": ENGINE_STATS_EXAMPLE},
            "database": {"status": "not_required", "message": "Stateless architecture"},
        },
    )


class ReadyResponse(BaseModel):
    ready: bool
    timestamp: str

    model_config = example(ready=True, timestamp="2026-06-19T10:22:01.442193")


class LiveResponse(BaseModel):
    status: str

    model_config = example(status="alive")


class VersionResponse(BaseModel):
    version: str
    build: str

    model_config = example(version="1.0.0", build="terminal-ui-v2")


# ── Secure ────────────────────────────────────────────────────────────

class SecureInfoResponse(BaseModel):
    endpoint: str
    description: str
    waf_enabled: bool
    waf_request_id: str = Field(description="The X-WAF-Request-ID request header, or \"unknown\"")
    methods: list[str]
    protection: list[str]

    model_config = example(
        endpoint="/api/secure", description="WAF-protected secure endpoint", waf_enabled=True, waf_request_id="unknown",
        methods=["GET", "POST"],
        protection=["SQL Injection", "Cross-Site Scripting (XSS)", "Path Traversal", "Command Injection"],
    )


class SandboxPassedResponse(BaseModel):
    status: str
    message: str
    waf_request_id: str = Field(description="The X-WAF-Request-ID request header, or \"unknown\". The ID of this request is in the response header of the same name.")
    received_payload: Union[str, None] = Field(description="The first 50 characters of the payload")
    tip: str

    model_config = example(
        status="passed", message="Request passed WAF inspection", waf_request_id="unknown", received_payload="Hello World",
        tip="Try sending SQL injection or XSS payloads to test WAF blocking",
    )


# ── Gravity ───────────────────────────────────────────────────────────

class GravityResponse(BaseModel):
    status: str
    gravity_constant: float
    unit: str
    timestamp: str
    source: Union[str, None] = None
    message: Union[str, None] = None
    reference: Union[str, None] = None
    meta: Union[dict[str, Any], None] = Field(default=None, alias="_meta")

    model_config = example(
        status="enabled", timestamp="2026-06-19T10:22:01.442193", gravity_constant=9.80665, unit="m/s²", source="Earth surface standard",
    )


# ── Admin ─────────────────────────────────────────────────────────────

class BlockedIPResponse(BaseModel):
    blocked: str
    reason: str = Field(description="Repeated from the request. It is not stored.")

    model_config = example(blocked="203.0.113.42", reason="Automated SQLi scanner")


class UnblockedIPResponse(BaseModel):
    unblocked: str
    was_present: bool = Field(description="False if the address was not on the blocklist")

    model_config = example(unblocked="203.0.113.42", was_present=True)


class BlocklistResponse(BaseModel):
    blocked_ips: list[str]
    count: int

    model_config = example(blocked_ips=["203.0.113.42"], count=1)


class Rule(BaseModel):
    id: str
    name: str
    pattern: str = Field(description="Regular expression")
    threat_level: ThreatLevelName
    description: str


class RulesResponse(BaseModel):
    rules: list[Rule]
    count: int

    model_config = example(
        rules=[{
            "id": "SQLI-005", "name": "SQL Injection: UNION SELECT injection", "pattern": r"(\bUNION\b\s+\bSELECT\b)",
            "threat_level": "critical", "description": "Detects UNION SELECT injection",
        }],
        count=57,
    )

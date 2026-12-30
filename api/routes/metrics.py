"""
Prometheus Metrics Route.
Exposes WAF performance and blocking statistics.
"""
from fastapi import APIRouter, Depends
from fastapi.responses import PlainTextResponse
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest

from api.routes.health import get_engine
from api.waf.engine import WAFEngine

router = APIRouter(tags=["Metrics"])

# Metrics registry
requests_total = Counter(
    "waf_requests_total",
    "Total requests analyzed by WAF",
    ["method", "status"]
)
blocked_total = Counter(
    "waf_blocked_total",
    "Total requests blocked by WAF",
    ["rule"]
)
rule_hits = Counter(
    "waf_rule_hits_total",
    "Times each WAF rule fired",
    ["rule_name"]
)
response_time = Histogram(
    "waf_response_time_seconds",
    "WAF middleware processing time",
    buckets=[0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.5, 1.0]
)
blocked_ips_gauge = Gauge(
    "waf_blocked_ips_current",
    "Number of IPs currently in the blocklist"
)

@router.get(
    "/api/metrics",
    summary="Get Prometheus metrics",
    response_class=PlainTextResponse,
    responses={200: {
        "description": "Prometheus text format",
        "content": {"text/plain": {"example": (
            "# HELP waf_blocked_total Total requests blocked by WAF\n"
            "# TYPE waf_blocked_total counter\n"
            'waf_blocked_total{rule="XSS: Script tag"} 3.0\n'
            "# HELP waf_blocked_ips_current Number of IPs currently in the blocklist\n"
            "# TYPE waf_blocked_ips_current gauge\n"
            "waf_blocked_ips_current 1.0\n"
        )}},
    }},
)
async def metrics_endpoint(engine: WAFEngine = Depends(get_engine)) -> PlainTextResponse:
    """
    Counters for requests, blocks and rule hits, a histogram of processing time
    and the current number of blocked IPs. Not inspected or rate limited.
    """
    # Update gauge from current engine state
    stats = engine.get_stats()
    blocked_ips_gauge.set(stats.get("blocked_ips", 0))
    return PlainTextResponse(
        generate_latest(),
        media_type=CONTENT_TYPE_LATEST
    )

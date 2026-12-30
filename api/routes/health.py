"""
Health Check Endpoint

Provides health and readiness checks for the WAF application.
Used by load balancers, orchestrators, and monitoring systems.
"""

from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, Response

from api.core.logic import get_service
from api.schemas import (
    INSPECTED,
    DetailedHealthResponse,
    HealthResponse,
    LiveResponse,
    ReadyResponse,
)
from api.utils.logger import get_logger
from api.waf.engine import WAFEngine, waf_engine

logger = get_logger(__name__)
router = APIRouter()


@router.get("/health", summary="Check that the service is up", response_model=HealthResponse)
async def health_check() -> dict[str, Any]:
    """
    A fast check for uptime monitors. It is not inspected or rate limited, so it
    keeps answering while an address is blocked.
    """
    return {
        "status": "healthy",
        "timestamp": datetime.utcnow().isoformat(),
        "service": "waf-api",
        "version": "1.0.0"
    }


def get_engine() -> WAFEngine:
    """Dependency provider for the WAFEngine singleton."""
    return waf_engine


@router.get(
    "/health/detailed",
    summary="Get health and engine statistics",
    response_model=DetailedHealthResponse,
    responses=INSPECTED,
)
async def detailed_health_check(engine: WAFEngine = Depends(get_engine)) -> dict[str, Any]:
    """
    Health plus request counters, the number of blocked IPs and the rule counts.
    The dashboard reads this every 15 seconds.
    """
    service = get_service()

    return {
        "status": "healthy",
        "timestamp": datetime.utcnow().isoformat(),
        "service": "waf-api",
        "version": "1.0.0",
        "uptime_seconds": round(service.uptime_seconds, 2),
        "components": {
            "waf_engine": {
                "status": "operational",
                "stats": engine.get_stats()
            },
            "database": {
                "status": "not_required",
                "message": "Stateless architecture"
            }
        }
    }


@router.get("/ready", summary="Check readiness", response_model=ReadyResponse, responses=INSPECTED)
async def readiness_check(response: Response) -> dict[str, Any]:
    """
    Kubernetes-style readiness probe. The service has no slow start, so it is
    ready whenever it can answer.
    """
    # In a stateless WAF, we're always ready if we're running
    is_ready = True

    if not is_ready:
        response.status_code = 503
        return {
            "ready": False,
            "reason": "Service initializing"
        }

    return {
        "ready": True,
        "timestamp": datetime.utcnow().isoformat()
    }


@router.get("/live", summary="Check liveness", response_model=LiveResponse, responses=INSPECTED)
async def liveness_check() -> dict[str, str]:
    """Kubernetes-style liveness probe: answers as long as the process runs."""
    return {"status": "alive"}

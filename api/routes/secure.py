"""
Secure Endpoint

Protected endpoint demonstrating WAF security capabilities.
Processes requests that pass through WAF inspection.
"""

from datetime import datetime
from typing import Any, Union

from fastapi import APIRouter, Query, Request
from pydantic import BaseModel, Field

from api.core.logic import get_service
from api.schemas import (
    INSPECTED,
    SandboxBlockedResponse,
    SandboxPassedResponse,
    SecureInfoResponse,
    example,
)
from api.utils.logger import get_logger

logger = get_logger(__name__)
router = APIRouter()


class SecurePayload(BaseModel):
    """Request payload for secure endpoint."""
    data: str = Field(..., min_length=1, max_length=1000)
    metadata: Union[dict[str, Any], None] = None

    model_config = example(data="This is legitimate data", metadata={"source": "docs"})


class SecureResponse(BaseModel):
    """Response model for secure endpoint."""
    success: bool
    processed_at: str
    message: str
    waf_verified: bool

    model_config = example(
        success=True,
        processed_at="2026-06-19T10:22:01.442193",
        message="Data processed successfully through WAF-protected endpoint",
        waf_verified=True
    )


@router.get("/secure/info", summary="Describe the protected endpoints", response_model=SecureInfoResponse, responses=INSPECTED)
async def secure_info(request: Request) -> dict[str, Any]:
    """Which methods the protected endpoints accept and what the firewall looks for."""
    waf_request_id = request.headers.get("x-waf-request-id", "unknown")

    return {
        "endpoint": "/api/secure",
        "description": "WAF-protected secure endpoint",
        "waf_enabled": True,
        "waf_request_id": waf_request_id,
        "methods": ["GET", "POST"],
        "protection": [
            "SQL Injection",
            "Cross-Site Scripting (XSS)",
            "Path Traversal",
            "Command Injection"
        ]
    }


@router.post(
    "/secure/process",
    summary="Send a JSON body through the firewall",
    response_model=SecureResponse,
    responses=INSPECTED,
)
async def process_secure_data(
    payload: SecurePayload,
    request: Request
) -> SecureResponse:
    """
    The body is inspected like any other part of a request. A 200 answer means
    that it matched no rule.
    """
    service = get_service()
    # If request reaches this endpoint, it passed WAF inspection
    # WAF would have blocked it with 403 if threat detected
    waf_protected = True

    logger.info(f"Processing secure request | WAF verified: {waf_protected}")

    # Process the data
    service.process_request({"data": payload.data})

    return SecureResponse(
        success=True,
        processed_at=datetime.utcnow().isoformat(),
        message="Data processed successfully through WAF-protected endpoint",
        waf_verified=waf_protected
    )


@router.get(
    "/secure/test",
    summary="Test a payload",
    response_model=SandboxPassedResponse,
    responses={**INSPECTED, 403: {
        "description": "The payload matched a rule. This is the only route that says which one.",
        "model": SandboxBlockedResponse,
    }},
)
async def test_waf_protection(
    request: Request,
    payload: Union[str, None] = Query(
        default=None,
        description="The text to inspect",
        openapi_examples={
            "clean": {"summary": "Clean text", "value": "Hello World"},
            "sqli": {"summary": "SQL injection", "value": "1 OR 1=1"},
            "xss": {"summary": "Cross-site scripting", "value": "<script>alert(1)</script>"},
        }
    )
) -> dict[str, Any]:
    """
    The endpoint behind the dashboard sandbox. Nothing is executed: the payload
    is only compared with the rules. It answers 200 if no rule matched and 403
    with the matching rules otherwise.
    """
    waf_request_id = request.headers.get("x-waf-request-id", "unknown")

    return {
        "status": "passed",
        "message": "Request passed WAF inspection",
        "waf_request_id": waf_request_id,
        "received_payload": payload[:50] if payload else None,
        "tip": "Try sending SQL injection or XSS payloads to test WAF blocking"
    }

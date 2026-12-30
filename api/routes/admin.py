"""
Admin API — protected by WAF_ADMIN_KEY header.
All endpoints require X-Admin-Key: <WAF_ADMIN_KEY> in request headers.
"""
import os
import secrets
from typing import Union

from fastapi import APIRouter, Depends, HTTPException, Path, Security
from fastapi.exceptions import RequestValidationError
from fastapi.security import APIKeyHeader
from pydantic import BaseModel, Field

from api.routes.health import get_engine
from api.schemas import (
    ADMIN,
    BlockedIPResponse,
    BlocklistResponse,
    EngineStats,
    RulesResponse,
    UnblockedIPResponse,
    example,
)
from api.waf.engine import WAFEngine

admin_key_header = APIKeyHeader(
    name="X-Admin-Key",
    scheme_name="AdminKey",
    description="The value of WAF_ADMIN_KEY on the server.",
    auto_error=False
)


def require_admin_key(x_admin_key: Union[str, None] = Security(admin_key_header)) -> str:
    if x_admin_key is None:
        # The same answer FastAPI gives for any other missing header
        raise RequestValidationError([
            {"type": "missing", "loc": ("header", "X-Admin-Key"), "msg": "Field required", "input": None}
        ])
    expected = os.getenv("WAF_ADMIN_KEY", "")
    if not expected:
        raise HTTPException(status_code=503, detail="Admin API not configured")
    if not secrets.compare_digest(x_admin_key.encode(), expected.encode()):
        raise HTTPException(status_code=401, detail="Invalid admin key")
    return x_admin_key


router = APIRouter(
    prefix="/api/admin",
    tags=["Admin"],
    dependencies=[Depends(require_admin_key)],
    responses=ADMIN
)


class BlockIPRequest(BaseModel):
    ip: str = Field(description="IPv4 or IPv6 address")
    reason: str = Field(default="", description="Repeated in the answer, not stored")

    model_config = example(ip="203.0.113.42", reason="Automated SQLi scanner")


# --- IP Blocklist ---

@router.post("/blocklist", summary="Block an IP address", response_model=BlockedIPResponse)
async def block_ip(body: BlockIPRequest, engine: WAFEngine = Depends(get_engine)):
    """
    Every inspected request from the address gets a 403 until it is unblocked.
    That includes admin requests, so do not block your own address.

    Private addresses such as 192.168.1.1 cannot be sent: rule OTH-004 blocks
    the request itself.
    """
    success = engine.block_ip(body.ip)
    if not success:
        raise HTTPException(status_code=422, detail="Invalid IP address")
    return {"blocked": body.ip, "reason": body.reason}

@router.delete("/blocklist/{ip}", summary="Unblock an IP address", response_model=UnblockedIPResponse)
async def unblock_ip(
    ip: str = Path(description="The address to unblock", examples=["203.0.113.42"]),
    engine: WAFEngine = Depends(get_engine)
):
    """Answers 200 even if the address was not blocked; check `was_present`."""
    success = engine.unblock_ip(ip)
    return {"unblocked": ip, "was_present": success}

@router.get("/blocklist", summary="List the blocked IP addresses", response_model=BlocklistResponse)
async def get_blocklist(engine: WAFEngine = Depends(get_engine)):
    """In Redis the list is shared and permanent. In memory it belongs to one process and is lost on restart."""
    if engine._use_redis():
        from api.core.redis_client import redis as _redis
        from api.waf.engine import BLOCKED_IPS_KEY
        # Decode bytes from redis sets to string
        members = _redis.smembers(BLOCKED_IPS_KEY) or []
        ips = [ip.decode("utf-8") if isinstance(ip, bytes) else ip for ip in members]
    else:
        ips = list(engine._local_blocked_ips)
    return {"blocked_ips": ips, "count": len(ips)}

# --- Stats ---

@router.get("/stats", summary="Get engine statistics", response_model=EngineStats)
async def get_stats(engine: WAFEngine = Depends(get_engine)):
    """The same statistics as in /api/health/detailed. Also useful to check that a key works."""
    return engine.get_stats()

# --- Rules ---

@router.get("/rules", summary="List the rules with their patterns", response_model=RulesResponse)
async def list_rules(engine: WAFEngine = Depends(get_engine)):
    """All active rules, including the regular expressions."""
    return {
        "rules": [
            {
                "id": rule.id,
                "name": rule.name,
                "pattern": rule.pattern.pattern,
                "threat_level": rule.threat_level.value,
                "description": rule.description
            }
            for rule in engine.rules.get_all_rules()
        ],
        "count": len(engine.rules.get_all_rules()),
    }

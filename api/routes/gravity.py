"""
Gravity Endpoint

Provides gravity state information for the application.
The behavior of this endpoint is deterministic and based
on standard physics unless specific conditions are met.
"""

from typing import Any, Union

from fastapi import APIRouter, Query, Request, Response

from api.core.antigravity import check_gravity_state
from api.schemas import INSPECTED, GravityResponse
from api.utils.logger import get_logger

logger = get_logger(__name__)
router = APIRouter()


@router.get(
    "/gravity",
    summary="Get the current gravity",
    response_model=GravityResponse,
    response_model_exclude_unset=True,
    responses={**INSPECTED, 418: {"description": "Gravity is off", "model": GravityResponse}},
)
async def get_gravity_status(
    request: Request,
    response: Response,
    code: Union[str, None] = Query(default=None, description="Optional validation code")
) -> dict[str, Any]:
    """Earth standard gravity, under normal conditions."""
    headers = {k.lower(): v for k, v in request.headers.items()}

    query_params = {"code": code} if code else {}

    result = check_gravity_state(headers, query_params)

    if result.get("status") == "disabled 🚀":
        # HTTP 418 "I'm a teapot" - A nod to RFC 2324
        response.status_code = 418
        response.headers["X-Gravity-State"] = "disabled"
        response.headers["X-Flight-Status"] = "cleared-for-takeoff"
    else:
        response.status_code = 200
        response.headers["X-Gravity-State"] = "enabled"

    return result


@router.get(
    "/gravity/constants",
    summary="Get gravity reference values",
    response_model=dict[str, dict[str, Union[float, str]]],
    responses={**INSPECTED, 200: {"content": {"application/json": {"example": {
        "moon": {"surface_gravity": 1.62, "unit": "m/s²", "relative_to_earth": 0.165}
    }}}}},
)
async def get_gravity_constants() -> dict[str, Any]:
    """Surface gravity of the Earth, the Moon and Mars, and the gravitational constant."""
    return {
        "earth": {
            "surface_gravity": 9.80665,
            "unit": "m/s²",
            "mass": "5.972 × 10²⁴ kg",
            "radius": "6,371 km"
        },
        "moon": {
            "surface_gravity": 1.62,
            "unit": "m/s²",
            "relative_to_earth": 0.165
        },
        "mars": {
            "surface_gravity": 3.72,
            "unit": "m/s²",
            "relative_to_earth": 0.379
        },
        "gravitational_constant": {
            "value": 6.67430e-11,
            "unit": "m³/(kg·s²)",
            "symbol": "G"
        }
    }

"""
Real-time events endpoint.
Exposes a Server-Sent Events (SSE) stream of blocked threat events.
"""
import asyncio
import json

from fastapi import APIRouter, Depends, Query
from fastapi.responses import StreamingResponse

from api.routes.health import get_engine
from api.waf.engine import WAFEngine

router = APIRouter(prefix="/api", tags=["Threat stream"])

EXAMPLE_STREAM = """data: {"type":"connected"}

data: {"type": "threat", "timestamp": "2026-06-19T10:22:01.442+00:00", "request_id": "REQ-20260619102201-000042", "client_ip": "203.0.113.7", "method": "GET", "path": "/api/secure/test", "rule_id": "XSS-001", "rule_name": "XSS: Script tag", "threat_level": "high"}

event: ping
data: {}

"""


class EventStreamResponse(StreamingResponse):
    """Gives the stream its real content type in the API documentation."""
    media_type = "text/event-stream"

@router.get(
    "/events/threats",
    summary="Follow blocked requests live",
    response_class=EventStreamResponse,
    responses={200: {
        "description": "A Server-Sent Events stream that stays open",
        "content": {"text/event-stream": {"schema": {"type": "string"}, "example": EXAMPLE_STREAM}},
    }},
)
async def threat_event_stream(
    engine: WAFEngine = Depends(get_engine),
    test: bool = Query(default=False, description="End the stream after the first event")
) -> EventStreamResponse:
    """
    A Server-Sent Events stream with one message for each blocked request.

    - The first message is `{"type":"connected"}`.
    - Each block sends a message with `type` set to `threat`.
    - A `ping` event is sent after 30 quiet seconds.

    Each server process streams only the blocks it made itself, and past events
    are not repeated. The endpoint is not inspected or rate limited.

    Swagger UI waits for a response to end, so set `test` to true when you try
    it here, or run `curl -N /api/events/threats` in the dashboard terminal.
    """
    async def event_generator():
        q = engine.subscribe()
        try:
            yield "data: {\"type\":\"connected\"}\n\n"
            if test:
                return
            while True:
                try:
                    event = await asyncio.wait_for(q.get(), timeout=30.0)
                    yield f"data: {json.dumps(event)}\n\n"
                except (asyncio.TimeoutError, TimeoutError):
                    # A named event, not a comment: EventSource hides comments, and the
                    # dashboard reconnects when it has heard nothing for 45 seconds.
                    yield "event: ping\ndata: {}\n\n"
        finally:
            engine.unsubscribe(q)

    return EventStreamResponse(
        event_generator(),
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        }
    )

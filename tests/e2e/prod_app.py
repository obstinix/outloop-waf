"""
The app with the response headers from vercel.json applied.

Vercel adds these headers in production, so a page that breaks under the
Content-Security-Policy still looks fine on a plain local server. Run this app
to see what visitors see:

    uvicorn tests.e2e.prod_app:app --port 8000
"""
import json
import re
from pathlib import Path

from api.index import app as waf_app

ROUTES = [
    (re.compile(route["src"]), route.get("headers", {}))
    for route in json.loads((Path(__file__).parents[2] / "vercel.json").read_text())["routes"]
]


def headers_for(path: str) -> dict:
    return next((headers for pattern, headers in ROUTES if pattern.fullmatch(path)), {})


async def app(scope, receive, send):
    if scope["type"] != "http":
        await waf_app(scope, receive, send)
        return

    extra = [(k.lower().encode(), v.encode()) for k, v in headers_for(scope["path"]).items()]
    names = {name for name, _ in extra}

    async def send_with_headers(message):
        if message["type"] == "http.response.start":
            kept = [(k, v) for k, v in message["headers"] if k.lower() not in names]
            message = {**message, "headers": kept + extra}
        await send(message)

    await waf_app(scope, receive, send_with_headers)

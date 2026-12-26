"""The operator's console. It listens on 127.0.0.1 only and every call needs the token printed at start."""

import asyncio
import hmac
import ipaddress
import json
import secrets
import time
from pathlib import Path

from aiohttp import web

from . import __version__, normalize
from .engine import CODED
from .proxy import Proxy
from .request import Request, fields

UI = Path(__file__).with_name("ui")
TYPES = {".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml", ".woff2": "font/woff2"}
HEADERS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def parse_http(text: str) -> Request:
    """A request typed by hand: request line, headers, empty line, body."""
    head, _, body = text.replace("\r\n", "\n").partition("\n\n")
    first, *lines = head.strip("\n").split("\n")
    parts = first.split(" ")
    if len(parts) == 1:
        parts = ["GET", *parts]
    target = " ".join(parts[1:-1] if parts[-1].startswith("HTTP/") else parts[1:])
    if not target.startswith("/"):
        raise ValueError("Start with a line such as: GET /search?q=shoes")
    headers = []
    for line in lines:
        name, colon, value = line.partition(":")
        if not colon or not name.strip():
            raise ValueError(f"This is not a header: {line[:60]}")
        headers.append((name.strip(), value.strip()))
    if not any(k.lower() == "user-agent" for k, _ in headers):
        headers.append(("User-Agent", "typed in the console"))
    return Request(parts[0], target.replace(" ", "%20"), headers, body.encode())


class Console:
    def __init__(self, proxy: Proxy, token: str = ""):
        self.proxy = proxy
        self.token = token or secrets.token_urlsafe(24)

    def app(self) -> web.Application:
        app = web.Application(middlewares=[self._guard], client_max_size=2 << 20)
        app.router.add_get("/api/state", self.state)
        app.router.add_get("/api/requests", self.requests)
        app.router.add_get("/api/live", self.live)
        app.router.add_get("/api/rules", self.rules)
        app.router.add_post("/api/try", self.try_request)
        app.router.add_post("/api/mode", self.set_mode)
        app.router.add_post("/api/bans", self.add_ban)
        app.router.add_delete("/api/bans/{ip}", self.remove_ban)
        app.router.add_get("/metrics", self.metrics)
        app.router.add_get("/{file:.*}", self.file)
        return app

    @web.middleware
    async def _guard(self, request: web.Request, handler) -> web.StreamResponse:
        # The Host check stops a website from reaching the console through a DNS name that points at 127.0.0.1.
        if request.host.rpartition(":")[0] not in ("127.0.0.1", "localhost"):
            return web.json_response({"error": "wrong host"}, status=403)
        if request.path.startswith("/api/") or request.path == "/metrics":
            given = request.headers.get("Authorization", "").removeprefix("Bearer ")
            if not hmac.compare_digest(given.encode(), self.token.encode()):
                return web.json_response({"error": "This needs the token that Outloop printed when it started."}, status=401)
        try:
            response = await handler(request)
        except web.HTTPException as error:
            response = web.json_response({"error": error.reason}, status=error.status)
        except (ValueError, KeyError, TypeError) as error:
            response = web.json_response({"error": str(error) or "bad request"}, status=400)
        if not response.prepared:
            response.headers.update(HEADERS)
        return response

    async def file(self, request: web.Request) -> web.Response:
        name = request.match_info["file"] or "index.html"
        path = UI / name
        if "/" in name or "\\" in name or path.suffix not in TYPES or not path.is_file():
            raise web.HTTPNotFound
        return web.Response(body=path.read_bytes(), content_type=TYPES[path.suffix], charset="utf-8" if path.suffix != ".woff2" else None)

    async def state(self, _: web.Request) -> web.Response:
        p, c, now = self.proxy, self.proxy.config, time.time()
        p.bans = {ip: until for ip, until in p.bans.items() if until > now}
        return web.json_response(
            {
                **p.journal.summary(),
                "version": __version__,
                "mode": p.mode,
                "upstream": c.upstream,
                "listen": f"{c.host}:{c.port}",
                "threshold": c.threshold,
                "level": c.level,
                "on_error": c.on_error,
                "on_oversized": c.on_oversized,
                "body_bytes": c.body_bytes,
                "inspect_seconds": c.inspect_seconds,
                "upstream_seconds": c.upstream_seconds,
                "per_second": c.per_second,
                "burst": c.burst,
                "log_file": c.log_file,
                "deny": [str(n) for n in c.deny],
                "trusted_proxies": [str(n) for n in c.trusted_proxies],
                "exclusions": [vars(e) for e in c.exclusions],
                "bans": [{"ip": ip, "until": until} for ip, until in sorted(p.bans.items())],
            }
        )

    async def requests(self, _: web.Request) -> web.Response:
        return web.json_response(list(self.proxy.journal.recent))

    async def live(self, request: web.Request) -> web.StreamResponse:
        """One JSON object per line, for as long as the console is open."""
        response = web.StreamResponse(headers={"Content-Type": "application/x-ndjson", **HEADERS})
        await response.prepare(request)
        queue = self.proxy.journal.listen()
        try:
            while True:
                try:
                    data = json.dumps(await asyncio.wait_for(queue.get(), 10))
                except TimeoutError:
                    data = ""
                await response.write(data.encode() + b"\n")
        except (ConnectionResetError, asyncio.CancelledError):
            pass
        finally:
            self.proxy.journal.leave(queue)
        return response

    async def rules(self, _: web.Request) -> web.Response:
        engine = self.proxy.engine
        listed = [{**{k: v for k, v in vars(r).items() if k != "places"}, "in": sorted(r.places), "active": r.level <= engine.level} for r in engine.all_rules]
        listed += [{**c, "pattern": "", "view": "", "level": 1, "active": True} for c in CODED]
        return web.json_response(sorted(listed, key=lambda r: (r["group"], r["id"])))

    async def try_request(self, request: web.Request) -> web.Response:
        parsed = parse_http((await request.json())["request"])
        start = time.perf_counter()
        verdict = self.proxy.engine.inspect(parsed)
        elapsed = (time.perf_counter() - start) * 1000
        read = [
            {"place": f.place, "name": f.name, "value": f.value[:500], "decoded": normalize.decode(f.value)[:500]} for f in fields(parsed) if f.place != "name"
        ][:100]
        return web.json_response(
            {
                "score": verdict.score,
                "threshold": self.proxy.config.threshold,
                "blocked": verdict.score >= self.proxy.config.threshold,
                "hits": [vars(h) for h in verdict.hits],
                "fields": read,
                "ms": round(elapsed, 3),
            }
        )

    async def set_mode(self, request: web.Request) -> web.Response:
        mode = (await request.json())["mode"]
        if mode not in ("block", "monitor"):
            raise ValueError("mode must be block or monitor")
        self.proxy.mode = mode
        return web.json_response({"mode": mode})

    async def add_ban(self, request: web.Request) -> web.Response:
        data = await request.json()
        ip, minutes = str(ipaddress.ip_address(data["ip"])), float(data["minutes"])
        if not 1 <= minutes <= 60 * 24 * 7:
            raise ValueError("choose between 1 minute and 7 days")
        self.proxy.bans[ip] = time.time() + minutes * 60
        return web.json_response({"ip": ip})

    async def remove_ban(self, request: web.Request) -> web.Response:
        if self.proxy.bans.pop(request.match_info["ip"], None) is None:
            raise web.HTTPNotFound(reason="This address is not blocked.")
        return web.json_response({})

    async def metrics(self, _: web.Request) -> web.Response:
        return web.Response(text=self.proxy.journal.prometheus())


async def serve(console: Console, port: int) -> web.AppRunner:
    runner = web.AppRunner(console.app(), access_log=None, shutdown_timeout=1)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", port).start()
    return runner

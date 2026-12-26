"""The reverse proxy: checks a request, then passes it to the application or answers it itself."""

import asyncio
import ipaddress
import logging
import secrets
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import aiohttp
from aiohttp import web
from multidict import CIMultiDict
from yarl import URL

from .config import Config
from .engine import Engine, Verdict, load_rules
from .journal import Entry, Journal, redact
from .limiter import Limiter
from .request import Request

log = logging.getLogger("outloop")

HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "expect",
}
FORWARDED = {"x-forwarded-for", "x-forwarded-proto", "x-forwarded-host", "x-real-ip", "forwarded"}
METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
SMALL = 32 * 1024  # Below this, inspecting is quicker than handing the work to a thread.


class Refused(Exception):
    """Outloop answers this request itself."""

    def __init__(self, status: int, outcome: str, reason: str, headers: dict[str, str] | None = None):
        super().__init__(reason)
        self.status = status
        self.outcome = outcome
        self.reason = reason
        self.headers = headers or {}


class Proxy:
    def __init__(self, config: Config, engine: Engine | None = None, journal: Journal | None = None):
        self.config = config
        self.engine = engine or Engine(load_rules(Path(config.rules_file)) if config.rules_file else None, config.level, config.exclusions)
        self.journal = journal or Journal(config.log_file)
        self.limiter = Limiter(config.per_second, config.burst)
        self.mode = config.mode
        self.bans: dict[str, float] = {}
        self._threads = ThreadPoolExecutor(4, "inspect")
        self._session: aiohttp.ClientSession | None = None

    async def start(self) -> None:
        self._session = aiohttp.ClientSession(
            auto_decompress=False,
            cookie_jar=aiohttp.DummyCookieJar(),
            connector=aiohttp.TCPConnector(limit=200),
            timeout=aiohttp.ClientTimeout(total=None, connect=self.config.upstream_seconds, sock_read=self.config.upstream_seconds),
            skip_auto_headers=("User-Agent", "Accept", "Accept-Encoding", "Content-Type"),
        )

    async def close(self) -> None:
        if self._session:
            await self._session.close()
        self._threads.shutdown(wait=False, cancel_futures=True)

    def client_of(self, request: web.BaseRequest) -> str:
        """The address to hold responsible: the last hop that is not one of our own proxies."""
        peer = request.remote or ""
        hops = [h.strip() for value in request.headers.getall("X-Forwarded-For", []) for h in value.split(",")]
        while hops and self._inside(peer, self.config.trusted_proxies):
            try:
                peer = str(ipaddress.ip_address(hops.pop()))
            except ValueError:
                break
        return peer

    @staticmethod
    def _inside(address: str, networks: list) -> bool:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return False
        return any(ip in network for network in networks)

    async def handle(self, raw: web.BaseRequest) -> web.StreamResponse:
        start = time.perf_counter()
        client = self.client_of(raw)
        entry = Entry(secrets.token_hex(8), time.time(), client, raw.method, redact(raw.raw_path), "passed", 0, agent=raw.headers.get("User-Agent", "")[:200])
        response: web.StreamResponse
        try:
            response = await self._answer(raw, client, entry)
        except Refused as refusal:
            entry.outcome, entry.reason = refusal.outcome, refusal.reason
            response = self._page(raw, entry.id, refusal)
        except (ConnectionResetError, asyncio.CancelledError):
            if entry.outcome != "failed":
                entry.outcome, entry.reason = "failed", "the visitor closed the connection"
            self._record(entry, start, entry.status or 499)
            raise
        self._record(entry, start, response.status)
        return response

    def _record(self, entry: Entry, start: float, status: int) -> None:
        entry.status = status
        entry.total_ms = round((time.perf_counter() - start) * 1000, 2)
        self.journal.add(entry)

    async def _answer(self, raw: web.BaseRequest, client: str, entry: Entry) -> web.StreamResponse:
        self._screen(raw, client)
        body, rest = await self._read(raw)
        target = raw.raw_path
        request = Request(raw.method, target, [(k.decode("latin-1"), _text(v)) for k, v in raw.raw_headers], body, client)
        if rest:
            entry.outcome, entry.reason = "flagged", "body over the limit, passed without inspection"
        else:
            await self._inspect(request, entry)
        return await self._forward(raw, target, client, body, rest, entry)

    def _screen(self, raw: web.BaseRequest, client: str) -> None:
        """Everything that can be decided before reading the body."""
        if self._inside(client, self.config.deny) or self.bans.get(client, 0) > time.time():
            raise Refused(403, "denied", "address is on the deny list")
        if not self.limiter.allow(client):
            raise Refused(429, "limited", "too many requests", {"Retry-After": str(self.limiter.wait())})
        if raw.method not in METHODS:
            raise Refused(405, "refused", f"method {raw.method[:20]} is not allowed", {"Allow": ", ".join(sorted(METHODS))})
        if len(raw.headers.getall("Host", [])) != 1:
            raise Refused(400, "refused", "needs exactly one Host header")
        if not raw.raw_path.startswith("/") or "#" in raw.raw_path or not raw.raw_path.isascii():
            raise Refused(400, "refused", "the request target must be a path")
        if raw.headers.get("Upgrade"):
            raise Refused(501, "refused", "protocol upgrades such as WebSocket are not supported")
        if raw.headers.get("Content-Encoding", "identity").lower() != "identity":
            raise Refused(415, "refused", "compressed request bodies cannot be inspected")

    async def _read(self, raw: web.BaseRequest) -> tuple[bytes, bool]:
        """The body, and whether more of it is still to come."""
        limit = self.config.body_bytes
        if (raw.content_length or 0) > limit and self.config.on_oversized == "block":
            raise Refused(413, "refused", f"body is larger than {limit} bytes")
        if raw.headers.get("Expect", "").lower() == "100-continue" and raw.transport:
            raw.transport.write(b"HTTP/1.1 100 Continue\r\n\r\n")
        body = bytearray()
        try:
            async with asyncio.timeout(self.config.upstream_seconds):
                async for chunk in raw.content.iter_chunked(64 * 1024):
                    body += chunk
                    if len(body) > limit:
                        if self.config.on_oversized == "block":
                            raise Refused(413, "refused", f"body is larger than {limit} bytes")
                        return bytes(body), True
        except TimeoutError:
            raise Refused(408, "refused", "the body took too long to arrive") from None
        except (aiohttp.ClientPayloadError, web.HTTPException, ValueError):
            raise Refused(400, "refused", "the body is not valid HTTP") from None
        return bytes(body), False

    async def _inspect(self, request: Request, entry: Entry) -> None:
        start = time.perf_counter()
        try:
            if len(request.body) + len(request.target) < SMALL:
                verdict = self.engine.inspect(request)
            else:
                work = asyncio.get_running_loop().run_in_executor(self._threads, self.engine.inspect, request)
                verdict = await asyncio.wait_for(work, self.config.inspect_seconds)
        except Exception as error:
            reason = "inspection took too long" if isinstance(error, TimeoutError) else "inspection failed"
            log.error("%s for %s", reason, entry.id, exc_info=not isinstance(error, TimeoutError))
            entry.inspect_ms = round((time.perf_counter() - start) * 1000, 3)
            if self.config.on_error == "block" and self.mode == "block":
                raise Refused(503, "refused", reason) from None
            entry.outcome, entry.reason = "flagged", reason + ", passed without a verdict"
            return
        entry.inspect_ms = round((time.perf_counter() - start) * 1000, 3)
        self._judge(verdict, entry)

    def _judge(self, verdict: Verdict, entry: Entry) -> None:
        entry.score, entry.hits = verdict.score, verdict.hits
        if verdict.score >= self.config.threshold:
            if self.mode == "block":
                raise Refused(403, "blocked", "matched the rules")
            entry.outcome, entry.reason = "flagged", "would have been blocked"

    async def _forward(self, raw: web.BaseRequest, target: str, client: str, body: bytes, rest: bool, entry: Entry) -> web.StreamResponse:
        assert self._session is not None
        named = {n.strip().lower() for n in raw.headers.get("Connection", "").split(",")}
        headers = CIMultiDict((k, v) for k, v in raw.headers.items() if k.lower() not in HOP_BY_HOP | FORWARDED | named | {"content-length"})
        headers["X-Forwarded-For"] = client
        headers["X-Forwarded-Proto"] = "https" if raw.secure else "http"
        headers["X-Forwarded-Host"] = raw.headers["Host"]
        headers["X-Request-Id"] = entry.id

        async def stream():
            yield body
            async for chunk in raw.content.iter_chunked(64 * 1024):
                yield chunk

        try:
            upstream = await self._session.request(
                raw.method,
                URL(self.config.upstream + target, encoded=True),
                headers=headers,
                data=stream() if rest else body or None,
                allow_redirects=False,
            )
        except TimeoutError:
            raise Refused(504, "failed", "the application did not answer in time") from None
        except aiohttp.ClientError as error:
            log.error("cannot reach %s: %s", self.config.upstream, error)
            raise Refused(502, "failed", "the application cannot be reached") from None
        async with upstream:
            response = web.StreamResponse(status=upstream.status, reason=upstream.reason)
            for key, value in upstream.headers.items():
                if key.lower() not in HOP_BY_HOP:
                    response.headers.add(key, value)
            response.headers.setdefault("Server", "outloop")
            response.headers["X-Request-Id"] = entry.id
            await response.prepare(raw)
            entry.status = upstream.status
            try:
                async for chunk in upstream.content.iter_chunked(64 * 1024):
                    await response.write(chunk)
            except (TimeoutError, aiohttp.ClientError):
                # The status line is gone already, so the only honest signal is a broken connection.
                entry.outcome, entry.reason = "failed", "the application stopped in the middle of its answer"
                if raw.transport:
                    raw.transport.close()
                raise ConnectionResetError from None
            await response.write_eof()
            return response

    def _page(self, raw: web.BaseRequest, request_id: str, refusal: Refused) -> web.Response:
        # Says who refused and how to report it, never which rule, because that would help an attacker.
        title = {403: "This request was refused", 429: "Too many requests", 502: "The site is not answering", 504: "The site is not answering"}.get(
            refusal.status, "This request cannot be handled"
        )
        headers = {"X-Request-Id": request_id, "Server": "outloop", "Cache-Control": "no-store", **refusal.headers}
        if "application/json" in raw.headers.get("Accept", ""):
            response: web.Response = web.json_response({"error": title, "request": request_id}, status=refusal.status, headers=headers)
        else:
            page = f'<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>{title}</title><body style="font:16px/1.5 system-ui;max-width:32rem;margin:15vh auto;padding:0 1rem"><h1 style="font-size:1.5rem">{title}</h1><p>If you think this is a mistake, tell the site’s owner this number: <code>{request_id}</code></p></body></html>'
            response = web.Response(text=page, content_type="text/html", status=refusal.status, headers=headers)
        if refusal.status in (400, 408, 413, 415):
            response.force_close()  # Part of the body may still be on its way.
        return response


def _text(value: bytes) -> str:
    try:
        return value.decode("utf-8")
    except UnicodeDecodeError:
        return value.decode("latin-1")


async def serve(proxy: Proxy) -> web.ServerRunner:
    await proxy.start()
    runner = web.ServerRunner(web.Server(proxy.handle, access_log=None))
    await runner.setup()
    await web.TCPSite(runner, proxy.config.host, proxy.config.port).start()
    return runner

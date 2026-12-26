"""Takes a request apart into the fields an application would read."""

import json
from collections.abc import Iterator
from dataclasses import dataclass, field

import re2

from .normalize import percent_decode

MAX_FIELDS = 20_000
MAX_DEPTH = 32


def _clean(text: str) -> str:
    """JSON can escape half of a surrogate pair, which no encoder accepts."""
    return text if text.isascii() else text.encode("utf-8", "replace").decode("utf-8")


@dataclass(frozen=True)
class Field:
    """`place` is where it came from: path, query, body, cookie, header, filename or name."""

    place: str
    name: str
    value: str

    def __post_init__(self):
        for part in ("name", "value"):
            text = getattr(self, part)
            if not text.isascii():
                object.__setattr__(self, part, _clean(text))


@dataclass
class Request:
    method: str
    target: str  # path and query exactly as received
    headers: list[tuple[str, str]]
    body: bytes = b""
    client: str = ""
    problems: list[str] = field(default_factory=list)

    def __post_init__(self):
        self.target = _clean(self.target)
        self.headers = [(_clean(k), _clean(v)) for k, v in self.headers]

    @property
    def path(self) -> str:
        return self.target.partition("?")[0]

    def header(self, name: str) -> str:
        return next((v for k, v in self.headers if k.lower() == name), "")


_FORM = re2.compile(r"^[\w.\[\]%$-]{1,80}=[^&\n]*(?:&[^&\n]*)*\s*$")


class Malformed(ValueError):
    """The body does not match its own content type."""


def _pairs(text: str, place: str, separator: str = "&", plus: bool = True) -> Iterator[Field]:
    for part in text.split(separator):
        if not part:
            continue
        name, _, value = part.partition("=")
        name = percent_decode(name, plus).strip()
        yield Field(place, name, percent_decode(value, plus))
        if name:
            yield Field("name", name, name)


class _Object(list):
    """Keeps every pair, because applications disagree about which duplicate key wins."""


def _json(value, name: str = "", depth: int = 0) -> Iterator[Field]:
    if depth > MAX_DEPTH:
        raise Malformed("JSON is nested too deeply")
    if isinstance(value, _Object):
        for key, item in value:
            yield Field("name", name, key)
            yield from _json(item, f"{name}.{key}".strip("."), depth + 1)
    elif isinstance(value, list):
        for item in value:
            yield from _json(item, name, depth + 1)
    elif value is not None and not isinstance(value, bool):
        yield Field("body", name, str(value))


def _parameters(header: str) -> dict[str, str]:
    """name="value"; pairs of a header. Quoted values may contain semicolons."""
    out, i = {}, header.find(";")
    while 0 <= i < len(header):
        name, eq, rest = header[i + 1 :].partition("=")
        if not eq:
            break
        start = len(header) - len(rest)
        if rest.lstrip().startswith('"'):
            start = header.index('"', start) + 1
            end = start
            while end < len(header) and header[end] != '"':
                end += 2 if header[end] == "\\" else 1
            value, i = header[start:end], header.find(";", end)
        else:
            end = header.find(";", start)
            value, i = header[start : end if end >= 0 else None].strip(), end
        out[name.strip().lower()] = value
    return out


def _multipart(body: bytes, content_type: str) -> Iterator[Field]:
    boundary = _parameters(content_type).get("boundary", "")
    if not boundary or len(boundary) > 200:
        raise Malformed("multipart body without a usable boundary")
    parts = body.split(b"--" + boundary.encode("latin-1", "replace"))
    if len(parts) < 3 or not parts[-1].startswith(b"--"):
        raise Malformed("multipart body does not end with its boundary")
    for part in parts[1:-1]:
        head, gap, content = part.partition(b"\r\n\r\n")
        if not gap:
            raise Malformed("multipart section without headers")
        lines = head.decode("utf-8", "replace").strip().split("\r\n")
        headers = {k.strip().lower(): v.strip() for k, _, v in (line.partition(":") for line in lines)}
        info = _parameters(headers.get("content-disposition", ""))
        name = info.get("name", "")
        yield Field("name", name, name)
        filename = info.get("filename") or info.get("filename*")
        if filename is not None:
            yield Field("filename", name, percent_decode(filename))
        kind = headers.get("content-type", "text/plain")
        if filename is None or kind.startswith("text/") or "xml" in kind:
            yield Field("body", name, content.removesuffix(b"\r\n").decode("utf-8", "replace"))


def _body(request: Request) -> Iterator[Field]:
    kind = request.header("content-type").lower()
    essence = kind.partition(";")[0].strip()
    text = None
    if essence == "application/json" or essence.endswith("+json"):
        try:
            yield from _json(json.loads(request.body, object_pairs_hook=_Object))
            return
        except (ValueError, RecursionError) as error:
            request.problems.append(str(error) if isinstance(error, Malformed) else "body is not valid JSON")
    elif essence == "multipart/form-data":
        try:
            yield from list(_multipart(request.body, request.header("content-type")))
            return
        except Malformed as error:
            request.problems.append(str(error))
    elif essence == "application/x-www-form-urlencoded":
        yield from _pairs(request.body.decode("utf-8", "replace"), "body")
        return
    text = request.body.decode("utf-8", "replace")
    if essence.startswith(("image/", "audio/", "video/", "font/")) or "\x00" in text[:1000]:
        return
    # Beacons send JSON and forms as text/plain, and some applications guess. Read those as what they are.
    start = text.lstrip()[:1]
    if start in ("{", "[") and not request.problems:
        try:
            yield from _json(json.loads(text, object_pairs_hook=_Object))
            return
        except (ValueError, RecursionError):
            pass
    if _FORM.match(text):
        yield from _pairs(text, "body")
    else:
        yield Field("body", "", text)


SKIP_HEADERS = {
    "host",
    "content-length",
    "content-type",
    "connection",
    "accept-encoding",
    "authorization",
    "cookie",
    "date",
    "if-none-match",
    "if-modified-since",
    "sec-websocket-key",
    "upgrade-insecure-requests",
}


def fields(request: Request) -> Iterator[Field]:
    path, _, query = request.target.partition("?")
    yield Field("path", "", percent_decode(path))
    yield from _pairs(query, "query")
    for name, value in request.headers:
        lower = name.lower()
        if lower == "cookie":
            yield from _pairs(value.replace("; ", ";"), "cookie", ";", plus=False)
        elif lower not in SKIP_HEADERS and not lower.startswith(("sec-fetch", "sec-ch")):
            yield Field("header", lower, value)
    if request.body:
        yield from _body(request)

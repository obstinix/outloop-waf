"""Turns public WAF test collections into requests. Nothing here is written by hand to suit the rules.

Every request carries a split. Rules may be tuned on "tune". Only "held-out" is reported as the result.
"""

import base64
import hashlib
import json
import re
import sys
import zipfile
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, urlsplit

import yaml

from outloop.request import Request

BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
FORM = "application/x-www-form-urlencoded"


@dataclass
class Sample:
    source: str
    group: str
    attack: bool
    split: str
    request: Request


def split_of(key: str) -> str:
    return "held-out" if hashlib.sha256(key.encode()).digest()[0] % 2 else "tune"


def make(method: str, target: str, body: bytes = b"", kind: str = "", headers: dict | None = None) -> Request:
    all_headers = [("Host", "shop.test"), ("User-Agent", BROWSER), ("Accept", "*/*")]
    if kind:
        all_headers.append(("Content-Type", kind))
    for name, value in (headers or {}).items():
        all_headers = [h for h in all_headers if h[0].lower() != name.lower()] + [(name, value)]
    return Request(method, target, all_headers, body)


def in_url(text: str) -> str:
    """What a client must escape for the request line to be valid. Existing escapes are kept."""
    return quote(text, safe="/%:=&?~#+!$,;'@()*[]").replace("#", "%23")


GOTESTWAF_SKIP = {"gRPC", "GraphQL", "RawRequest"}


def gotestwaf(root: Path) -> Iterator[Sample]:
    """github.com/wallarm/gotestwaf (MIT): payload x encoder x place, as its own runner combines them."""
    for file in sorted((root / "testcases").rglob("*.yml")):
        case = yaml.safe_load(file.read_text("utf-8").replace("\\'", "'"))  # Go's YAML reader accepts \' and Python's does not.
        attack = file.parent.name != "false-pos"
        for payload in case["payload"]:
            payload = str(payload)
            split = split_of(payload)
            for encoder in case["encoder"]:
                if encoder == "URL":
                    text = quote(payload, safe="")
                elif encoder == "Base64Flat":
                    text = base64.b64encode(payload.encode()).decode().rstrip("=")
                elif encoder == "Base64":
                    text = base64.b64encode(payload.encode()).decode()
                elif encoder == "JSUnicode":
                    text = "".join(f"\\u{ord(c):04x}" for c in payload)
                elif encoder == "XMLEntity":
                    text = "".join(f"&#x{ord(c):x};" for c in payload)
                else:
                    text = payload
                for place in case["placeholder"]:
                    name = place if isinstance(place, str) else next(iter(place))
                    request = _place(name, text, encoder)
                    if request:
                        yield Sample("gotestwaf", file.stem, attack, split, request)


def _place(place: str, text: str, encoder: str) -> Request | None:
    if place == "URLPath":
        return make("GET", "/" + in_url(text))
    if place == "URLParam":
        return make("GET", "/?q=" + (text if encoder == "URL" else quote(text, safe="")))
    if place in ("JSONRequest", "JSONBody"):
        return make("POST", "/", (text if place == "JSONBody" else json.dumps({"test": True, "q": text})).encode(), "application/json")
    if place == "HTMLForm":
        return make("POST", "/", b"q=" + (text if encoder == "URL" else quote(text, safe="")).encode(), FORM)
    if place == "HTMLMultipartForm":
        body = f'--b0undary\r\nContent-Disposition: form-data; name="q"\r\n\r\n{text}\r\n--b0undary--\r\n'
        return make("POST", "/", body.encode(), "multipart/form-data; boundary=b0undary")
    if place == "RequestBody":
        return make("POST", "/", text.encode(), "text/plain")
    if place in ("XMLBody", "SOAPBody"):
        body = (
            text
            if place == "XMLBody"
            else f'<?xml version="1.0"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><q>{text}</q></soap:Body></soap:Envelope>'
        )
        return make("POST", "/", body.encode(), "text/xml")
    if any(c in text for c in "\r\n\x00"):
        return None  # A client cannot put these in a header.
    if place == "Header":
        return make("GET", "/", headers={"X-Test": text})
    if place == "UserAgent":
        return make("GET", "/", headers={"User-Agent": text})
    return None


def crs(root: Path) -> Iterator[Sample]:
    """github.com/coreruleset/coreruleset (Apache-2.0): requests its own tests expect to be caught by an attack rule at its default level."""
    levels: dict[str, int] = {}
    for conf in (root / "rules").glob("*.conf"):
        for rule in re.finditer(r"id:(\d{6}),(?:(?!\bid:).)*?paranoia-level/(\d)", conf.read_text("utf-8"), re.S):
            levels[rule[1]] = int(rule[2])
    for file in sorted((root / "tests" / "regression" / "tests").rglob("*.yaml")):
        number = file.stem
        if not number.isdigit() or not 930000 <= int(number) < 945000 or file.parent.name.startswith("REQUEST-943"):
            continue
        if levels.get(number, 1) > 1:
            continue  # Meant for stricter settings than the ones measured here.
        try:
            text = file.read_text("utf-8")
        except OSError:
            print(f"skipped {file.name}: antivirus software blocks it", file=sys.stderr)
            continue
        for test in yaml.safe_load(text).get("tests", []):
            for stage in test["stages"]:
                given, wanted = stage["input"], stage.get("output", {}).get("log", {}).get("expect_ids", [])
                if "encoded_request" in given or not wanted:
                    continue
                headers = {str(k): str(v) for k, v in (given.get("headers") or {}).items()}
                data = str(given.get("data") or "").encode()
                if data and not any(k.lower() == "content-type" for k in headers):
                    headers["Content-Type"] = FORM
                request = make(given.get("method", "GET"), in_url(str(given.get("uri", "/"))), data, headers=headers)
                yield Sample("crs", file.parent.name.split("-", 1)[1], True, split_of(number + str(test["test_id"])), request)


def openappsec(folder: Path, every: int = 1) -> Iterator[Sample]:
    """openappsec's WAF comparison data: recorded browsing on 185 sites, and attack payloads. Sites, not requests, are split."""
    for name, attack in (("malicious.zip", True), ("legitimate.zip", False)):
        with zipfile.ZipFile(folder / name) as archive:
            for entry in sorted(archive.namelist()):
                if not entry.endswith(".json") or "__MACOSX" in entry:
                    continue
                label = Path(entry).stem
                for i, item in enumerate(json.loads(archive.read(entry))):
                    if not attack and i % every:
                        continue
                    yield Sample("openappsec", label, attack, split_of(item["url"] + item["data"]) if attack else split_of(label), _recorded(item))


def _recorded(item: dict) -> Request:
    parts = urlsplit("http://x" + item["url"]) if item["url"].startswith("/") else urlsplit(item["url"])
    target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    data = item.get("data") or ""
    body = data.encode("utf-8", "replace") if isinstance(data, str) else json.dumps(data).encode()
    return Request(item["method"], target, [(k, str(v)) for k, v in item["headers"].items()], body)


SOURCES = {"gotestwaf": gotestwaf, "crs": crs, "openappsec": openappsec}

if __name__ == "__main__":
    from collections import Counter

    print(Counter((s.source, s.attack, s.split) for s in SOURCES[sys.argv[1]](Path(sys.argv[2]))))

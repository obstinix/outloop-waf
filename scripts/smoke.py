#!/usr/bin/env python3
"""
Check a deployed copy of OUTLOOP WAF: home page, assets, docs, health and one
blocked attack. Exits with 1 if a check fails. Needs only Python.
"""
import argparse
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable

ASSET = re.compile(r'(?:src|href|content)="(/static/[^"]+)"')


class Site:
    def __init__(self, base: str) -> None:
        self.base = base

    def get(self, path: str) -> tuple[int, dict[str, str], str]:
        request = urllib.request.Request(self.base + path, headers={"User-Agent": "outloop-smoke-test"})  # noqa: S310
        try:
            with urllib.request.urlopen(request, timeout=20) as response:  # noqa: S310 - scheme checked in main()
                status, headers, body = response.status, response.headers, response.read()
        except urllib.error.HTTPError as error:
            status, headers, body = error.code, error.headers, error.read()
        return status, {name.lower(): value for name, value in headers.items()}, body.decode("utf-8", "replace")

    def page(self, path: str) -> str:
        status, _, body = self.get(path)
        expect(status == 200, f"{path} answered {status}")
        return body


def expect(condition: bool, problem: str) -> None:
    if not condition:
        raise AssertionError(problem)


def home_page(site: Site) -> str:
    status, headers, body = site.get("/")
    expect(status == 200, f"/ answered {status}")
    expect("OUTLOOP WAF" in body, "the page does not mention OUTLOOP WAF")
    policy = headers.get("content-security-policy", "")
    if policy:
        expect("script-src 'self'" in policy, "unexpected Content-Security-Policy")
    return "with security headers" if policy else "without security headers (they come from vercel.json)"


def assets(site: Site) -> str:
    links = set()
    for page in ("/", "/api/docs", "/api/redoc"):
        links.update(ASSET.findall(site.page(page)))
    expect(bool(links), "no assets found")
    for link in sorted(links):
        expect("?v=" in link, f"{link} has no version")
        status, _, body = site.get(link)
        expect(status == 200 and bool(body), f"{link} answered {status}")
    return f"{len(links)} files"


def docs(site: Site) -> str:
    for page, mark in (("/api/docs", "swagger-ui-bundle.js"), ("/api/redoc", "redoc.standalone.js")):
        expect(mark in site.page(page), f"{page} does not load {mark}")
    schema = json.loads(site.page("/api/openapi.json"))
    return f"{len(schema['paths'])} paths"


def health(site: Site) -> str:
    data = json.loads(site.page("/api/health"))
    expect(data["status"] == "healthy", f"status is {data['status']}")
    return f"version {data['version']}"


def attack(site: Site) -> str:
    status, _, body = site.get("/api/secure/test?" + urllib.parse.urlencode({"payload": "1 OR 1=1"}))
    expect(status == 403, f"the attack was answered with {status}, not 403")
    return "blocked by " + ", ".join(violation["rule_id"] for violation in json.loads(body)["violations"])


CHECKS: dict[str, Callable[[Site], str]] = {
    "home page": home_page, "assets": assets, "docs": docs, "health": health, "attack": attack,
}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("url", nargs="?", default="http://localhost:8000", help="address of the app (default: %(default)s)")
    base = parser.parse_args().url.rstrip("/")
    if not base.startswith(("http://", "https://")):
        parser.error("the address must start with http:// or https://")

    print(f"Checking {base}")
    failed = 0
    for name, check in CHECKS.items():
        try:
            print(f"  ok    {name}: {check(Site(base))}")
        except (AssertionError, KeyError, ValueError, OSError) as error:
            failed += 1
            print(f"  FAIL  {name}: {error}")
    print(f"{failed} of {len(CHECKS)} checks failed" if failed else "All checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

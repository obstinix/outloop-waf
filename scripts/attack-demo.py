#!/usr/bin/env python3
"""
Send the sandbox payloads to a running copy of OUTLOOP WAF and show the verdicts.

Exits with 1 if a payload gets another answer than expected. Needs only Python.
Use it on your own deployment.
"""
import argparse
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

PAYLOADS = Path(__file__).resolve().parents[1] / "api" / "static" / "payloads.json"
PAUSE = 0.25  # 4 requests a second. The limits are 20 a second and 300 a minute.


def inspect(base: str, payload: str) -> tuple[int, dict]:
    """Return the status and the JSON body for one payload."""
    query = urllib.parse.urlencode({"payload": payload})
    request = urllib.request.Request(  # noqa: S310 - the scheme is checked in main()
        f"{base}/api/secure/test?{query}", headers={"User-Agent": "outloop-attack-demo"}
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as response:  # noqa: S310
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        try:
            return error.code, json.load(error)
        except ValueError:
            return error.code, {}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("url", nargs="?", default="http://localhost:8000", help="address of the app (default: %(default)s)")
    base = parser.parse_args().url.rstrip("/")
    if not base.startswith(("http://", "https://")):
        parser.error("the address must start with http:// or https://")

    payloads = json.loads(PAYLOADS.read_text(encoding="utf-8"))
    width = max(len(item["label"]) for item in payloads)
    print(f"{'PAYLOAD':<{width}}  {'EXPECTED':<8}  {'ANSWER':<12}  RULES")
    wrong = 0
    for item in payloads:
        try:
            status, body = inspect(base, item["payload"])
        except (urllib.error.URLError, OSError) as error:
            print(f"error: could not reach {base}: {error}", file=sys.stderr)
            return 1
        verdict = {200: "allowed", 403: "blocked"}.get(status, "error")
        rules = " ".join(violation["rule_id"] for violation in body.get("violations") or [])
        mark = "" if verdict == item["expect"] else "  <- unexpected"
        wrong += bool(mark)
        print(f"{item['label']:<{width}}  {item['expect']:<8}  {verdict:<7} {status:<4}  {rules}{mark}")
        time.sleep(PAUSE)

    print(f"\n{len(payloads) - wrong} of {len(payloads)} as expected")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())

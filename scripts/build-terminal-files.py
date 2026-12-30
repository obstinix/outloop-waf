#!/usr/bin/env python3
"""
Collect the files that the browser terminal starts with.

Writes api/static/terminal-files.json from api/terminal_files/, the sandbox
payloads, the rule list and this scripts folder. Run it after changing any of
them; tests/test_terminal_files.py fails when the file is out of date.
"""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "api" / "static" / "terminal-files.json"
SCRIPT_TYPES = {".sh", ".ps1", ".py"}


def rules_conf() -> str:
    """Summarise the rules without their patterns, which need the admin key."""
    sys.path.insert(0, str(ROOT))
    from api.waf.rate_limiter import RATE_LIMITS
    from api.waf.rules import SecurityRules

    lines = [
        "# OUTLOOP WAF: what the engine checks for.",
        "# Written from api/waf/rules.py. Editing this copy changes nothing on the server.",
        "# The patterns need the admin key: waf login, then waf rules.",
        "",
        "[rate_limits]",
    ]
    lines += [f"{name} = {count} requests in {seconds} s per IP" for name, (count, seconds) in RATE_LIMITS.items()]
    group = None
    for rule in SecurityRules().get_all_rules():
        prefix = rule.id.split("-")[0]
        if prefix != group:
            group = prefix
            lines += ["", f"[{rule.name.split(':')[0].lower().replace(' ', '_').replace('(', '').replace(')', '')}]"]
        lines.append(f"{rule.id:<9} {rule.threat_level.value:<9} {rule.name.split(': ', 1)[1]}")
    return "\n".join(lines) + "\n"


def collect() -> dict[str, str]:
    """Return {path in the terminal: content}."""
    files = {}
    source = ROOT / "api" / "terminal_files"
    for file in sorted(source.rglob("*")):
        if file.is_file():
            files["/" + file.relative_to(source).as_posix()] = file.read_text(encoding="utf-8")
    for preset in json.loads((ROOT / "api" / "static" / "payloads.json").read_text(encoding="utf-8")):
        files[f"/root/payloads/{preset['key']}.txt"] = preset["payload"] + "\n"
    for file in sorted((ROOT / "scripts").iterdir()):
        if file.suffix in SCRIPT_TYPES:
            files[f"/root/scripts/{file.name}"] = file.read_text(encoding="utf-8")
    files["/etc/outloop/rules.conf"] = rules_conf()
    return files


def render() -> str:
    return json.dumps(collect(), ensure_ascii=False, indent=1) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="change nothing, exit with 1 if the file is out of date")
    args = parser.parse_args()

    text = render()
    current = OUTPUT.read_text(encoding="utf-8") if OUTPUT.exists() else ""
    if args.check:
        if current != text:
            print(f"error: {OUTPUT.relative_to(ROOT)} is out of date. Run scripts/build-terminal-files.py", file=sys.stderr)
            return 1
        print("Terminal files are up to date.")
        return 0
    OUTPUT.write_text(text, encoding="utf-8", newline="\n")
    print(f"Wrote {len(json.loads(text))} files to {OUTPUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

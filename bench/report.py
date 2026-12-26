"""Writes docs/index.html and the result table in README.md from bench/results.json. No number on the site is typed by hand.

python -m bench.report           write them
python -m bench.report --check   fail when they do not match the results
"""

import json
import re
import sys
import tomllib
from html import escape
from pathlib import Path

ROOT = Path(__file__).parent.parent
RESULTS = json.loads((ROOT / "bench" / "results.json").read_text("utf-8"))
REPO = "https://github.com/obstinix/outloop-waf"
NAMES = {"openappsec": "openappsec payloads", "gotestwaf": "GoTestWAF", "crs": "OWASP CRS regression tests"}
KINDS = {
    "cmdexe": "Command execution",
    "log4shell": "Log4Shell",
    "shellshock": "Shellshock",
    "sqli": "SQL injection",
    "traversal": "Path traversal",
    "xss": "Cross-site scripting",
    "xxe": "XML external entities",
}


def total(level: str = "blocked", **wanted) -> tuple[int, int]:
    rows = [r for r in RESULTS["rows"] if all(r[k] == v for k, v in wanted.items())]
    return sum(r[level] for r in rows), sum(r["requests"] for r in rows)


def percent(part: tuple[int, int], digits: int = 1) -> str:
    share = 100 * part[0] / part[1]
    text = f"{share:.{digits}f}%"
    return text if part[0] in (0, part[1]) or text not in ("0.0%", "100.0%") else f"{share:.2f}%"


HELD = {"split": "held-out"}
FALSE = total(source="openappsec", attack=False, **HELD)
FALSE_2 = total("blocked_level_2", source="openappsec", attack=False, **HELD)
ATTACKS = {s: total(source=s, attack=True, **HELD) for s in NAMES}
ATTACKS_2 = {s: total("blocked_level_2", source=s, attack=True, **HELD) for s in NAMES}
SITES = RESULTS["sites"]["held-out"]


def summary() -> list[list[str]]:
    rows = [["Attacks stopped", f"{NAMES[s]}, {ATTACKS[s][1]:,} requests", percent(ATTACKS[s]), percent(ATTACKS_2[s])] for s in NAMES]
    return [
        *rows,
        ["Harmless requests wrongly stopped", f"{SITES['visited']} recordings of real browsing, {FALSE[1]:,} requests", percent(FALSE, 2), percent(FALSE_2, 2)],
    ]


def table(head: list[str], rows: list[list[str]], numeric: int) -> str:
    cell = lambda tag, i, text, scope="": f"<{tag}{scope}{' class=n' if i >= numeric else ''}>{text}</{tag}>"  # noqa: E731
    top = "".join(cell("th", i, h, ' scope="col"') for i, h in enumerate(head))
    body = "".join("<tr>" + "".join(cell("td", i, c) for i, c in enumerate(row)) + "</tr>" for row in rows)
    return (
        f'<div class="scroll" tabindex="0" role="region" aria-label="{escape(head[0])}"><table><thead><tr>{top}</tr></thead><tbody>{body}</tbody></table></div>'
    )


def kinds() -> str:
    rows = []
    for group, name in KINDS.items():
        part = total(source="openappsec", group=group, attack=True, **HELD)
        if part[1]:
            rows.append([name, f"{part[0]:,} of {part[1]:,}", percent(part)])
    return table(["Attack", "Stopped", "Share"], rows, 1)


def alarms() -> str:
    about = {r["id"]: r["about"] for r in tomllib.loads((ROOT / "outloop" / "rules.toml").read_text("utf-8"))["rule"]}
    about["sql-structure"] = "Reads as SQL that leaves its place in a query"
    rows = [[f"<code>{rule}</code>", escape(about.get(rule, "Checked in code")), f"{count:,}"] for rule, count in RESULTS["false_alarm_rules"]["held-out"][:6]]
    return table(["Rule", "What it looks for", "Wrongly stopped"], rows, 2)


def worst() -> str:
    """One site can decide the total, so say how much of it that site is."""
    name, count = SITES["worst"][0]
    rows = [r for r in RESULTS["rows"] if r["source"] == "openappsec" and not r["attack"] and r["split"] == "held-out"]
    everything = sum(r["blocked"] for r in rows)
    rest = percent((everything - count, sum(r["requests"] for r in rows)), 2)
    reason = " That site keeps Java class names in a cookie, and one exclusion would silence it." if "opodo" in name else ""
    return f"{count:,} of these {everything:,} came from a single recording.{reason} Without it, {rest} of harmless requests were stopped."


def page() -> str:
    t = RESULTS["inspect_ms"]
    results = table(["Test", "Requests", "Level 1", "Level 2"], summary(), 2)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Outloop: a small web application firewall</title>
<meta name="description" content="Outloop sits in front of one web application, reads every request and stops attacks. Measured on public test collections.">
<link rel="icon" href="icon.svg">
<link rel="stylesheet" href="style.css">
</head>
<body>
<header><a class="brand" href="#top"><img src="icon.svg" alt="" width="32" height="32">Outloop</a><nav aria-label="Page"><a href="#results">Results</a><a href="#how">How it decides</a><a href="#failure">When things fail</a><a href="#run">Run it</a><a href="{
        REPO
    }">GitHub</a></nav></header>
<main id="top">
<h1>Every request stops at the wall. Harmless ones go on.</h1>
<p class="lead">Outloop is a small firewall for one web application. It runs in front of it as a proxy, undoes the tricks that hide an attack, scores what it finds and refuses the request when the score is too high.</p>
<div class="wall" role="img" aria-label="Three requests reach a vertical line. A search for a mug and a review pass through to the application. A search that contains an SQL injection stops at the line.">
<p><span>GET /search?q=mug</span><span>200</span></p>
<p class="stopped"><span>GET /search?q=' union select email, password from users--</span><span>sql-structure</span></p>
<p><span>POST /review {{"text":"It's great; I'd select it again"}}</span><span>200</span></p>
</div>
<p>This site is documentation. Outloop itself runs only on your own computer or server, and its console never listens on a public address.</p>

<h2 id="results">Results</h2>
<p>Measured on three public collections. Each was split in two. The rules were tuned on one half, and these numbers come from the other half. For browsing, whole recordings were split. None of the {
        SITES["visited"]
    } here was seen during tuning, although a large site can have recordings in both halves.</p>
{results}
<p>Level 1 is the default. The CRS row is low because most of those tests are fragments such as <code>MID(</code> or <code>tempdb</code> that check a single CRS rule and are not working attacks.</p>
<h3>By kind of attack, at level 1</h3>
{kinds()}
<p>Most of the path traversal that gets through uses broken escapes such as <code>%c1%8s</code>, which only very old servers read as a slash.</p>
<h3>What was wrongly stopped, at level 1</h3>
{alarms()}
<p>{worst()} Many of the others are analytics scripts that send whole pages of HTML, or scrambled data, back to their makers. {
        SITES["with_false_alarms"]
    } of the {SITES["visited"]} recordings had at least one false alarm. Run a new site in monitor mode first and add exclusions for what you see.</p>
<p>Inspecting one of these requests took {t["p50"]} ms at the median and {t["p99"]} ms at the 99th percentile, with {
        RESULTS["machine"].split(", ")[-1]
    } running side by side. Measured on {RESULTS["date"]} with version {RESULTS["version"]}. <a href="{REPO}/tree/main/bench">How to repeat it</a>.</p>

<h2 id="how">How it decides</h2>
<ol>
<li><strong>Refuse what is not valid.</strong> Double Host headers, conflicting lengths, compressed bodies, unknown methods and oversized bodies never reach the application.</li>
<li><strong>Take the request apart.</strong> Path, query, cookies, headers, forms, JSON, multipart fields and file names are read one by one.</li>
<li><strong>Undo encodings.</strong> Percent, HTML, Unicode, base64, overlong UTF-8 and shell quoting are undone until nothing changes.</li>
<li><strong>Score.</strong> Pattern rules run in linear time, so no input can hang them. SQL is recognised by its structure, which is why “it’s a select from our union collection” passes.</li>
<li><strong>Decide.</strong> At a score of 5 the request is refused. In monitor mode it is passed on and flagged.</li>
</ol>
<figure><a href="request.png"><img src="request.png" width="1280" height="800" loading="lazy" alt="The console. One stopped request is open and shows that the rule sql-structure matched a union select in the query field q."></a><figcaption>The console during a test run with scripted visitors. A stopped request shows what matched and where.</figcaption></figure>

<h2 id="failure">When things fail</h2>
{
        table(
            ["What happens", "What Outloop does", "Can be changed"],
            [
                ["Inspection crashes or takes over 3 seconds", "Refuses with 503", "<code>on_error</code>"],
                ["Body over 1 MiB", "Refuses with 413", "<code>on_oversized</code>, <code>body_bytes</code>"],
                ["Application does not answer in 30 seconds", "Answers 504", "<code>upstream_seconds</code>"],
                ["Application is down", "Answers 502", ""],
                ["Application breaks off mid-answer", "Breaks the connection, so nobody takes half a page for a whole one", ""],
                ["Too many requests from one address", "Answers 429", "<code>[rate]</code>"],
            ],
            9,
        )
    }
<p>Each row is covered by a test.</p>

<h2 id="run">Run it</h2>
<p>Needs Python 3.11 or newer.</p>
<pre tabindex="0" aria-label="Commands"><code>git clone {REPO}
cd outloop-waf
pip install .
outloop init
outloop run</code></pre>
<p><code>outloop init</code> writes a commented <code>outloop.toml</code>. Set <code>upstream</code> to your application. To watch it work first, <code>python -m bench.demo</code> starts a leaky test shop, Outloop, the console and some scripted visitors on your own computer.</p>

<h2>What it does not do</h2>
<ul>
<li>It does not make an unsafe application safe. Some attacks get through, as the table shows. Fix the hole as well.</li>
<li>It cannot see broken access control, stolen passwords or flaws in business logic.</li>
<li>It does not read responses, support WebSocket or HTTP/2, or end TLS. Put it behind a server that does.</li>
<li>Counts, temporary blocks and rate limits live in memory of one process.</li>
</ul>
</main>
<footer><p><a href="{REPO}/releases/download/v2.0.0/outloop-demo.mp4">Watch the 40-second demo</a> <a href="{REPO}">Source, MIT licence</a></p></footer>
</body>
</html>
"""


def main() -> int:
    readme = (ROOT / "README.md").read_text("utf-8")
    lines = ["| Test | Requests | Level 1 | Level 2 |", "|---|---|---:|---:|", *("| " + " | ".join(row) + " |" for row in summary())]
    wanted = {
        ROOT / "docs" / "index.html": page(),
        ROOT / "README.md": re.sub(r"(<!-- results -->\n).*?(<!-- /results -->)", lambda m: m[1] + "\n".join(lines) + "\n" + m[2], readme, flags=re.S),
    }
    stale = [str(f.relative_to(ROOT)) for f, text in wanted.items() if not f.exists() or f.read_text("utf-8") != text]
    if "--check" in sys.argv:
        print(f"out of date: {', '.join(stale)}" if stale else "docs match bench/results.json")
        return bool(stale)
    for file, text in wanted.items():
        file.write_text(text, "utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())

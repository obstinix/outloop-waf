<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="api/static/brand/logo-dark.svg">
    <img src="api/static/brand/logo-light.svg" alt="OUTLOOP WAF" height="56">
  </picture>
</p>

<p align="center">
  A web application firewall for FastAPI, with a dashboard that shows what it blocks.
</p>

<p align="center">
  <a href="https://github.com/obstinix/outloop-waf/actions/workflows/ci.yml"><img src="https://github.com/obstinix/outloop-waf/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
</p>

<p align="center">
  <a href="https://outloop-waf.vercel.app">Live site</a> ·
  <a href="https://outloop-waf.vercel.app/api/docs">API reference</a> ·
  <a href="docs/architecture.md">Architecture</a>
</p>

![The dashboard: a terminal with the live status, and the request counters](docs/images/dashboard.png)

OUTLOOP WAF is middleware. It compares each HTTP request with 57 rules and
blocks SQL injection, cross-site scripting, path traversal, command injection,
SSRF, template injection and prototype pollution before they reach a route.

The dashboard runs behind the same firewall, and its sandbox and `waf` commands
use the real API.

- [Quick start](#quick-start)
- [What it detects](#what-it-detects)
- [How it works](#how-it-works)
- [Dashboard](#dashboard)
- [API](#api)
- [Configuration](#configuration)
- [Limitations](#limitations)
- [Development](#development)

## Quick start

You need Python 3.10 or newer.

Windows:

```powershell
git clone https://github.com/obstinix/outloop-waf.git
cd outloop-waf
powershell -ExecutionPolicy Bypass -File scripts\setup.ps1
powershell -ExecutionPolicy Bypass -File scripts\dev.ps1
```

macOS, Linux and WSL:

```bash
git clone https://github.com/obstinix/outloop-waf.git
cd outloop-waf
scripts/setup.sh
scripts/dev.sh
```

Open <http://localhost:8000>. To use the admin API, set `WAF_ADMIN_KEY` in `.env`
and start the app again.

**Docker:** `cp .env.example .env`, then `docker compose up --build`. The compose
file also starts a Redis container, which the app does not use: it only speaks
the Upstash REST protocol.

**Vercel:** fork the repository and import it at [vercel.com/new](https://vercel.com/new).
`vercel.json` has the build settings. Then check the result:

```bash
python scripts/smoke.py https://your-project.vercel.app
```

**In your own app:** it is not on PyPI, so copy the `api` folder and add the middleware.

```python
from fastapi import FastAPI

from api.waf.engine import waf_engine
from api.waf.middleware import WAFMiddleware

app = FastAPI()
app.add_middleware(WAFMiddleware, engine=waf_engine)
```

## What it detects

| Attack | Rules | Sample |
|---|---|---|
| SQL injection | SQLI-001 to SQLI-018 | `1 UNION SELECT name FROM users` |
| Cross-site scripting | XSS-001 to XSS-014 | `<img src=x onerror=alert(1)>` |
| Path traversal | PATH-001 to PATH-009 | `..%2f..%2fetc%2fpasswd` |
| Command injection | CMDI-001 to CMDI-009 | `127.0.0.1; cat /etc/hosts` |
| Server-side request forgery | OTH-001 to OTH-004 | `http://169.254.169.254/latest/meta-data/` |
| Template injection | OTH-005 and OTH-006 | `{{7*7}}` |
| Prototype pollution | OTH-007 | `__proto__[admin]=true` |

Three more checks do not use patterns: a blocked address (`IP-001`), a line break
or more than 8,192 characters in a header (`HDR-001`, `HDR-002`), and the methods
TRACE, TRACK and DEBUG (`MTD-001`).

27 rules are critical and 30 are high. Both levels block a request.

## How it works

1. Health, metrics, the threat stream, the API docs and static files go straight
   to their route.
2. One address may send 20 requests in a second and 300 in a minute. After that
   it gets a 429.
3. With an AbuseIPDB key, an address with a score of 85 or more is refused.
4. The engine checks the IP blocklist, the method and the headers. It joins the
   path, query, body, Referer, Cookie and X-Forwarded-For, and removes URL encoding
   up to three times.
5. It compares the decoded text with every rule, then the original text.
6. A critical or high match gets a 403 and appears in the threat stream. Everything
   else reaches the route.

Admin routes skip steps 2 and 3.

### System overview

```mermaid
flowchart LR
    client["Client<br/>browser, curl, bot"] --> vercel["Vercel<br/>routes and headers"]
    vercel --> middleware
    subgraph app["FastAPI app"]
        middleware["WAF middleware<br/>bypass list, rate limit, verdict"] -->|analyze| engine["WAF engine<br/>decoding and 57 rules"]
        middleware -->|allowed| routes["API routes<br/>health, secure, events, admin"]
    end
    middleware -.->|"score?"| abuse["AbuseIPDB<br/>optional IP score"]
    engine -.->|state| redis["Upstash Redis<br/>shared, permanent"]
    engine -->|no Redis| memory["Process memory<br/>fallback"]
    routes -->|JSON and live events| dashboard["Dashboard<br/>page and terminals"]
    client -->|opens| dashboard
```

### Request lifecycle

```mermaid
flowchart TD
    request["Request arrives"] --> stream{"Stream or metrics?<br/>/api/events/threats, /api/metrics"}
    stream -->|yes| direct["Route runs<br/>not inspected"]
    stream --> bypass{"Bypass path?<br/>health, docs, static files"}
    bypass -->|yes| direct
    bypass --> count["Count the request"]
    count --> ip["Find the client IP<br/>proxy header, X-Real-IP, socket"]
    ip -->|"/api/admin/ skips both"| blocklist
    ip --> rate{"Rate limit<br/>20 in 1 s, 300 in 60 s"}
    rate -->|over| limited["429<br/>Retry-After: 60"]
    rate --> abuse{"AbuseIPDB score<br/>only with an API key"}
    abuse -->|"score 85+"| blocked
    abuse --> blocklist
    subgraph engine["WAF engine"]
        blocklist["IP blocklist<br/>IP-001, critical"] --> headers["Method and headers<br/>TRACE, CRLF, over 8 KB"]
        headers --> decode["Decode<br/>up to 3 URL decoding passes"]
        decode --> rules["57 rules<br/>decoded text, then raw text"]
    end
    rules --> verdict{"Critical or high?<br/>the highest level decides"}
    verdict -->|yes| blocked["403 Forbidden<br/>request ID only"]
    blocked --> event["Threat event<br/>to the live feed"]
    verdict -->|no| route["Route runs"]
    route --> allowed["Response<br/>X-WAF-Protected"]
```

### Live threat feed

```mermaid
flowchart LR
    subgraph process["One server process"]
        block["Block<br/>403 decided"] --> emit["Publish<br/>to all queues"]
        emit --> queue["Queue<br/>one per viewer, 50 events"]
        queue --> sse["Event stream<br/>/api/events/threats"]
    end
    other["Another server process<br/>has its own viewers"]
    subgraph browser["Browser"]
        source["EventSource<br/>reconnects 1 to 30 s"] --> table["Threat table<br/>newest 50 rows"]
        table --> log["threats.log<br/>tail -f follows it"]
        log --> logo["Logo<br/>one red pulse"]
    end
    sse --> source
```

### Deployment

```mermaid
flowchart LR
    subgraph vercel["Vercel"]
        push["git push"] --> build["Build<br/>@vercel/python"]
        build --> function["Python function<br/>api/index.py"]
        headers["Routing<br/>headers and policy"] --> function
        env["Project settings<br/>environment variables"] --> function
        function -.->|if set| upstash["Upstash Redis<br/>needed to share state"]
    end
    subgraph compose["Docker Compose"]
        up["docker compose up"] --> image["Image<br/>python:3.11-slim"]
        image --> api["api container<br/>uvicorn on port 8000"]
        dotenv[".env file"] --> api
        redis["redis container<br/>started, not used"]
    end
```

[docs/architecture.md](docs/architecture.md) has notes and source files for each diagram.

## Dashboard

![The payload sandbox after a cross-site scripting attempt was blocked](docs/images/sandbox.png)

- **Sandbox:** send an example or your own text and see which rules match.
- **Live threats:** blocked requests as they happen, over Server-Sent Events.
- **Terminals:** a small Linux-style shell in the browser with files, pipes, history,
  Tab completion and `nano`. Ordinary commands never leave the browser. `waf` and
  `curl` call this site's API and nothing else.
- **Admin workspace:** block and unblock addresses and read the rules with the admin key.

Some commands to try:

```
waf inspect "1 OR 1=1"
cat payloads/xss.txt | waf inspect
grep critical /etc/outloop/rules.conf | wc -l
tail -f /var/log/waf/threats.log
help
```

## API

[Swagger UI](https://outloop-waf.vercel.app/api/docs) and
[ReDoc](https://outloop-waf.vercel.app/api/redoc) describe every field and error.

| Method | Path | What it does |
|---|---|---|
| GET | `/api/secure/test?payload=` | Inspect a payload. The only route that names the matching rules. |
| POST | `/api/secure/process` | Send a JSON body through the firewall |
| GET | `/api/secure/info` | Describe the protected endpoints |
| GET | `/api/events/threats` | Follow blocked requests (Server-Sent Events) |
| GET | `/api/admin/blocklist` | List the blocked addresses |
| POST | `/api/admin/blocklist` | Block an address |
| DELETE | `/api/admin/blocklist/{ip}` | Unblock an address |
| GET | `/api/admin/stats` | Engine statistics |
| GET | `/api/admin/rules` | All rules with their patterns |
| GET | `/api/health`, `/api/health/detailed` | Health, and health with statistics |
| GET | `/api/ready`, `/api/live` | Probes for an orchestrator |
| GET | `/api/metrics` | Prometheus metrics |
| GET | `/api/version` | Version |
| GET | `/api/gravity`, `/api/gravity/constants` | Standard physics |

Admin routes need the `X-Admin-Key` header.

A blocked payload:

```bash
curl -G https://outloop-waf.vercel.app/api/secure/test --data-urlencode "payload=1 OR 1=1"
```

```json
{
  "error": "Forbidden",
  "message": "Request blocked by Web Application Firewall",
  "request_id": "REQ-20261230084512-000042",
  "client_ip": "203.0.113.7",
  "violations": [
    {
      "rule_id": "SQLI-002",
      "rule_name": "SQL Injection: OR-based SQL injection",
      "threat_level": "critical",
      "matched_content": "OR 1=1"
    }
  ]
}
```

On every other route a 403 has only `error`, `message` and `request_id`.

One event of the threat stream:

```
data: {"type": "threat", "timestamp": "2026-06-19T10:22:01.442+00:00", "request_id": "REQ-20260619102201-000042", "client_ip": "203.0.113.7", "method": "GET", "path": "/api/secure/test", "rule_id": "XSS-001", "rule_name": "XSS: Script tag", "threat_level": "high"}
```

Blocking an address on your own copy:

```bash
curl -X POST http://localhost:8000/api/admin/blocklist \
  -H "X-Admin-Key: $WAF_ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{"ip": "203.0.113.42", "reason": "scanner"}'
```

```json
{"blocked": "203.0.113.42", "reason": "scanner"}
```

## Configuration

| Variable | Default | Effect |
|---|---|---|
| `WAF_ADMIN_KEY` | not set | Turns the admin API on. Requests send the same value in the `X-Admin-Key` header. Without it, admin routes answer 503. |
| `ALLOWED_ORIGINS` | `https://outloop-waf.vercel.app, http://localhost:3000` | Websites whose pages may call the API from a browser (CORS), separated by commas. |
| `UPSTASH_REDIS_REST_URL` | not set | Address of an Upstash Redis database for the blocklist, counters, rate limits and cached scores. Needs the token as well. |
| `UPSTASH_REDIS_REST_TOKEN` | not set | Token for that database. |
| `RATE_BURST_REQUESTS` | `20` | Requests allowed from one IP address in the short window. |
| `RATE_BURST_SECONDS` | `1` | Length of the short window. |
| `RATE_GLOBAL_REQUESTS` | `300` | Requests allowed from one IP address in the long window. |
| `RATE_GLOBAL_SECONDS` | `60` | Length of the long window. |
| `ABUSEIPDB_API_KEY` | not set | Turns the AbuseIPDB reputation check on. |
| `ABUSEIPDB_THRESHOLD` | `85` | Addresses with this score or a higher one are blocked. Scores go from 0 to 100. |
| `ENVIRONMENT` | not set | `production` writes the log as JSON. Any other value writes coloured text. |

## Limitations

Pattern matching finds known shapes of attack. Keep using parameterised queries,
output escaping and input validation.

- Only URL encoding is decoded. Base64, hex, HTML entities and JSON escapes pass.
- Of the headers, only Referer, Cookie and X-Forwarded-For are compared with the rules.
- Responses are not inspected.
- Ordinary sentences with a word that is also a command, such as "find" or "top", are blocked.
- Outside Vercel a client can set X-Real-IP itself. Put a proxy in front that overwrites it.
- Without Upstash Redis, the blocklist, counters, rate limits and cached scores are in
  the memory of one process. A restart clears them, and several processes do not share them.
- Threat events reach only the dashboards of the process that blocked the request, also with Redis.

## Development

| Script | What it does |
|---|---|
| `scripts/setup.sh`, `setup.ps1` | Create the virtual environment, install packages, write `.env` |
| `scripts/dev.sh`, `dev.ps1` | Run the app with reload |
| `scripts/check.sh`, `check.ps1` | Run ruff, mypy and pytest |
| `scripts/attack-demo.py [url]` | Send the sandbox payloads and print the verdicts |
| `scripts/smoke.py [url]` | Check a deployed copy |
| `scripts/build-terminal-files.py` | Update the files of the browser terminal after a change to the rules, payloads or scripts |

Each one has `--help`.

The browser tests use Google Chrome, or Chromium after `playwright install chromium`.
They apply the headers from `vercel.json`, so a page that breaks the
Content-Security-Policy fails here and not in production.

```
api/
  index.py            app, pages and static files
  schemas.py          response models and errors for the API reference
  waf/                middleware, engine, rules, rate limiter
  routes/             endpoints
  core/               Redis client, AbuseIPDB client, asset versions
  static/             dashboard, terminal, diagrams, docs pages, vendor files
  terminal_files/     default files of the browser terminal
docs/architecture.md  diagrams and notes
scripts/              the scripts above
tests/                unit tests, and browser tests in e2e/
```

To add a rule, append it to the matching list in `api/waf/rules.py`. Its ID comes from
its position. Add a payload that must be blocked and one that must pass to the tests.

Found a payload that should be blocked and is not?
[Open an issue](https://github.com/obstinix/outloop-waf/issues) with the payload.

## License

[MIT](LICENSE). Third-party files and their licenses are listed in
[api/static/vendor/README.md](api/static/vendor/README.md).

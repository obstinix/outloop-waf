# Architecture

Four diagrams of what the code does. The dashboard shows the same ones with an
explanation for each box: open the **Architecture** section.

The drawings on the site are in `api/static/diagrams.js`. Change both together.

## 1. System overview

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

| Part | Source |
|---|---|
| Vercel routing and security headers | `vercel.json` |
| WAF middleware | `api/waf/middleware.py` |
| WAF engine | `api/waf/engine.py`, `api/waf/rules.py` |
| API routes | `api/routes/` |
| AbuseIPDB client | `api/core/abuseipdb.py` |
| Redis client and fallback | `api/core/redis_client.py` |
| Dashboard | `api/static/` |

## 2. Request lifecycle

The order of the checks in `middleware.py` and `engine.py`.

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

- The engine runs all of its checks and collects every violation. A blocked IP
  address does not stop the others early.
- Medium and low violations are logged and the request goes on. Today only
  `HDR-002` (a header over 8192 characters) and `MTD-001` (TRACE, TRACK, DEBUG)
  have such a level.
- Only `/api/secure/test` lists the violations in its 403 answer.
- Base64 and hex are not decoded.
- Admin routes skip the rate limit and AbuseIPDB, but not the engine.

## 3. Live threat feed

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

- Queues are in memory. A viewer sees only the blocks made by the server process
  it is connected to, also when Redis is set up.
- A full queue drops new events for that viewer, so a slow viewer cannot hold up
  requests.
- The server sends a `ping` after 30 quiet seconds. The browser reconnects after
  an error, or after 45 seconds with nothing at all. Events in the gap are lost.

## 4. Deployment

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

- On Vercel several copies of the function can run at once. Without Upstash Redis
  each one has its own blocklist, counters and rate limits.
- The app speaks the Upstash REST protocol only. It never connects to the
  `redis` container in `docker-compose.yml`.
- The security headers come from `vercel.json`, so Docker does not send them.

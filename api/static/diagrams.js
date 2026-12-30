/**
 * OUTLOOP WAF — architecture diagrams
 *
 * Draws the four diagrams as inline SVG from the lists below. Each box names
 * the file it describes. docs/architecture.md holds the same content as Mermaid:
 * change both together.
 *
 * node: [id, x, y, width, title, line, source file, explanation, kind]
 * edge: [from, to, [[x, y], ...], label, [label x, label y], kind]
 */
(function () {
  "use strict";

  const NODE_HEIGHT = 46;
  const REPO_FILES = {
    index: "api/index.py", middleware: "api/waf/middleware.py", engine: "api/waf/engine.py", rules: "api/waf/rules.py",
    limiter: "api/waf/rate_limiter.py", abuse: "api/core/abuseipdb.py", redis: "api/core/redis_client.py",
    events: "api/routes/events.py", app: "api/static/app.js", vercel: "vercel.json", compose: "docker-compose.yml", docker: "Dockerfile"
  };
  const F = REPO_FILES;

  const DIAGRAMS = {
    overview: {
      title: "System overview",
      size: [880, 372],
      groups: [["FASTAPI APP", 340, 22, 320, 338]],
      nodes: [
        ["client", 10, 72, 142, "Client", "browser, curl, bot", "", "Anything that sends an HTTP request. The firewall treats every client the same."],
        ["vercel", 178, 72, 142, "Vercel", "routes and headers", F.vercel, "Sends every path to one Python function and adds the security headers, including the Content-Security-Policy. Docker Compose has no such layer."],
        ["middleware", 360, 72, 280, "WAF middleware", "bypass list, rate limit, verdict", F.middleware, "Runs before every route. It decides which requests are inspected, and turns the engine's answer into a 403 or lets the request through."],
        ["engine", 450, 172, 190, "WAF engine", "decoding and 57 rules", F.engine, "Checks the IP blocklist, the method and the headers, decodes the content and compares it with the rules in api/waf/rules.py. It also counts requests and publishes threat events."],
        ["routes", 360, 290, 280, "API routes", "health, secure, events, admin", "api/routes/", "The endpoints behind the firewall. Admin routes also need the X-Admin-Key header."],
        ["dashboard", 10, 290, 142, "Dashboard", "page and terminals", F.app, "Static files served by the same app. It reads the statistics every 15 seconds and keeps the threat stream open."],
        ["abuse", 710, 72, 160, "AbuseIPDB", "optional IP score", F.abuse, "Asked for a reputation score when ABUSEIPDB_API_KEY is set. Scores are cached for 24 hours. Without a key this step does nothing.", "optional"],
        ["redis", 710, 172, 160, "Upstash Redis", "shared, permanent", F.redis, "Holds the blocklist, the counters, the rate limits and cached AbuseIPDB scores, when the two UPSTASH variables are set.", "optional"],
        ["memory", 710, 262, 160, "Process memory", "fallback", F.redis, "Used when Redis is not set up. Each server process then has its own blocklist, counters and limits, and loses them on restart."]
      ],
      edges: [
        ["client", "vercel", [[152, 95], [178, 95]]],
        ["vercel", "middleware", [[320, 95], [360, 95]]],
        ["middleware", "engine", [[545, 118], [545, 172]], "analyze", [553, 149]],
        ["middleware", "routes", [[395, 118], [395, 290]], "allowed", [403, 240], "pass"],
        ["middleware", "abuse", [[640, 95], [710, 95]], "score?", [656, 87], "optional"],
        ["engine", "redis", [[640, 195], [710, 195]], "state", [672, 187], "optional"],
        ["engine", "memory", [[600, 218], [600, 250], [600, 285], [710, 285]], "no Redis", [648, 277]],
        ["routes", "dashboard", [[360, 313], [152, 313]], "JSON and live events", [184, 305]],
        ["client", "dashboard", [[75, 118], [75, 290]], "opens", [83, 208]]
      ]
    },

    lifecycle: {
      title: "Request lifecycle",
      size: [880, 852],
      groups: [["WAF ENGINE", 296, 428, 288, 252]],
      nodes: [
        ["request", 310, 10, 260, "Request arrives", "any method, any path", F.index, "The WAF middleware is the outermost layer of the app, so it sees a request before CORS handling and before any route."],
        ["stream", 310, 68, 260, "Stream or metrics?", "/api/events/threats, /api/metrics", F.middleware, "These two paths skip the middleware completely. They are not even counted, because the middleware base class cannot carry long streams."],
        ["count", 310, 126, 260, "Count the request", "requests_analyzed + 1", F.engine, "The counter on the dashboard. It includes the bypassed paths of the next step."],
        ["bypass", 310, 184, 260, "Bypass path?", "health, docs, static files", F.middleware, "/api/health, /api/docs, /api/redoc, /api/openapi.json, /favicon.ico and plain /static/ files are not inspected or limited."],
        ["ip", 310, 242, 260, "Find the client IP", "proxy header, X-Real-IP, socket", F.middleware, "X-Forwarded-For counts only when the connection comes from a trusted proxy. Then X-Real-IP is used, and the socket address last."],
        ["rate", 310, 300, 260, "Rate limit", "20 in 1 s, 300 in 60 s", F.limiter, "A sliding window for each IP address, checked first because it is the cheapest check."],
        ["abuse", 310, 358, 260, "AbuseIPDB score", "only with an API key", F.abuse, "Blocks an address with a score of 85 or more. The threshold is ABUSEIPDB_THRESHOLD. If the service does not answer in 3 seconds the request goes on.", "optional"],
        ["blocklist", 310, 452, 260, "IP blocklist", "IP-001, critical", F.engine, "A blocked address adds a critical violation. This applies to admin routes too. The engine always runs all four checks and collects every violation."],
        ["headers", 310, 510, 260, "Method and headers", "TRACE, CRLF, over 8 KB", F.engine, "TRACE, TRACK and DEBUG or a header over 8192 characters is a medium violation. A line break inside a header is a high one."],
        ["decode", 310, 568, 260, "Decode", "up to 3 URL decoding passes", F.engine, "Joins the path, query, body, Referer, Cookie and X-Forwarded-For, then removes URL encoding until nothing changes. Base64 and hex are not decoded."],
        ["rules", 310, 626, 260, "57 rules", "decoded text, then raw text", F.rules, "Regular expressions for SQL injection, XSS, path traversal, command injection, SSRF, templates and prototype pollution."],
        ["verdict", 310, 704, 260, "Critical or high?", "the highest level decides", F.middleware, "Critical and high violations block the request. Medium and low ones are written to the log, and the request goes on."],
        ["route", 310, 794, 130, "Route runs", "FastAPI", "api/routes/", "Your endpoint. The firewall adds no other check after this point."],
        ["allowed", 460, 794, 160, "Response", "X-WAF-Protected", F.middleware, "The route's own status, with X-WAF-Protected and X-WAF-Request-ID added. Bypassed paths do not get these headers.", "pass"],
        ["direct", 20, 126, 200, "Route runs", "not inspected", "api/routes/", "The request reaches its route without any firewall check and without the X-WAF headers.", "pass"],
        ["limited", 670, 300, 190, "429", "Retry-After: 60", F.middleware, "Names the limit that was reached: burst or global. It is counted in the metrics, but it is not a threat event.", "block"],
        ["blocked", 670, 704, 190, "403 Forbidden", "request ID only", F.middleware, "The answer has a request ID and no rule names. Only /api/secure/test lists the violations.", "block"],
        ["event", 670, 794, 190, "Threat event", "to the live feed", F.engine, "Adds one to the blocked counter and publishes the event. See the Live threat feed tab.", "block"]
      ],
      edges: [
        ["request", "stream", [[440, 56], [440, 68]]],
        ["stream", "direct", [[310, 91], [120, 91], [120, 126]], "yes", [286, 83], "pass"],
        ["stream", "count", [[440, 114], [440, 126]]],
        ["count", "bypass", [[440, 172], [440, 184]]],
        ["bypass", "direct", [[310, 207], [120, 207], [120, 172]], "yes", [286, 199], "pass"],
        ["bypass", "ip", [[440, 230], [440, 242]]],
        ["ip", "rate", [[440, 288], [440, 300]]],
        ["ip", "blocklist", [[310, 265], [240, 265], [240, 475], [310, 475]], "/api/admin/ skips both", [84, 370]],
        ["rate", "limited", [[570, 323], [670, 323]], "over", [604, 315], "block"],
        ["rate", "abuse", [[440, 346], [440, 358]]],
        ["abuse", "blocked", [[570, 381], [765, 381], [765, 704]], "score 85+", [588, 373], "block"],
        ["abuse", "blocklist", [[440, 404], [440, 452]]],
        ["blocklist", "headers", [[440, 498], [440, 510]]],
        ["headers", "decode", [[440, 556], [440, 568]]],
        ["decode", "rules", [[440, 614], [440, 626]]],
        ["rules", "verdict", [[440, 672], [440, 704]]],
        ["verdict", "blocked", [[570, 727], [670, 727]], "yes", [608, 719], "block"],
        ["verdict", "route", [[375, 750], [375, 794]], "no", [383, 777], "pass"],
        ["route", "allowed", [[440, 817], [460, 817]], "", null, "pass"],
        ["blocked", "event", [[765, 750], [765, 794]], "", null, "block"]
      ],
      routes: {
        clean: ["request", "stream", "count", "bypass", "ip", "rate", "abuse", "blocklist", "headers", "decode", "rules", "verdict", "route", "allowed"],
        attack: ["request", "stream", "count", "bypass", "ip", "rate", "abuse", "blocklist", "headers", "decode", "rules", "verdict", "blocked", "event"]
      }
    },

    feed: {
      title: "Live threat feed",
      size: [880, 330],
      groups: [["ONE SERVER PROCESS", 10, 22, 660, 140], ["BROWSER", 694, 22, 176, 296]],
      nodes: [
        ["block", 26, 72, 140, "Block", "403 decided", F.middleware, "A rule or AbuseIPDB blocked a request. Rate-limited requests (429) do not get here.", "block"],
        ["emit", 190, 72, 140, "Publish", "to all queues", F.engine, "emit_threat_event copies the event into the queue of every open connection."],
        ["queue", 354, 72, 140, "Queue", "one per viewer", F.engine, "Holds up to 50 events for one viewer. When it is full, new events for that viewer are dropped so that a slow one cannot hold up requests."],
        ["sse", 512, 72, 148, "Event stream", "/api/events/threats", F.events, "Sends each event as text/event-stream. After 30 quiet seconds it sends a ping."],
        ["source", 706, 72, 152, "EventSource", "reconnects 1 to 30 s", F.app, "The browser side of the stream. It reconnects after an error, or after 45 seconds with no event and no ping. Events in the gap are lost."],
        ["table", 706, 150, 152, "Threat table", "newest 50 rows", F.app, "The table in the Threat Operations Stream section."],
        ["log", 706, 206, 152, "threats.log", "tail -f follows it", "api/static/terminal.js", "A file in the browser terminals. It is kept while the page is open."],
        ["logo", 706, 262, 152, "Logo", "one red pulse", F.app, "The mark in the header flashes once."],
        ["other", 26, 206, 304, "Another server process", "has its own viewers", F.engine, "On Vercel several processes can run at once. The queues are in memory, so a viewer sees only the blocks made by the process it is connected to.", "optional"]
      ],
      edges: [
        ["block", "emit", [[166, 95], [190, 95]], "", null, "block"],
        ["emit", "queue", [[330, 95], [354, 95]], "", null, "block"],
        ["queue", "sse", [[494, 95], [512, 95]], "", null, "block"],
        ["sse", "source", [[660, 95], [706, 95]], "", null, "block"],
        ["source", "table", [[782, 118], [782, 150]]],
        ["table", "log", [[782, 196], [782, 206]]],
        ["log", "logo", [[782, 252], [782, 262]]]
      ]
    },

    deployment: {
      title: "Deployment",
      size: [880, 392],
      groups: [["VERCEL", 10, 22, 420, 358], ["DOCKER COMPOSE", 450, 22, 420, 358]],
      nodes: [
        ["push", 30, 60, 170, "git push", "main or a branch", "", "Vercel builds main for production and every other branch as a preview."],
        ["build", 240, 60, 170, "Build", "@vercel/python", F.vercel, "Installs the requirements and packs api/index.py as one Python function."],
        ["headers", 30, 160, 170, "Routing", "headers and policy", F.vercel, "Sends every path to the function and adds the security headers. Files under /static/ may be cached for a year."],
        ["function", 240, 160, 170, "Python function", "api/index.py", F.index, "Serves the dashboard and the API. Several copies can run at once, and an idle one is stopped."],
        ["upstash", 240, 280, 170, "Upstash Redis", "needed to share state", F.redis, "Set UPSTASH_REDIS_REST_URL and UPSTASH_REDIS_REST_TOKEN. Without them each copy keeps its own blocklist and limits.", "optional"],
        ["env", 30, 280, 170, "Project settings", "environment variables", ".env.example", "WAF_ADMIN_KEY turns the admin API on. ALLOWED_ORIGINS sets CORS."],
        ["up", 470, 60, 170, "docker compose up", "one command", F.compose, "Builds the image and starts both containers."],
        ["image", 680, 60, 170, "Image", "python:3.11-slim", F.docker, "Installs requirements.txt and copies the api folder."],
        ["dotenv", 470, 160, 170, ".env file", "environment variables", ".env.example", "Must exist before the first start: copy .env.example, or run scripts/setup."],
        ["api", 680, 160, 170, "api container", "uvicorn on port 8000", F.docker, "One process, so the blocklist and the limits in memory are consistent. ./api is mounted, and the server reloads when a file changes. No security headers are added here."],
        ["redis", 680, 280, 170, "redis container", "started, not used", F.compose, "The app only speaks the Upstash REST protocol, so it never connects to this container. State stays in the memory of the api container.", "optional"]
      ],
      edges: [
        ["push", "build", [[200, 83], [240, 83]]],
        ["build", "function", [[325, 106], [325, 160]]],
        ["headers", "function", [[200, 183], [240, 183]]],
        ["function", "upstash", [[325, 206], [325, 280]], "if set", [333, 248], "optional"],
        ["env", "function", [[115, 280], [115, 244], [280, 244], [280, 206]]],
        ["up", "image", [[640, 83], [680, 83]]],
        ["image", "api", [[765, 106], [765, 160]]],
        ["dotenv", "api", [[640, 183], [680, 183]]]
      ]
    }
  };

  const SVG = "http://www.w3.org/2000/svg";
  function svg(tag, attributes = {}, children = []) {
    const node = document.createElementNS(SVG, tag);
    for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
    node.append(...children);
    return node;
  }

  /** A line through the points with rounded corners. */
  function roundedPath(points, radius = 8) {
    let d = `M${points[0]}`;
    for (let i = 1; i < points.length; i++) {
      const [x, y] = points[i];
      if (i === points.length - 1) return `${d}L${x},${y}`;
      const towards = ([ax, ay]) => {
        const length = Math.hypot(ax - x, ay - y) || 1;
        const r = Math.min(radius, length / 2);
        return [x + ((ax - x) / length) * r, y + ((ay - y) / length) * r];
      };
      d += `L${towards(points[i - 1])}Q${x},${y} ${towards(points[i + 1])}`;
    }
    return d;
  }

  function draw(name, { title, size, groups, nodes, edges }, explain) {
    const root = svg("svg", { viewBox: `0 0 ${size[0]} ${size[1]}`, class: "diagram", role: "group", "aria-label": `${title} diagram` });
    root.append(svg("defs", {}, ["", "pass", "block", "optional"].map((kind) => svg("marker", {
      id: `arrow-${name}-${kind}`, viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: "auto"
    }, [svg("path", { d: "M0 1 9 5 0 9z", class: `diagram-arrow ${kind}` })]))));

    for (const [label, x, y, width, height] of groups) {
      const text = svg("text", { x: x + 12, y: y - 7, class: "diagram-group-label" });
      text.textContent = label;
      root.append(svg("rect", { x, y, width, height, rx: 8, class: "diagram-group" }), text);
    }
    for (const [from, to, points, label, at, kind = ""] of edges) {
      root.append(svg("path", {
        d: roundedPath(points), class: `diagram-edge ${kind}`, "data-edge": `${from}>${to}`, "marker-end": `url(#arrow-${name}-${kind})`
      }));
      if (label) {
        const text = svg("text", { x: at[0], y: at[1], class: `diagram-edge-label ${kind}` });
        text.textContent = label;
        root.append(text);
      }
    }
    for (const [id, x, y, width, heading, line, file, about, kind = ""] of nodes) {
      const headingText = svg("text", { x: x + 12, y: y + 19, class: "diagram-title" });
      headingText.textContent = heading;
      const lineText = svg("text", { x: x + 12, y: y + 35, class: "diagram-line" });
      lineText.textContent = line;
      const group = svg("g", {
        class: `diagram-node ${kind}`, "data-node": id, tabindex: 0, role: "img", "aria-label": `${heading}: ${about}${file ? ` Source: ${file}` : ""}`
      }, [svg("rect", { x, y, width, height: NODE_HEIGHT, rx: 6 }), headingText, lineText]);
      const show = () => explain(heading, about, file);
      group.addEventListener("pointerenter", show);
      group.addEventListener("focus", show);
      group.addEventListener("click", show);
      root.append(group);
    }
    return root;
  }

  /** Move a dot along the edges of a route and light up each box it reaches. */
  function createPlayer(root, diagram, explain) {
    const dot = svg("circle", { r: 6, class: "diagram-dot", cx: 0, cy: 0 });
    root.append(dot);
    let run = 0;
    const nodes = new Map(diagram.nodes.map((node) => [node[0], node]));
    const element = (id) => root.querySelector(`[data-node="${id}"]`);

    return async function play(kind) {
      const mine = ++run;
      const route = diagram.routes[kind];
      const still = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      root.querySelectorAll(".visited").forEach((node) => node.classList.remove("visited"));
      root.dataset.request = kind;
      dot.classList.toggle("attack", kind === "attack");

      for (const [index, id] of route.entries()) {
        const next = route[index + 1];
        element(id).classList.add("visited");
        const [, , , , heading, , file, about] = nodes.get(id);
        if (!still || !next) explain(heading, about, file);
        if (!next) break;
        const edge = root.querySelector(`[data-edge="${id}>${next}"]`);
        edge.classList.add("visited");
        if (still) continue;
        const length = edge.getTotalLength();
        const duration = 260 + length * 2;
        dot.classList.add("moving");
        await new Promise((resolve) => {
          const start = performance.now();
          const frame = (now) => {
            const progress = Math.min(1, Math.max(0, now - start) / duration);
            const { x, y } = edge.getPointAtLength(length * progress);
            dot.setAttribute("transform", `translate(${x} ${y})`);
            if (progress < 1 && mine === run) requestAnimationFrame(frame);
            else resolve();
          };
          requestAnimationFrame(frame);
        });
        if (mine !== run) return;
      }
      dot.classList.remove("moving");
    };
  }

  function init(container) {
    const tabs = [...container.querySelectorAll("[role=tab]")];
    const heading = container.querySelector(".diagram-info-title");
    const about = container.querySelector(".diagram-info-text");
    const source = container.querySelector(".diagram-info-source");
    const explain = (title, text, file) => {
      heading.textContent = title;
      about.textContent = text;
      source.textContent = file;
    };

    for (const tab of tabs) {
      const name = tab.dataset.diagram;
      const panel = document.getElementById(tab.getAttribute("aria-controls"));
      const root = draw(name, DIAGRAMS[name], explain);
      panel.querySelector(".diagram-scroll").append(root);
      if (DIAGRAMS[name].routes) {
        const play = createPlayer(root, DIAGRAMS[name], explain);
        panel.querySelectorAll("[data-send]").forEach((button) => button.addEventListener("click", () => play(button.dataset.send)));
      }
    }

    const select = (tab, focus) => {
      for (const other of tabs) {
        const selected = other === tab;
        other.setAttribute("aria-selected", String(selected));
        other.tabIndex = selected ? 0 : -1;
        document.getElementById(other.getAttribute("aria-controls")).hidden = !selected;
      }
      explain(DIAGRAMS[tab.dataset.diagram].title, "Point at a box, or move to it with Tab, to see what it does and where its code is.", "");
      if (focus) tab.focus();
    };
    tabs.forEach((tab, index) => {
      tab.addEventListener("click", () => select(tab));
      tab.addEventListener("keydown", (event) => {
        const to = { ArrowRight: index + 1, ArrowLeft: index - 1, Home: 0, End: tabs.length - 1 }[event.key];
        if (to === undefined) return;
        event.preventDefault();
        select(tabs[(to + tabs.length) % tabs.length], true);
      });
    });
    select(tabs[0]);
  }

  init(document.getElementById("architecture-diagrams"));
})();

/**
 * OUTLOOP WAF — SOC dashboard logic
 *
 * Connects the page to the shared pieces in terminal.js: `live` holds the
 * engine statistics, `auth` the admin key, and `fs` the terminals' files.
 */

const { api, auth, live, fs, ready, Terminal, THREAT_LOG } = window.Outloop;
const byId = (id) => document.getElementById(id);
const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** Build an element. Text always goes in as text, never as markup. */
function make(tag, { className, text, style, ...attributes } = {}, children = []) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  if (style) node.style.cssText = style;
  for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
  node.append(...children);
  return node;
}

// ── OPTIONAL ANIMATION ──────────────────────────────────────────────
// GSAP only decorates the page. If the file is blocked, slow or the visitor
// prefers reduced motion, everything is shown at once instead.
const REDUCED_MOTION = window.matchMedia("(prefers-reduced-motion: reduce)");

function canAnimate() {
  return Boolean(window.gsap) && !REDUCED_MOTION.matches;
}

function initDashboardAnimations() {
  if (!canAnimate() || !window.ScrollTrigger) return;
  gsap.registerPlugin(ScrollTrigger);

  // Fade and slide in layout elements as they enter viewport
  gsap.utils.toArray("[data-reveal]").forEach((el) => {
    gsap.fromTo(el,
      { opacity: 0, y: 16 },
      {
        opacity: 1,
        y: 0,
        duration: 0.6,
        ease: "power2.out",
        clearProps: "transform",
        scrollTrigger: { trigger: el, start: "top 90%", once: true }
      }
    );
  });
}

// ── 1. BOOT SEQUENCE ─────────────────────────────────────────────────
// The boot screen is a CSS animation over a page that is already working, so
// nothing here waits for it and it ends even if every request below fails.
function initBootScreen() {
  const loader = byId("boot-loader");
  const root = document.documentElement;
  if (root.classList.contains("booted")) return;

  const skip = () => {
    root.classList.add("booted");
    document.removeEventListener("keydown", skip);
    document.removeEventListener("pointerdown", skip);
  };
  document.addEventListener("keydown", skip);
  document.addEventListener("pointerdown", skip);
  loader.addEventListener("animationend", (event) => {
    if (event.target === loader) skip();
  });
}

function setBootStatus(id, ok) {
  const status = byId(`boot-status-${id}`);
  status.textContent = ok ? "[OK]" : "[FAILED]";
  status.classList.add(ok ? "text-green" : "text-red");
}

async function runStartupChecks() {
  const getJson = async (path) => {
    const { status, data } = await api.json(path);
    if (status !== 200) throw new Error(`${path} returned ${status}`);
    return data;
  };
  const checks = {
    health: async () => {
      const data = await getJson("/api/health");
      if (data.status !== "healthy") throw new Error("Service is not healthy");
    },
    version: async () => {
      const data = await getJson("/api/version");
      byId("footer-build").textContent = data.build;
      byId("footer-ver").textContent = `v${data.version}`;
    },
    rules: () => live.refresh(),
    connect: initThreatStreamListener
  };
  await Promise.all(Object.entries(checks).map(async ([id, check]) => {
    try {
      await check();
      setBootStatus(id, true);
    } catch (err) {
      console.error(`Startup check failed: ${id}`, err);
      setBootStatus(id, false);
    }
  }));
}

function pulseBrandMark() {
  const mark = byId("brand-mark");
  if (mark.classList.contains("alert")) return;
  mark.classList.add("alert");
  setTimeout(() => mark.classList.remove("alert"), 800);
}

// ── 2. TERMINALS ─────────────────────────────────────────────────────
const terminals = {};

function initTerminals() {
  terminals.hero = new Terminal(byId("hero-terminal"), { name: "hero", label: "Status terminal" });
  terminals.sandbox = new Terminal(byId("sandbox-terminal"), { name: "sandbox", label: "Payload terminal" });
  terminals.threats = new Terminal(byId("threat-terminal"), { name: "threats", label: "Threat log terminal" });
  terminals.admin = new Terminal(byId("admin-terminal"), { name: "admin", label: "Admin terminal" });

  terminals.hero.run("waf status --live");
  terminals.sandbox.run("waf inspect");
  terminals.threats.run(`tail -f ${THREAT_LOG}`, { wait: false });
  ready.then(() => terminals.admin.print(auth.key
    ? "Admin key loaded. Try `waf stats`, `waf rules` or `waf blocklist`.\n"
    : "No admin key. Run `waf login`, or enter the key above.\n", "term-dim"));
}

// ── 3. METRICS ───────────────────────────────────────────────────────
const SYNC_INTERVAL = 15000;
const samples = [];
const shownNumbers = {};

function countTo(id, value) {
  const el = byId(id);
  const from = shownNumbers[id] || 0;
  shownNumbers[id] = value;
  if (from !== value && canAnimate()) {
    gsap.to({ value: from }, {
      value,
      duration: 1.0,
      ease: "power2.out",
      onUpdate() {
        // A newer value may already be counting
        if (shownNumbers[id] === value) el.textContent = Math.round(this.targets()[0].value).toLocaleString();
      }
    });
  } else {
    el.textContent = value.toLocaleString();
  }
}

function renderMetrics() {
  const { stats } = live;
  countTo("stat-req-val", stats.requests_analyzed);
  countTo("stat-blocked-val", stats.blocked_requests);
  countTo("stat-ips-val", stats.blocked_ips);
  byId("stat-rules-val").textContent = stats.total_rules;

  // Compare with the sample taken about 15 seconds ago, however often we refresh
  const now = Date.now();
  samples.push({ time: now, stats });
  while (samples.length > 1 && now - samples[1].time >= SYNC_INTERVAL - 500) samples.shift();
  const before = samples[0].stats;
  for (const [id, field] of [["req", "requests_analyzed"], ["blocked", "blocked_requests"], ["ips", "blocked_ips"]]) {
    const change = Math.max(0, stats[field] - before[field]);
    const delta = byId(`stat-${id}-delta`);
    delta.textContent = `+${change} / last 15s`;
    delta.classList.toggle("trend-up", change > 0);
  }

  // Bottom status bar
  byId("sb-req").textContent = String(stats.requests_analyzed).padStart(5, "0");
  byId("sb-blocked").textContent = String(stats.blocked_requests).padStart(5, "0");
  byId("sb-rules").textContent = stats.total_rules;

  // Severity distribution
  const levels = ["critical", "high", "medium", "low"];
  const total = levels.reduce((sum, level) => sum + stats.rules_by_level[level], 0) || 1;
  for (const level of levels) {
    const count = stats.rules_by_level[level];
    byId(`breakdown-val-${level}`).textContent = count;
    byId(`breakdown-bar-${level}`).style.width = `${(count / total) * 100}%`;
  }
}

function initMetrics() {
  const indicator = byId("console-status-indicator");
  live.addEventListener("stats", () => {
    indicator.classList.remove("danger");
    renderMetrics();
  });
  setInterval(() => {
    live.refresh().catch((err) => {
      console.error("Failed to sync metrics:", err);
      indicator.classList.add("danger");
    });
  }, SYNC_INTERVAL);
}

// ── 4. PAYLOAD SANDBOX ───────────────────────────────────────────────
const TIMELINE_STEPS = ["step-inbound", "step-decoder", "step-match", "step-policy", "step-verdict"];
let inspection = 0;

function initSandbox() {
  const element = byId("sandbox-terminal");
  const terminal = terminals.sandbox;
  const counter = byId("sandbox-char-count");
  const buttons = [...document.querySelectorAll(".preset-tab-btn")];

  element.addEventListener("term:input", (event) => {
    counter.textContent = `${event.detail.value.length} / ${window.Outloop.MAX_PAYLOAD}`;
  });
  element.addEventListener("waf:inspect", (event) => showInspection(event.detail));

  byId("btn-analyze-sandbox").addEventListener("click", () => {
    const text = terminal.value;
    if (terminal.reader && terminal.reader.mode === "inspect" && text.trim()) terminal.submit();
    else if (text.trim()) terminal.run(text, { mode: "inspect" });
    terminal.focus();
  });

  const payloads = fetch(document.querySelector('meta[name="sandbox-payloads"]').content).then((res) => res.json());
  payloads.catch((err) => console.error("Sandbox payloads did not load:", err));
  for (const button of buttons) {
    button.addEventListener("click", async () => {
      const preset = (await payloads).find(({ key }) => key === button.dataset.preset);
      buttons.forEach((other) => other.classList.toggle("active", other === button));
      terminal.run(preset.payload, { mode: "inspect" });
    });
  }
}

function setTimelineStep(id, state) {
  byId(id).className = `timeline-step ${state}`.trim();
}

const detailRow = (label, value, className = "") => make("div", { className: "inspector-label-row" }, [
  make("span", { className: "inspector-label", text: `${label}:` }),
  make("span", { className: `inspector-val ${className}`.trim(), text: value })
]);

/** Walk the pipeline graphic through one inspection and list what the API answered. */
async function showInspection({ payload, request }) {
  const run = ++inspection;
  const current = () => run === inspection;
  const verdictPane = byId("inspector-verdict-pane");

  TIMELINE_STEPS.forEach((id) => setTimelineStep(id, ""));
  setTimelineStep("step-inbound", "active");
  byId("inspector-request-pane").textContent =
    `GET /api/secure/test?payload=${encodeURIComponent(payload)}\nHost: ${location.host}\nAccept: */*\nX-Requested-With: XMLHttpRequest`;
  verdictPane.replaceChildren(make("div", { className: "inspector-label-row", text: "Waiting for the verdict..." }));

  let result;
  try {
    result = await request;
  } catch (err) {
    if (!current()) return;
    setTimelineStep("step-inbound", "blocked");
    verdictPane.replaceChildren(make("span", { className: "text-orange", text: "No answer from the API." }));
    return;
  }
  const { status, headers, data } = result;
  const limited = status === 429;
  // A rate-limited request is refused on arrival and never reaches the decoder
  const steps = limited ? TIMELINE_STEPS.slice(0, 1) : TIMELINE_STEPS;
  for (const [index, id] of steps.entries()) {
    if (!current()) return;
    setTimelineStep(id, "active");
    if (!REDUCED_MOTION.matches) await pause(280);
    if (!current()) return;
    const last = index === steps.length - 1;
    setTimelineStep(id, last && status !== 200 ? "blocked" : "passed");
  }

  const rows = [];
  if (status === 200) {
    rows.push(
      detailRow("Verdict", "ALLOWED (200)", "text-green inspector-verdict"),
      detailRow("Request ID", headers.get("X-WAF-Request-ID") || "unknown"),
      detailRow("Mitigation", "None. No rule matched."),
      make("div", { className: "inspector-note", text: "The request reached the FastAPI route." })
    );
  } else if (status === 403) {
    rows.push(
      detailRow("Verdict", "BLOCKED (403)", "text-red inspector-verdict"),
      detailRow("Request ID", data.request_id),
      detailRow("Client IP", data.client_ip || "unknown"),
      make("div", { className: "preset-group-title", text: "Triggered Signatures" }),
      ...(data.violations || []).map((violation) => make("div", { className: "inspector-violation" }, [
        detailRow("Rule ID", violation.rule_id, "text-blue"),
        detailRow("Rule Name", violation.rule_name),
        make("div", { className: "inspector-label-row" }, [
          make("span", { className: "inspector-label", text: "Severity:" }),
          make("span", { className: `badge ${levelBadge(violation.threat_level)}`, text: violation.threat_level })
        ]),
        detailRow("Match", violation.matched_content)
      ]))
    );
  } else {
    rows.push(
      detailRow("Verdict", limited ? "RATE LIMITED (429)" : `HTTP ${status}`, "text-orange inspector-verdict"),
      make("div", { className: "inspector-note", text: limited ? "Too many requests from this address. Wait a minute." : "Unexpected answer from the API." })
    );
  }
  verdictPane.replaceChildren(...rows);
  live.refresh().catch(() => {});
}

// ── 5. REAL-TIME THREAT FEED (SSE) ───────────────────────────────────
let threatStreamSource = null;
let streamReconnectDelay = 1000;
let lastStreamActivity = Date.now();
let streamPulseChecker = null;

function initThreatStreamListener() {
  if (threatStreamSource) threatStreamSource.close();

  const source = new EventSource("/api/events/threats");
  threatStreamSource = source;

  source.onopen = () => {
    streamReconnectDelay = 1000;
    lastStreamActivity = Date.now();
    live.setStream(true);
    showStreamStatus("CONNECTED", "SOC console connection established. Live stream active.");
  };

  source.onerror = () => {
    if (source !== threatStreamSource) return;
    live.setStream(false);
    showStreamStatus("DISCONNECTED", `SSE connection disconnected. Reconnecting in ${streamReconnectDelay / 1000}s...`, true);
    source.close();
    setTimeout(initThreatStreamListener, streamReconnectDelay);
    streamReconnectDelay = Math.min(streamReconnectDelay * 2, 30000);
  };

  source.onmessage = (event) => {
    lastStreamActivity = Date.now();
    const data = JSON.parse(event.data);
    if (data.type !== "threat") return;
    appendThreatRow(data);
    fs.log([
      data.timestamp, data.threat_level.toUpperCase(), data.rule_id, data.client_ip, data.method, data.path, `"${data.rule_name}"`
    ].join(" "));
    pulseBrandMark();
  };

  // The server pings every 30 seconds so that a quiet stream is not mistaken for a dead one
  source.addEventListener("ping", () => {
    lastStreamActivity = Date.now();
  });

  if (!streamPulseChecker) {
    streamPulseChecker = setInterval(() => {
      if (Date.now() - lastStreamActivity > 45000) {
        console.warn("Threat stream heartbeat timeout. Re-establishing connection.");
        lastStreamActivity = Date.now();
        initThreatStreamListener();
      }
    }, 15000);
  }
}

function showStreamStatus(status, message, isError = false) {
  const tbody = byId("soc-threat-logs-body");
  // Only the latest connection state is useful
  tbody.querySelectorAll(".sys-msg-row").forEach((row) => row.remove());
  tbody.prepend(make("tr", { className: "sys-msg-row" }, [
    make("td", { colspan: "5", className: isError ? "text-orange" : "text-green", text: `[${status}] — ${message}` })
  ]));
}

function appendThreatRow(threat) {
  const tbody = byId("soc-threat-logs-body");
  const placeholder = byId("soc-empty-row");
  if (placeholder) placeholder.remove();

  const row = make("tr", {}, [
    make("td", { className: "soc-time", text: formatUtc(threat.timestamp) }),
    make("td", {}, [make("span", { className: `badge ${levelBadge(threat.threat_level)}`, text: threat.threat_level })]),
    make("td", { className: "text-blue soc-rule", text: threat.rule_id }),
    make("td", { text: threat.rule_name, title: `${threat.method} ${threat.path}` }),
    make("td", { className: "soc-ip", text: threat.client_ip })
  ]);
  tbody.prepend(row);

  if (canAnimate()) {
    gsap.fromTo(row,
      { opacity: 0, x: -10 },
      { opacity: 1, x: 0, duration: 0.35, ease: "power2.out" }
    );
  }

  // Keep log size bounded (max 50 rows in DOM)
  while (tbody.children.length > 50) tbody.lastElementChild.remove();
}

function formatUtc(isoString) {
  return new Date(isoString).toISOString().slice(0, 19).replace("T", " ");
}

function levelBadge(level) {
  return ["critical", "high", "medium", "low"].includes(level) ? `badge-${level}` : "badge-neutral";
}

// ── 6. RULE INTELLIGENCE EXPLORER ────────────────────────────────────
let allRules = [];

/** Call an admin endpoint with the stored key. A rejected key is removed. */
async function adminRequest(path) {
  const { status, data } = await api.json(path, { admin: true });
  if (status === 401) auth.set(null);
  if (status !== 200) throw new Error(typeof data.detail === "string" ? data.detail : `HTTP ${status}`);
  return data;
}

function showRulesMessage(text) {
  byId("rules-explorer-tbody").replaceChildren(make("tr", {}, [
    make("td", { colspan: "4", className: "rules-message", text })
  ]));
}

async function initRuleExplorer() {
  if (!auth.key) {
    allRules = [];
    showRulesMessage("[Admin authorization token is required to view signature assets. Enter token in the workspace below.]");
    return;
  }
  showRulesMessage("Syncing rule signatures from WAF storage...");
  try {
    allRules = (await adminRequest("/api/admin/rules")).rules;
    filterRulesExplorer();
  } catch (err) {
    if (auth.key) showRulesMessage(`[SYNC ERROR] Failed to fetch signatures: ${err.message}`);
  }
}

function filterRulesExplorer() {
  if (!allRules.length) return;
  const query = byId("rules-search-field").value.toLowerCase().trim();
  const severity = byId("rules-filter-severity").value;
  const matches = allRules.filter((rule) =>
    [rule.id, rule.name, rule.pattern].some((text) => text.toLowerCase().includes(query))
    && (severity === "all" || rule.threat_level === severity));

  if (!matches.length) {
    showRulesMessage("No rule signatures matched the active search filters.");
    return;
  }
  byId("rules-explorer-tbody").replaceChildren(...matches.map((rule) => make("tr", {}, [
    make("td", { className: "text-blue rule-id-col", text: rule.id }),
    make("td", { text: rule.name }),
    make("td", {}, [make("span", { className: `badge ${levelBadge(rule.threat_level)}`, text: rule.threat_level })]),
    make("td", { className: "rule-pattern-col", title: rule.pattern, text: rule.pattern })
  ])));
}

// ── 7. ADMINISTRATIVE CONTROLS ───────────────────────────────────────
function toggleAdminWorkspace() {
  const trigger = byId("admin-workspace-trigger");
  const active = trigger.classList.toggle("active");
  trigger.setAttribute("aria-expanded", String(active));
  byId("admin-expand-indicator").textContent = active ? "Collapse ▲" : "Expand ▼";
  byId("admin-workspace-body").classList.toggle("active", active);
}

function toggleAdminKeyVisibility() {
  const field = byId("admin-key-field");
  const hidden = field.type === "password";
  field.type = hidden ? "text" : "password";
  byId("btn-toggle-key-visible").textContent = hidden ? "Hide" : "Show";
}

function setKeyStatus(text, className) {
  const status = byId("admin-key-status");
  status.textContent = text;
  status.className = `admin-status-text ${className}`;
}

async function saveAdminKey() {
  const key = byId("admin-key-field").value.trim();
  if (!key) {
    auth.set(null);
    return;
  }
  setKeyStatus("Checking the key...", "");
  try {
    const { status, data } = await api.json("/api/admin/stats", { headers: { "X-Admin-Key": key } });
    if (status === 200) auth.set(key);
    else setKeyStatus(typeof data.detail === "string" ? data.detail : `The server answered HTTP ${status}.`, "text-red");
  } catch (err) {
    setKeyStatus("The key could not be checked.", "text-red");
  }
}

function syncAdminState() {
  const unlocked = Boolean(auth.key);
  byId("admin-key-field").value = auth.key || "";
  byId("admin-ops-controls").inert = !unlocked;
  if (unlocked) setKeyStatus("✓ Authentication token loaded from storage.", "text-green");
  else setKeyStatus("No credentials loaded. Features require X-Admin-Key configuration.", "text-orange");
  initRuleExplorer();
  refreshBlocklistTable();
}

async function refreshBlocklistTable() {
  let ips = [];
  let message = "No active perimeter address blocks.";
  if (auth.key) {
    try {
      ips = (await adminRequest("/api/admin/blocklist")).blocked_ips;
    } catch (err) {
      message = `Blocklist could not be loaded: ${err.message}`;
    }
  }
  byId("admin-blocklist-tbody").replaceChildren(...(ips.length ? ips.map((ip) => {
    const button = make("button", { type: "button", className: "btn btn-danger btn-small", text: "Unblock", "aria-label": `Unblock ${ip}` });
    button.addEventListener("click", () => terminals.admin.run(`waf unblock ${shellQuote(ip)}`));
    return make("tr", {}, [
      make("td", { text: ip }),
      make("td", { text: "Manual Firewall Ban" }),
      make("td", { style: "text-align: right;" }, [button])
    ]);
  }) : [make("tr", {}, [make("td", { colspan: "3", className: "table-message", text: message })])]));
}

/** Quote a form value so that the terminal reads it as one plain argument. */
function shellQuote(text) {
  return /^[\w.:-]+$/.test(text) ? text : `'${text.replace(/'/g, "'\\''")}'`;
}

function blockIPAddress() {
  const ipField = byId("admin-block-ip-addr");
  const reasonField = byId("admin-block-ip-reason");
  const ip = ipField.value.trim();
  if (!ip) {
    ipField.focus();
    return;
  }
  const reason = reasonField.value.trim();
  terminals.admin.run(`waf block ${shellQuote(ip)}${reason ? ` ${shellQuote(reason)}` : ""}`);
  ipField.value = "";
  reasonField.value = "";
}

function initAdmin() {
  auth.addEventListener("change", syncAdminState);
  live.addEventListener("blocklist", refreshBlocklistTable);
  for (const button of document.querySelectorAll("[data-admin-command]")) {
    button.addEventListener("click", () => terminals.admin.run(button.dataset.adminCommand));
  }
  syncAdminState();
}

// ── 8. ANTIGRAVITY CONTROLLER ────────────────────────────────────────
async function toggleGravityState() {
  const gravity = byId("sb-gravity-val");
  const log = (text) => terminals.admin.print(text, "term-dim");

  if (document.body.classList.contains("zero-gravity")) {
    document.body.classList.remove("zero-gravity");
    gravity.textContent = "9.8 m/s²";
    gravity.className = "";
    log("waf gravity --enable\nGravity restored to Earth Standard (9.80665 m/s²).\n");
    return;
  }

  log("waf gravity --disable\nRequesting physics override signature...\n");
  try {
    const { data } = await api.json("/api/gravity?code=1807", { headers: { "X-Antigravity": "true" } });
    if (data.status !== "disabled 🚀") return;
    document.body.classList.add("zero-gravity");
    gravity.textContent = "ZERO-G 🚀";
    gravity.className = "text-green";
    log(`[SUCCESS] Antigravity activated.\nMessage: "${data.message}"\nReference: ${data.reference}\n`);
  } catch (err) {
    log(`[ERROR] Antigravity authorization failed: ${err.message}\n`);
  }
}

// ── 9. SETUP ─────────────────────────────────────────────────────────
function initMobileMenu() {
  const button = byId("menu-toggle-btn");
  const overlay = byId("mobile-nav-overlay");
  const setOpen = (open) => {
    overlay.classList.toggle("active", open);
    button.setAttribute("aria-expanded", String(open));
  };
  button.addEventListener("click", () => setOpen(!overlay.classList.contains("active")));
  overlay.addEventListener("click", (event) => {
    if (event.target.closest("a")) setOpen(false);
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && overlay.classList.contains("active")) {
      setOpen(false);
      button.focus();
    }
  });
}

function initClock() {
  const tick = () => { byId("sb-time").textContent = `${new Date().toISOString().slice(11, 19)} UTC`; };
  tick();
  setInterval(tick, 1000);
}

// Deferred script: the document is parsed
initBootScreen();
initMobileMenu();
initClock();
initMetrics();
initTerminals();
initSandbox();
initAdmin();
initDashboardAnimations();
runStartupChecks();

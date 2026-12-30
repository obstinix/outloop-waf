/**
 * OUTLOOP WAF — dashboard logic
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
  status.textContent = ok ? "ready" : "failed";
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
      if (!data.version) throw new Error("No version");
    },
    rules: refreshStats,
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
    ? "Admin key loaded. Try `waf rules` or `waf blocklist`.\n"
    : "No admin key. Run `waf login`, or enter the key above.\n", "term-dim"));
}

// ── 3. STATISTICS ────────────────────────────────────────────────────
const SYNC_INTERVAL = 15000;
const samples = [];
const shownNumbers = {};

function setConnection(id, state, text) {
  const element = byId(id);
  element.dataset.state = state;
  element.textContent = text;
}

function countTo(id, value) {
  const el = byId(id);
  const from = shownNumbers[id] || 0;
  shownNumbers[id] = value;
  if (from !== value && canAnimate()) {
    gsap.to({ value: from }, {
      value,
      duration: 0.8,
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

function renderStats() {
  const { stats } = live;
  countTo("stat-req-val", stats.requests_analyzed);
  countTo("stat-blocked-val", stats.blocked_requests);
  countTo("stat-ips-val", stats.blocked_ips);
  countTo("stat-rules-val", stats.total_rules);

  // Compare with the sample taken about 15 seconds ago, however often we refresh
  const now = Date.now();
  samples.push({ time: now, stats });
  while (samples.length > 1 && now - samples[1].time >= SYNC_INTERVAL - 500) samples.shift();
  const before = samples[0].stats;
  for (const [id, field] of [["req", "requests_analyzed"], ["blocked", "blocked_requests"]]) {
    const change = Math.max(0, stats[field] - before[field]);
    byId(`stat-${id}-note`).textContent = change ? `${change} in the last 15 seconds` : "None in the last 15 seconds";
  }
  const levels = ["critical", "high", "medium", "low"];
  byId("stat-rules-note").textContent = levels
    .filter((level) => stats.rules_by_level[level]).map((level) => `${stats.rules_by_level[level]} ${level}`).join(", ");
  byId("stat-ips-note").textContent = stats.backend === "redis" ? "Stored in Redis" : "Kept in memory until restart";

  const total = stats.total_rules || 1;
  for (const level of levels) {
    const count = stats.rules_by_level[level];
    byId(`level-count-${level}`).textContent = count;
    byId(`level-bar-${level}`).style.transform = `scaleX(${count / total})`;
  }
}

/** Load the statistics. On failure say so, and keep the last numbers if there are any. */
async function refreshStats() {
  try {
    await live.refresh();
    setConnection("api-connection", "ok", "Connected");
  } catch (err) {
    setConnection("api-connection", "error", "API not reachable");
    for (const id of ["req", "blocked", "rules", "ips"]) {
      byId(`stat-${id}-note`).textContent = live.stats ? "Not updated, trying again" : "Not available, trying again";
    }
    throw err;
  }
}

function initStats() {
  live.addEventListener("stats", renderStats);
  setInterval(() => refreshStats().catch(() => {}), SYNC_INTERVAL);
}

// ── 4. PAYLOAD SANDBOX ───────────────────────────────────────────────
const STEPS = ["step-limit", "step-address", "step-decode", "step-rules", "step-verdict"];
let inspection = 0;

function initSandbox() {
  const element = byId("sandbox-terminal");
  const terminal = terminals.sandbox;
  const presets = [...document.querySelectorAll("[data-preset]")];
  const press = (current) => presets.forEach((button) => button.setAttribute("aria-pressed", String(button === current)));

  element.addEventListener("term:input", (event) => {
    byId("sandbox-char-count").textContent = `${event.detail.value.length} / ${window.Outloop.MAX_PAYLOAD}`;
  });
  element.addEventListener("waf:inspect", (event) => showInspection(event.detail));

  byId("btn-inspect").addEventListener("click", () => {
    const text = terminal.value;
    if (text.trim()) terminal.run(text, { mode: "inspect" });
    terminal.focus();
  });

  const payloads = fetch(document.querySelector('meta[name="sandbox-payloads"]').content).then((res) => {
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return res.json();
  });
  payloads.catch(() => presets.forEach((button) => { button.disabled = true; }));
  for (const button of presets) {
    button.addEventListener("click", async () => {
      press(button);
      terminal.run((await payloads).find(({ key }) => key === button.dataset.preset).payload, { mode: "inspect" });
    });
  }

  // "Try it" in the list of attacks
  for (const button of document.querySelectorAll("[data-try]")) {
    button.addEventListener("click", () => {
      press(null);
      byId("playground").scrollIntoView({ behavior: REDUCED_MOTION.matches ? "auto" : "smooth" });
      terminal.run(button.closest(".attack").querySelector(".attack-payload").textContent, { mode: "inspect" });
      terminal.focus();
    });
  }
}

const detail = (label, value, className) => [make("dt", { text: label }), make("dd", { text: value, className })];
const levelTag = (level) => make("span", { className: `level-tag level-${level}`, text: level });

function showVerdict(...content) {
  byId("verdict-pane").replaceChildren(make("h4", { text: "Verdict" }), ...content);
}

/** Walk through the checks for one inspection and list what the API answered. */
async function showInspection({ payload, request }) {
  const run = ++inspection;
  const current = () => run === inspection;
  const setStep = (id, state) => { byId(id).dataset.state = state; };

  STEPS.forEach((id) => setStep(id, ""));
  setStep(STEPS[0], "active");
  byId("request-pane").textContent =
    `GET /api/secure/test?payload=${encodeURIComponent(payload)}\nHost: ${location.host}\nX-Requested-With: XMLHttpRequest`;
  showVerdict(make("p", { className: "empty", text: "Waiting for the answer" }));

  let result;
  try {
    result = await request;
  } catch (err) {
    if (!current()) return;
    setStep(STEPS[0], "blocked");
    showVerdict(make("p", { className: "error", text: "The API did not answer. Check your connection and try again." }));
    return;
  }
  const { status, headers, data } = result;
  const limited = status === 429;
  // A rate-limited request is refused at the first check
  const passed = limited ? STEPS.slice(0, 1) : STEPS;
  for (const [index, id] of passed.entries()) {
    if (!current()) return;
    setStep(id, "active");
    if (!REDUCED_MOTION.matches) await pause(180);
    if (!current()) return;
    setStep(id, index === passed.length - 1 && status !== 200 ? "blocked" : "passed");
  }

  if (status === 200) {
    showVerdict(
      make("p", { className: "verdict text-green", text: "Allowed (200)" }),
      make("p", { text: "No rule matched, so the request reached its route." }),
      make("dl", { className: "details" }, detail("Request ID", headers.get("X-WAF-Request-ID") || "not sent"))
    );
  } else if (status === 403) {
    showVerdict(
      make("p", { className: "verdict text-red", text: "Blocked (403)" }),
      make("dl", { className: "details" }, [
        ...detail("Request ID", data.request_id), ...detail("Your address", data.client_ip || "not sent")
      ]),
      make("ul", { className: "violations" }, (data.violations || []).map((violation) => make("li", {}, [
        make("div", {}, [make("code", { text: violation.rule_id }), levelTag(violation.threat_level)]),
        make("p", { text: violation.rule_name }),
        make("p", {}, [document.createTextNode("Matched "), make("code", { text: violation.matched_content })])
      ])))
    );
  } else {
    showVerdict(make("p", {
      className: "error",
      text: limited ? "Too many requests from your address (429). Wait a minute and try again." : `Unexpected answer: HTTP ${status}.`
    }));
  }
  refreshStats().catch(() => {});
}

// ── 5. THREAT STREAM (SSE) ───────────────────────────────────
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
    setConnection("stream-connection", "ok", "Connected");
  };

  source.onerror = () => {
    if (source !== threatStreamSource) return;
    live.setStream(false);
    setConnection("stream-connection", "error", `Disconnected, trying again in ${streamReconnectDelay / 1000} s`);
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

function appendThreatRow(threat) {
  const rows = byId("threat-rows");
  rows.querySelector(".empty")?.closest("tr").remove();
  const row = make("tr", {}, [
    make("td", { className: "nowrap", text: formatUtc(threat.timestamp) }),
    make("td", {}, [levelTag(threat.threat_level)]),
    make("td", { className: "nowrap" }, [make("code", { text: threat.rule_id })]),
    make("td", { text: threat.rule_name, title: `${threat.method} ${threat.path}` }),
    make("td", {}, [make("code", { text: threat.client_ip })])
  ]);
  rows.prepend(row);
  if (canAnimate()) {
    gsap.fromTo(row, { opacity: 0, x: -10 }, { opacity: 1, x: 0, duration: 0.35, ease: "power2.out", clearProps: "all" });
  }
  while (rows.children.length > 50) rows.lastElementChild.remove();
}

function formatUtc(isoString) {
  return new Date(isoString).toISOString().slice(0, 19).replace("T", " ");
}

// ── 6. RULE LIST ─────────────────────────────────────────────────────
let allRules = [];

/** Call an admin endpoint with the stored key. A rejected key is removed. */
async function adminRequest(path) {
  const { status, data } = await api.json(path, { admin: true });
  if (status === 401) auth.set(null);
  if (status !== 200) throw new Error(typeof data.detail === "string" ? data.detail : `HTTP ${status}`);
  return data;
}

/** One table row across all columns: an empty, loading or error state, with an optional button. */
function messageRow(columns, message, action, className = "empty") {
  const cell = make("td", { colspan: String(columns), className }, [make("p", {}, [message].flat())]);
  if (action) {
    const button = make("button", { type: "button", className: "btn btn-secondary", text: action.label });
    button.addEventListener("click", action.run);
    cell.append(button);
  }
  return make("tr", {}, [cell]);
}

const showRules = (...rows) => byId("rules-rows").replaceChildren(...rows);

async function loadRules() {
  const filters = [byId("rules-search-field"), byId("rules-filter-severity")];
  allRules = [];
  filters.forEach((filter) => { filter.disabled = true; });
  if (!auth.key) {
    showRules(messageRow(4,
      ["The patterns need the admin key. For the names, run ", make("code", { text: "cat /etc/outloop/rules.conf" }), " in a terminal."],
      { label: "Enter the key", run: () => openAdmin(byId("admin-key-field")) }));
    return;
  }
  showRules(messageRow(4, "Loading the rules"));
  try {
    allRules = (await adminRequest("/api/admin/rules")).rules;
    filters.forEach((filter) => { filter.disabled = false; });
    filterRules();
  } catch (err) {
    if (auth.key) showRules(messageRow(4, `The rules could not be loaded: ${err.message}`, { label: "Try again", run: loadRules }, "empty error"));
  }
}

function filterRules() {
  const query = byId("rules-search-field").value.toLowerCase().trim();
  const level = byId("rules-filter-severity").value;
  const matches = allRules.filter((rule) =>
    [rule.id, rule.name, rule.pattern].some((text) => text.toLowerCase().includes(query))
    && (level === "all" || rule.threat_level === level));
  showRules(...(matches.length ? matches.map((rule) => make("tr", {}, [
    make("td", { className: "nowrap" }, [make("code", { text: rule.id })]),
    make("td", { text: rule.name }),
    make("td", {}, [levelTag(rule.threat_level)]),
    make("td", { className: "pattern" }, [make("code", { text: rule.pattern })])
  ])) : [messageRow(4, "No rule matches this search.")]));
}

function initRules() {
  byId("rules-search-field").addEventListener("input", filterRules);
  byId("rules-filter-severity").addEventListener("change", filterRules);
}

// ── 7. ADMIN WORKSPACE ───────────────────────────────────────────────
function setAdminOpen(open) {
  byId("admin-toggle").setAttribute("aria-expanded", String(open));
  byId("admin-toggle-label").textContent = open ? "Close" : "Open";
  byId("admin-body").hidden = !open;
}

function openAdmin(focusOn) {
  setAdminOpen(true);
  byId("admin").scrollIntoView({ behavior: REDUCED_MOTION.matches ? "auto" : "smooth" });
  focusOn.focus({ preventScroll: true });
}

function setKeyStatus(text, className = "") {
  const status = byId("admin-key-status");
  status.textContent = text;
  status.className = `form-status ${className}`.trim();
}

async function saveKey(event) {
  event.preventDefault();
  const key = byId("admin-key-field").value.trim();
  if (!key) {
    setKeyStatus("Enter the key first.", "error");
    return;
  }
  setKeyStatus("Checking the key");
  try {
    const { status, data } = await api.json("/api/admin/stats", { headers: { "X-Admin-Key": key } });
    if (status === 200) auth.set(key);
    else setKeyStatus(`${typeof data.detail === "string" ? data.detail : `HTTP ${status}`}. The key was not saved.`, "error");
  } catch (err) {
    setKeyStatus("The API did not answer, so the key was not saved.", "error");
  }
}

function syncAdminState() {
  const unlocked = Boolean(auth.key);
  byId("admin-key-field").value = auth.key || "";
  byId("admin-controls").inert = !unlocked;
  byId("btn-remove-key").hidden = !unlocked;
  setKeyStatus(unlocked ? "Key saved in this browser." : "No key saved.", unlocked ? "text-green" : "");
  loadRules();
  loadBlocklist();
}

async function loadBlocklist() {
  const show = (...rows) => byId("blocklist-rows").replaceChildren(...rows);
  if (!auth.key) {
    show(messageRow(2, "Save the admin key to see the list."));
    return;
  }
  try {
    const { blocked_ips: ips } = await adminRequest("/api/admin/blocklist");
    if (!ips.length) {
      show(messageRow(2, "No address is blocked."));
      return;
    }
    show(...ips.sort().map((ip) => {
      const button = make("button", { type: "button", className: "btn btn-danger", text: "Unblock", "aria-label": `Unblock ${ip}` });
      button.addEventListener("click", () => terminals.admin.run(`waf unblock ${shellQuote(ip)}`));
      return make("tr", {}, [make("td", {}, [make("code", { text: ip })]), make("td", { className: "actions" }, [button])]);
    }));
  } catch (err) {
    if (auth.key) show(messageRow(2, `The list could not be loaded: ${err.message}`, { label: "Try again", run: loadBlocklist }, "empty error"));
  }
}

/** Quote a form value so that the terminal reads it as one plain argument. */
function shellQuote(text) {
  return /^[\w.:-]+$/.test(text) ? text : `'${text.replace(/'/g, "'\\''")}'`;
}

function blockAddress(event) {
  event.preventDefault();
  const reason = byId("block-reason").value.trim();
  terminals.admin.run(`waf block ${shellQuote(byId("block-ip").value.trim())}${reason ? ` ${shellQuote(reason)}` : ""}`);
  event.target.reset();
}

function initAdmin() {
  const field = byId("admin-key-field");
  auth.addEventListener("change", syncAdminState);
  live.addEventListener("blocklist", loadBlocklist);
  byId("admin-toggle").addEventListener("click", () => setAdminOpen(byId("admin-body").hidden));
  byId("key-form").addEventListener("submit", saveKey);
  byId("btn-remove-key").addEventListener("click", () => auth.set(null));
  byId("btn-show-key").addEventListener("click", (event) => {
    const show = field.type === "password";
    field.type = show ? "text" : "password";
    event.target.textContent = show ? "Hide" : "Show";
    event.target.setAttribute("aria-pressed", String(show));
  });
  byId("block-form").addEventListener("submit", blockAddress);
  for (const button of document.querySelectorAll("[data-admin-command]")) {
    button.addEventListener("click", () => terminals.admin.run(button.dataset.adminCommand));
  }
  if (location.hash === "#admin") setAdminOpen(true);
  syncAdminState();
}

// ── 8. SETUP ─────────────────────────────────────────────────────────
document.addEventListener("outloop:gravity", ({ detail: answer }) => {
  terminals.admin.print(`${answer.message}${answer.reference ? ` (${answer.reference})` : ""}\n`, "term-dim");
});

// Deferred script: the document is parsed
initBootScreen();
initStats();
initTerminals();
initSandbox();
initRules();
initAdmin();
initDashboardAnimations();
runStartupChecks();

const main = document.querySelector("#main"), status = document.querySelector("#status");
const STOPPED = new Set(["blocked", "limited", "denied", "refused", "failed"]);
const WORDS = {passed: "Passed", flagged: "Flagged", blocked: "Blocked", limited: "Rate limited", denied: "Denied", refused: "Refused", failed: "Failed"};
const MEANS = {
  passed: "Reached the application", flagged: "Reached the application, but would have been stopped or was not inspected", blocked: "Matched the rules", limited: "Came too fast",
  denied: "Address is on a deny list", refused: "Not valid HTTP, too large, or not supported", failed: "The application or the visitor broke off",
};
let token = location.hash.length > 24 ? location.hash.slice(1) : sessionStorage.getItem("token") || "";
let state, rules = [], entries = [], paused = false, show = "all", words = "", open = "", draft = "GET /search?q=1' or 1=1-- HTTP/1.1\nHost: shop.test\n";
if (location.hash.length > 24) { sessionStorage.setItem("token", token); history.replaceState(null, "", "#traffic"); }

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else if (key in node && key !== "list" && key !== "form") node[key] = value;
    else node.setAttribute(key, value);
  }
  node.append(...children.flat(Infinity).filter(c => c !== null && c !== undefined && c !== false));
  return node;
}

async function api(path, options = {}) {
  let response;
  try {
    response = await fetch(path, {...options, headers: {Authorization: `Bearer ${token}`, "Content-Type": "application/json"}});
  } catch { throw new Error("Outloop is not answering. Is it still running?"); }
  if (response.status === 401) { askForToken(); throw new Error("401"); }
  if (!response.ok) throw new Error((await response.json()).error);
  return response;
}
const get = async path => (await api(path)).json();
const post = async (path, data) => (await api(path, {method: "POST", body: JSON.stringify(data)})).json();

function askForToken() {
  const field = el("input", {type: "password", autocomplete: "off", required: true, id: "token"});
  main.replaceChildren(el("form", {className: "gate", onsubmit: event => { event.preventDefault(); token = field.value.trim(); sessionStorage.setItem("token", token); start(); }},
    el("h1", {}, "Open the console"), el("p", {}, "Outloop printed a link when it started. Open that link, or paste the part after the # here."),
    el("div", {className: "bar"}, el("label", {htmlFor: "token"}, "Token", field), el("button", {className: "main"}, "Open"))));
  field.focus();
}

const clock = time => new Date(time * 1000).toLocaleTimeString([], {hour12: false});
const number = n => n.toLocaleString();

// Traffic

function matches(e) {
  if (show === "stopped" ? !STOPPED.has(e.outcome) : show !== "all" && e.outcome !== show) return false;
  return !words || `${e.client} ${e.method} ${e.target} ${e.outcome} ${e.reason} ${e.id} ${e.hits.map(h => h.rule).join(" ")}`.toLowerCase().includes(words);
}

function row(e, fresh = false) {
  const stopped = STOPPED.has(e.outcome), expanded = open === e.id;
  const answer = stopped ? (e.outcome === "blocked" ? e.hits[0].rule : WORDS[e.outcome]) : e.outcome === "flagged" ? `${e.status} flagged` : String(e.status);
  const item = el("li", {className: `entry ${stopped ? "stopped" : e.outcome}${fresh ? " new" : ""}`},
    el("button", {"aria-expanded": String(expanded), onclick: () => { open = expanded ? "" : e.id; const next = row(e); item.replaceWith(next); next.querySelector("button").focus(); }},
      el("span", {className: "time dim"}, clock(e.time)), el("span", {className: "client dim"}, e.client), el("span", {}, e.method), el("span", {className: "target"}, e.target),
      el("span", {className: "answer"}, answer, el("span", {className: "ms dim"}, stopped ? "" : `  ${e.total_ms} ms`))));
  if (expanded) item.append(detail(e));
  return item;
}

function hitTable(hits) {
  return el("div", {className: "scroll", tabIndex: 0, role: "region", ariaLabel: "Matched rules"}, el("table", {},
    el("thead", {}, el("tr", {}, ["Rule", "Where", "What it matched", "Score"].map((t, i) => el("th", {scope: "col", className: i === 3 ? "n" : ""}, t)))),
    el("tbody", {}, hits.map(h => el("tr", {}, el("td", {}, h.rule, el("br"), el("span", {className: "dim"}, h.about)), el("td", {}, h.name && h.name !== h.place ? `${h.place}: ${h.name}` : h.place), el("td", {}, h.match ? el("mark", {}, h.match) : "nothing sent"), el("td", {className: "n"}, String(h.score)))))));
}

function detail(e) {
  const note = el("p", {role: "status"});
  const act = (label, work) => el("button", {onclick: async () => { try { note.className = ""; note.textContent = await work(); } catch (error) { note.className = "error"; note.textContent = error.message; } }}, label);
  const path = e.target.split("?")[0], worst = e.hits[0];
  return el("div", {className: "detail"},
    el("dl", {}, [["Request", `${e.method} ${e.target}`], ["Result", `${WORDS[e.outcome]}, ${e.status}${e.reason ? `: ${e.reason}` : ""}`], ["Number", e.id], ["From", e.client], ["Browser", e.agent || "not given"], ["Inspected in", `${e.inspect_ms} ms`]]
      .map(([k, v]) => [el("dt", {}, k), el("dd", {}, v)])),
    e.hits.length ? hitTable(e.hits) : null,
    el("div", {className: "bar"},
      worst && act("Copy an exclusion for this", async () => {
        await navigator.clipboard.writeText(e.hits.map(h => `[[exclude]]\nrule = ${JSON.stringify(h.rule)}\npath = ${JSON.stringify(path)}${h.name ? `\nfield = ${JSON.stringify(h.name)}` : ""}\n`).join("\n"));
        return "Copied. Add it to outloop.toml and restart Outloop. Only do this if the request was harmless.";
      }),
      act("Block this address for an hour", async () => { await post("api/bans", {ip: e.client, minutes: 60}); return `${e.client} is blocked for an hour. Undo it under Settings.`; }),
      el("button", {onclick: () => { draft = `${e.method} ${e.target} HTTP/1.1\nHost: shop.test\n`; location.hash = "try"; }}, "Open in Try a request")),
    note);
}

function traffic() {
  const list = el("ol", {className: "log", id: "log"});
  const chips = [["all", "All"], ["stopped", "Stopped"], ["flagged", "Flagged"], ["passed", "Passed"]].map(([key, label]) => el("button", {"aria-pressed": String(show === key), onclick: () => { show = key; render(); main.querySelector('[aria-pressed="true"]').focus(); }}, label));
  const search = el("input", {type: "search", placeholder: "Address, path, rule or number", ariaLabel: "Search the log", value: words, oninput: event => { words = event.target.value.toLowerCase(); fill(); }});
  main.replaceChildren(el("h1", {}, "Traffic"), el("p", {className: "dim"}, `Visitors connect on ${state.listen}. What gets past the line reaches ${state.upstream}.`),
    el("div", {className: "bar"}, chips, search, el("button", {"aria-pressed": String(paused), onclick: event => { paused = !paused; event.target.setAttribute("aria-pressed", String(paused)); event.target.textContent = paused ? "Paused" : "Pause"; if (!paused) fill(); }}, paused ? "Paused" : "Pause")),
    el("div", {className: "ends", ariaHidden: "true"}, el("span", {}, "Request"), el("span", {}, "Answer")), list, el("p", {id: "empty", className: "dim"}));
  fill();
}

function fill() {
  const list = document.querySelector("#log");
  if (!list) return;
  const found = entries.filter(matches).slice(-300).reverse();
  list.replaceChildren(...found.map(e => row(e)));
  document.querySelector("#empty").textContent = found.length ? "" : entries.length ? "Nothing in the log matches this." : `No requests yet. Open http://${state.listen}/ in another tab and they appear here.`;
}

// Rules

function rulesPage() {
  const counts = Object.fromEntries(state.rules), list = el("div");
  const draw = filter => list.replaceChildren(...rules.filter(r => `${r.id} ${r.group} ${r.about}`.toLowerCase().includes(filter)).map(r => el("details", {className: `rule${r.active ? "" : " off"}`},
    el("summary", {}, el("span", {}, r.id), el("span", {className: "about"}, r.about), el("span", {className: "hits n"}, counts[r.id] ? `${number(counts[r.id])} hits` : "no hits"), el("span", {className: "n"}, `+${r.score}`)),
    el("div", {}, el("dl", {}, [["Looks in", r.in.join(", ")], ["Level", r.active ? String(r.level) : `${r.level}, switched off at level ${state.level}`], ["Pattern", r.pattern || "Checked in code, not by a pattern"]].map(([k, v]) => [el("dt", {}, k), el("dd", {}, v)]))))));
  main.replaceChildren(el("h1", {}, "Rules"), el("p", {}, `Each rule adds its score to the request. At ${state.threshold} the request is ${state.mode === "block" ? "blocked" : "flagged"}.`),
    el("div", {className: "bar"}, el("input", {type: "search", placeholder: "Search rules", ariaLabel: "Search rules", oninput: event => draw(event.target.value.toLowerCase())})), list);
  draw("");
}

// Try a request

function tryPage() {
  const field = el("textarea", {rows: 9, value: draft, spellcheck: false, id: "raw"}), out = el("div", {role: "status"});
  const run = async () => {
    draft = field.value;
    try {
      const r = await post("api/try", {request: draft});
      out.replaceChildren(el("p", {className: `verdict ${r.blocked ? "stop" : "ok"}`}, r.blocked ? `Stopped with a score of ${r.score}` : `Passes with a score of ${r.score}`), el("p", {className: "dim"}, `The limit is ${r.threshold}. This took ${r.ms} ms.`),
        r.hits.length ? hitTable(r.hits) : "", el("h2", {}, "How Outloop read it"),
        el("div", {className: "scroll", tabIndex: 0, role: "region", ariaLabel: "Fields"}, el("table", {}, el("thead", {}, el("tr", {}, ["Where", "Name", "After decoding"].map(t => el("th", {scope: "col"}, t)))), el("tbody", {}, r.fields.map(f => el("tr", {}, el("td", {}, f.place), el("td", {}, f.name), el("td", {}, el("pre", {}, f.decoded))))))));
    } catch (error) { if (error.message !== "401") out.replaceChildren(el("p", {className: "error"}, error.message)); }
  };
  main.replaceChildren(el("h1", {}, "Try a request"), el("p", {}, "Type a request and see what the rules make of it. It is only inspected. Nothing is sent to the application."),
    el("label", {htmlFor: "raw"}, "Request line, headers, empty line, body"), field,
    el("div", {className: "bar"}, el("button", {className: "main", onclick: run}, "Inspect"),
      [["SQL", "GET /search?q=%27%20UNION/**/SELECT%20email,password%20FROM%20users-- HTTP/1.1\nHost: shop.test\n"], ["Script in JSON", 'POST /review HTTP/1.1\nHost: shop.test\nContent-Type: application/json\n\n{"text":"\\u003cimg src=x onerror=alert(1)\\u003e"}'], ["Harmless", 'POST /review HTTP/1.1\nHost: shop.test\nContent-Type: application/json\n\n{"text":"It\'s great; I\'d select it again from the union of all mugs."}']]
        .map(([label, text]) => el("button", {onclick: () => { field.value = text; run(); }}, label))), out);
}

// Numbers

const NS = "http://www.w3.org/2000/svg";
function svg(tag, attributes, ...children) { const node = document.createElementNS(NS, tag); for (const [k, v] of Object.entries(attributes)) node.setAttribute(k, v); node.append(...children); return node; }

function chart(minutes) {
  const sums = minutes.map(m => { const all = Object.entries(m).filter(([k]) => k !== "minute"); const stopped = all.filter(([k]) => STOPPED.has(k)).reduce((s, [, v]) => s + v, 0); return {minute: m.minute, stopped, through: all.reduce((s, [, v]) => s + v, 0) - stopped}; });
  const top = Math.max(4, ...sums.map(s => s.stopped + s.through)), H = 160, W = 720, step = W / 60;
  const drawing = svg("svg", {class: "chart", viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": `Requests per minute in the last hour, at most ${top}`, preserveAspectRatio: "none"});
  for (const share of [0, .5, 1]) drawing.append(svg("line", {x1: 0, x2: W, y1: H - share * (H - 10), y2: H - share * (H - 10), stroke: "#4a3f2c", "vector-effect": "non-scaling-stroke"}));
  sums.forEach((s, i) => {
    const a = s.through / top * (H - 10), b = s.stopped / top * (H - 10), group = svg("g", {}, svg("title", {}, `${clock(s.minute)}: ${s.through} let through, ${s.stopped} stopped`));
    group.append(svg("rect", {x: i * step, y: 0, width: step, height: H, fill: "transparent"}));
    if (a) group.append(svg("rect", {x: i * step + 1, y: H - a, width: step - 2, height: a, fill: "#b3a384"}));
    if (b) group.append(svg("rect", {x: i * step + 1, y: H - a - b - (a ? 2 : 0), width: step - 2, height: b, fill: "#ff7a66"}));
    drawing.append(group);
  });
  return el("div", {}, el("p", {className: "top dim"}, `${number(top)} a minute`), drawing, el("p", {className: "span dim"}, el("span", {}, clock(sums[0].minute)), el("span", {}, "now")));
}

const meter = (label, value, top, calm = false) => el("div", {className: `meter${calm ? " calm" : ""}`}, el("span", {}, label), el("i", {style: `width:${value / top * 100}%`}), el("span", {className: "n"}, number(value)));

function numbers() {
  const total = Object.values(state.outcomes).reduce((a, b) => a + b, 0);
  const heading = [el("h1", {}, "Numbers"), el("p", {className: "dim"}, `Counted since Outloop started, ${new Date(state.started * 1000).toLocaleString()}. They start again when it does.`)];
  if (!total) { main.replaceChildren(...heading, el("p", {}, "No requests yet.")); return; }
  const topRule = Math.max(1, ...state.rules.map(r => r[1])), topTime = Math.max(1, ...state.latency.map(l => l[1]));
  main.replaceChildren(...heading, el("h2", {}, "Requests per minute, last hour"), el("div", {className: "key"}, el("span", {}, el("i", {style: "background:#b3a384"}), "Let through"), el("span", {}, el("i", {style: "background:#ff7a66"}), "Stopped")), chart(state.minutes),
    el("div", {className: "two"},
      el("section", {}, el("h2", {}, "What happened"), el("table", {}, el("tbody", {}, Object.entries(state.outcomes).map(([k, v]) => el("tr", {}, el("th", {scope: "row"}, WORDS[k]), el("td", {}, MEANS[k]), el("td", {className: "n"}, number(v))))))),
      el("section", {}, el("h2", {}, "Rules that matched"), state.rules.length ? state.rules.slice(0, 12).map(([k, v]) => meter(k, v, topRule)) : el("p", {}, "None so far."),
        el("h2", {}, "Time spent inspecting"), state.latency.map(([k, v], i) => meter(k === "more" ? "over 1000 ms" : `${i ? state.latency[i - 1][0] : 0} to ${k} ms`, v, topTime, true)))));
}

// Settings

function settings() {
  const note = el("p", {role: "status"}), ip = el("input", {id: "ip", required: true, placeholder: "203.0.113.7"}), minutes = el("select", {id: "for"}, [[60, "1 hour"], [1440, "1 day"], [10080, "7 days"]].map(([v, t]) => el("option", {value: v}, t)));
  const attempt = async work => { try { await work(); state = await get("api/state"); settings(); } catch (error) { note.className = "error"; note.textContent = error.message; } };
  const mode = (value, label) => el("button", {"aria-pressed": String(state.mode === value), onclick: () => attempt(() => post("api/mode", {mode: value}))}, label);
  const facts = [["Protects", state.upstream], ["Listens on", state.listen], ["Stops at a score of", state.threshold], ["Rule level", state.level], ["If inspection fails", state.on_error === "block" ? "refuse the request" : "let it through"], ["Body over the limit", `${state.on_oversized === "block" ? "refused" : "passed without inspection"}, limit ${number(state.body_bytes)} bytes`],
    ["Longest inspection", `${state.inspect_seconds} s`], ["Longest wait for the application", `${state.upstream_seconds} s`], ["Rate limit", state.per_second ? `${state.per_second} a second, bursts of ${state.burst}` : "off"], ["Denied networks", state.deny.join(", ") || "none"], ["Trusted proxies", state.trusted_proxies.join(", ") || "none"], ["Log", state.log_file || "off"],
    ["Exclusions", state.exclusions.map(e => [e.rule, e.path && `under ${e.path}`, e.field && `in ${e.field}`].filter(Boolean).join(" ")).join("; ") || "none"]];
  main.replaceChildren(el("h1", {}, "Settings"), el("h2", {}, "Mode"), el("p", {}, state.mode === "block" ? "Attacks are refused." : "Everything is let through. Requests that would be refused are flagged in the log."),
    el("div", {className: "bar"}, mode("block", "Block"), mode("monitor", "Monitor only")), el("p", {className: "dim"}, "This lasts until Outloop restarts. The lasting setting is mode in outloop.toml."), note,
    el("h2", {}, "Blocked addresses"), state.bans.length ? el("table", {}, el("tbody", {}, state.bans.map(b => el("tr", {}, el("td", {}, b.ip), el("td", {}, `until ${new Date(b.until * 1000).toLocaleString()}`), el("td", {className: "n"}, el("button", {ariaLabel: `Unblock ${b.ip}`, onclick: () => attempt(() => api(`api/bans/${b.ip}`, {method: "DELETE"}))}, "Unblock")))))) : el("p", {}, "None."),
    el("form", {className: "bar", onsubmit: event => { event.preventDefault(); attempt(() => post("api/bans", {ip: ip.value.trim(), minutes: Number(minutes.value)})); }}, el("label", {htmlFor: "ip"}, "Address", ip), el("label", {htmlFor: "for"}, "For", minutes), el("button", {}, "Block address")),
    el("h2", {}, "From outloop.toml"), el("dl", {}, facts.map(([k, v]) => [el("dt", {}, k), el("dd", {}, String(v))])));
}

const PAGES = {traffic, rules: rulesPage, try: tryPage, numbers, settings};
const page = () => location.hash.slice(1) in PAGES ? location.hash.slice(1) : "traffic";

function render() {
  for (const link of document.querySelectorAll("nav a")) link.hash.slice(1) === page() ? link.setAttribute("aria-current", "page") : link.removeAttribute("aria-current");
  document.title = `${document.querySelector("nav [aria-current]").textContent} · Outloop`;
  PAGES[page()]();
}

function say(text, bad = false) { status.textContent = text; status.className = bad ? "bad" : ""; }
const connected = () => say(state.mode === "block" ? "Blocking" : "Monitor only, nothing is blocked", state.mode !== "block");

async function follow() {
  const reader = (await api("api/live")).body.getReader(), decoder = new TextDecoder();
  let rest = "";
  for (;;) {
    const {done, value} = await reader.read();
    if (done) throw new Error("closed");
    const lines = (rest + decoder.decode(value, {stream: true})).split("\n");
    rest = lines.pop();
    for (const line of lines.filter(Boolean)) {
      const e = JSON.parse(line);
      entries.push(e);
      if (entries.length > 2000) entries.shift();
      const list = document.querySelector("#log");
      if (list && !paused && matches(e)) { list.prepend(row(e, true)); if (list.children.length > 300) list.lastChild.remove(); document.querySelector("#empty").textContent = ""; }
    }
  }
}

let running = 0;
async function start() {
  const turn = ++running;
  while (turn === running) {
    try {
      [state, rules, entries] = await Promise.all([get("api/state"), get("api/rules"), get("api/requests")]);
      connected();
      render();
      await follow();
    } catch (error) {
      if (error.message === "401") { say(""); return; }
      say("Lost the connection to Outloop. Trying again.", true);
      await new Promise(done => setTimeout(done, 2000));
    }
  }
}

addEventListener("hashchange", async () => {
  if (location.hash.length > 24) { location.reload(); return; }
  if (!state) return;
  try { state = await get("api/state"); } catch { return; }
  connected();
  render();
  main.focus({preventScroll: true});
  scrollTo(0, 0);
});
setInterval(async () => {
  if (!state || document.hidden) return;
  try { state = await get("api/state"); connected(); if (page() === "numbers") numbers(); } catch { /* follow() reports a lost connection. */ }
}, 5000);
start();

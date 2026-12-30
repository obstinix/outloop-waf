/**
 * OUTLOOP WAF — behaviour shared by the dashboard and the documentation pages
 *
 * Menu, tabs, copy buttons, footer, and the pointer effects.
 */
(function () {
  "use strict";

  const byId = (id) => document.getElementById(id);

  // ── MENU ───────────────────────────────────────────────────────────
  function initMenu() {
    const button = byId("menu-button");
    const nav = byId("site-nav");
    const setOpen = (open) => {
      nav.classList.toggle("open", open);
      button.setAttribute("aria-expanded", String(open));
      button.textContent = open ? "Close" : "Menu";
    };
    button.addEventListener("click", () => setOpen(!nav.classList.contains("open")));
    nav.addEventListener("click", (event) => {
      if (event.target.closest("a")) setOpen(false);
    });
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && nav.classList.contains("open")) {
        setOpen(false);
        button.focus();
      }
    });

    // Mark the section being read, or the documentation pages
    const links = [...nav.querySelectorAll("a[href^='/']")];
    const mark = (current) => links.forEach((link) => {
      if (link === current) link.setAttribute("aria-current", "true");
      else link.removeAttribute("aria-current");
    });
    if (location.pathname !== "/") {
      mark(links.find((link) => link.getAttribute("href") === "/api/docs"));
      return;
    }
    const targets = new Map(links.filter((link) => link.hash).map((link) => [document.querySelector(link.hash), link]));
    const visible = new Set();
    const observer = new IntersectionObserver((entries) => {
      entries.forEach((entry) => visible[entry.isIntersecting ? "add" : "delete"](entry.target));
      mark(targets.get([...targets.keys()].find((section) => visible.has(section))));
    }, { rootMargin: "-20% 0px -60% 0px" });
    targets.forEach((_, section) => observer.observe(section));
  }

  // ── TABS ───────────────────────────────────────────────────────────
  /** Any [role=tablist]. Fires "tab:select" on the chosen tab. */
  function initTabs() {
    for (const list of document.querySelectorAll("[role=tablist]")) {
      const tabs = [...list.querySelectorAll("[role=tab]")];
      const select = (tab, focus) => {
        for (const other of tabs) {
          const selected = other === tab;
          other.setAttribute("aria-selected", String(selected));
          other.tabIndex = selected ? 0 : -1;
          byId(other.getAttribute("aria-controls")).hidden = !selected;
        }
        if (focus) tab.focus();
        tab.dispatchEvent(new CustomEvent("tab:select", { bubbles: true }));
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
      select(tabs.find((tab) => tab.getAttribute("aria-selected") === "true") || tabs[0]);
    }
  }

  // ── COPY BUTTONS ───────────────────────────────────────────────────
  function initCopyButtons() {
    for (const block of document.querySelectorAll(".code-block")) {
      const button = document.createElement("button");
      button.type = "button";
      button.className = "copy-button";
      button.textContent = "Copy";
      button.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(block.querySelector("pre").textContent.trim());
          button.textContent = "Copied";
        } catch (err) {
          button.textContent = "Press Ctrl+C";
          window.getSelection().selectAllChildren(block.querySelector("pre"));
        }
        setTimeout(() => { button.textContent = "Copy"; }, 2000);
      });
      block.append(button);
    }
  }

  // ── FOOTER ─────────────────────────────────────────────────────────
  async function showVersion() {
    const element = byId("footer-version");
    try {
      const response = await fetch("/api/version");
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      element.textContent = `Version ${(await response.json()).version}`;
    } catch (err) {
      element.textContent = "Version not available";
    }
  }

  /** Fires "outloop:gravity" on the document, so that the dashboard can log it. */
  async function toggleGravity() {
    const button = byId("gravity-button");
    const off = document.body.classList.contains("zero-gravity");
    const show = (floating, detail) => {
      document.body.classList.toggle("zero-gravity", floating);
      button.setAttribute("aria-pressed", String(floating));
      button.textContent = floating ? "Gravity: 0 m/s²" : "Gravity: 9.8 m/s²";
      document.dispatchEvent(new CustomEvent("outloop:gravity", { detail }));
    };
    if (off) {
      show(false, { message: "Gravity is back to 9.80665 m/s²." });
      return;
    }
    button.disabled = true;
    try {
      // 418 is the success answer here
      const response = await fetch("/api/gravity?code=1807", { headers: { "X-Antigravity": "true" } });
      if (response.status !== 418) throw new Error(`HTTP ${response.status}`);
      show(true, await response.json());
    } catch (err) {
      button.textContent = "Gravity did not answer";
    } finally {
      button.disabled = false;
    }
  }

  // ── POINTER EFFECTS ────────────────────────────────────────────────
  // A light that follows the mouse over panels, and a ring that trails the
  // pointer. One animation frame loop moves both, and it stops when the mouse does.
  function initPointerEffects() {
    const LIT = ".panel, .metric, .opblock";
    const CLICKABLE = "a, button, summary, select, label, [role=tab], .diagram-node, .opblock-summary, [role=menuitem]";
    const TYPING = ".term, .term-editor, input, textarea";
    const conditions = [window.matchMedia("(hover: hover) and (pointer: fine)"), window.matchMedia("(prefers-reduced-motion: no-preference)")];

    const ring = document.createElement("div");
    ring.className = "cursor-ring";
    ring.setAttribute("aria-hidden", "true");
    ring.append(document.createElement("span"));

    const light = document.createElement("div");
    light.className = "spotlight";
    light.setAttribute("aria-hidden", "true");
    const glows = ["spotlight-fill", "spotlight-edge"].map((name) => {
      const layer = document.createElement("div");
      layer.className = name;
      const glow = document.createElement("i");
      layer.append(glow);
      light.append(layer);
      return glow;
    });

    const mouse = { x: 0, y: 0 };
    const trail = { x: 0, y: 0 };
    let panel = null;
    let frame = 0;
    let last = 0;
    let enabled = false;

    const tick = (now) => {
      const box = panel && panel.getBoundingClientRect();
      const ease = 1 - Math.exp(-Math.min(now - last, 50) / 55);
      last = now;
      trail.x += (mouse.x - trail.x) * ease;
      trail.y += (mouse.y - trail.y) * ease;
      ring.style.transform = `translate3d(${trail.x}px, ${trail.y}px, 0)`;
      if (box) glows.forEach((glow) => { glow.style.transform = `translate3d(${mouse.x - box.left}px, ${mouse.y - box.top}px, 0)`; });
      const moving = Math.abs(mouse.x - trail.x) + Math.abs(mouse.y - trail.y) > 0.2;
      frame = moving ? requestAnimationFrame(tick) : 0;
    };
    const schedule = () => {
      if (frame) return;
      last = performance.now();
      frame = requestAnimationFrame(tick);
    };

    const onMove = (event) => {
      if (event.pointerType !== "mouse") return;
      mouse.x = event.clientX;
      mouse.y = event.clientY;
      if (!ring.classList.contains("shown")) {
        Object.assign(trail, mouse);
        ring.classList.add("shown");
      }
      const target = event.target instanceof Element ? event.target : document.body;
      const typing = Boolean(target.closest(TYPING)) && !target.closest("button");
      ring.classList.toggle("on", !typing);
      ring.classList.toggle("over", Boolean(target.closest(CLICKABLE)));
      const next = target.closest(LIT);
      if (next !== panel) {
        panel = next;
        if (panel) panel.append(light);
        else light.remove();
      }
      schedule();
    };
    const onLeave = () => {
      ring.classList.remove("on", "shown");
      light.remove();
      panel = null;
    };

    const update = () => {
      const wanted = conditions.every((condition) => condition.matches);
      if (wanted === enabled) return;
      enabled = wanted;
      if (enabled) {
        document.body.append(ring);
        document.addEventListener("pointermove", onMove, { passive: true });
        document.addEventListener("scroll", schedule, { passive: true });
        document.documentElement.addEventListener("pointerleave", onLeave);
      } else {
        onLeave();
        ring.remove();
        document.removeEventListener("pointermove", onMove);
        document.removeEventListener("scroll", schedule);
        document.documentElement.removeEventListener("pointerleave", onLeave);
      }
    };
    conditions.forEach((condition) => condition.addEventListener("change", update));
    update();
  }

  initPointerEffects();
  initMenu();
  initTabs();
  initCopyButtons();
  showVersion();
  byId("gravity-button").addEventListener("click", toggleGravity);
})();

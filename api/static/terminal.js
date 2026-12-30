/**
 * OUTLOOP WAF — shared browser terminal
 *
 * One module behind all four terminals on the dashboard. Ordinary commands run
 * here, in a small Linux-style filesystem that lives in the browser. Only the
 * `waf` and `curl` commands talk to the server, and only to this site's /api/.
 *
 * Two rules hold everywhere in this file:
 *   - terminal input is never sent anywhere to be executed
 *   - user input and API data reach the page through textContent only
 *
 * Contents: 1 API client  2 filesystem  3 shell  4 file commands
 *           5 system commands  6 WAF commands  7 editor  8 terminal
 */
(function () {
  "use strict";

  const HOME = "/root";
  const HOSTNAME = "outloop-waf";
  const THREAT_LOG = "/var/log/waf/threats.log";
  const MAX_PAYLOAD = 1000;
  const LEVELS = ["critical", "high", "medium", "low"];
  const STARTED = new Date();

  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  const prefersReducedMotion = () => window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  class Interrupted extends Error {}
  class BrokenPipe extends Error {}

  function storageGet(key) {
    try { return localStorage.getItem(key); } catch (e) { return null; }
  }
  function storageSet(key, value) {
    try {
      if (value === null) localStorage.removeItem(key);
      else localStorage.setItem(key, value);
      return true;
    } catch (e) {
      return false;
    }
  }

  // ── 1. API CLIENT ──────────────────────────────────────────────────

  /** The admin key, shared by the terminals and the admin workspace. Fires "change". */
  class Auth extends EventTarget {
    constructor() {
      super();
      this.key = storageGet("waf_admin_key");
    }
    set(key) {
      this.key = key || null;
      storageSet("waf_admin_key", this.key);
      this.dispatchEvent(new Event("change"));
    }
  }
  const auth = new Auth();

  /** Latest engine statistics and stream state. Fires "stats", "stream" and "blocklist". */
  class Live extends EventTarget {
    constructor() {
      super();
      this.stats = null;
      this.streamConnected = false;
    }
    setStream(connected) {
      this.streamConnected = connected;
      this.dispatchEvent(new Event("stream"));
    }
    async refresh(signal) {
      const { status, data } = await api.json("/api/health/detailed", { signal });
      if (status !== 200) throw new Error(`HTTP ${status}`);
      this.stats = { ...data.components.waf_engine.stats, uptime_seconds: data.uptime_seconds };
      this.dispatchEvent(new Event("stats"));
      return this.stats;
    }
  }
  const live = new Live();

  /**
   * The server allows 20 requests a second and 300 a minute for each IP. Every
   * request made here waits for a slot well below that, so a long line of
   * chained commands cannot lock the visitor out of the page.
   */
  const pace = {
    limits: [[8, 1000], [200, 60000]],
    sent: [],
    async slot(signal) {
      for (;;) {
        if (signal && signal.aborted) throw new Interrupted();
        const now = Date.now();
        this.sent = this.sent.filter((time) => now - time < 60000);
        const waits = this.limits.map(([max, span]) => {
          const recent = this.sent.filter((time) => now - time < span);
          return recent.length < max ? 0 : recent[recent.length - max] + span - now;
        });
        const wait = Math.max(...waits);
        if (wait <= 0) {
          this.sent.push(now);
          return;
        }
        await sleep(Math.min(wait, 250));
      }
    }
  };

  const api = {
    /** Resolve a path or URL. Returns null unless it is one of this site's own /api/ paths. */
    resolve(target) {
      let url;
      try { url = new URL(target, window.location.origin); } catch (e) { return null; }
      return url.origin === window.location.origin && url.pathname.startsWith("/api/") ? url : null;
    },

    async fetch(target, { admin = false, headers = {}, ...options } = {}) {
      const url = this.resolve(target);
      if (!url) throw new Error("Only this site's own /api/ paths are allowed");
      await pace.slot(options.signal);
      const allHeaders = { "X-Requested-With": "XMLHttpRequest", ...headers };
      if (admin && auth.key) allHeaders["X-Admin-Key"] = auth.key;
      try {
        return await fetch(url, { cache: "no-store", ...options, headers: allHeaders });
      } catch (err) {
        if (err.name === "AbortError") throw new Interrupted();
        throw err;
      }
    },

    async json(target, options) {
      const response = await this.fetch(target, options);
      return { status: response.status, headers: response.headers, data: await response.json().catch(() => ({})) };
    },

    inspect(payload, signal) {
      return this.json(`/api/secure/test?payload=${encodeURIComponent(payload)}`, { signal });
    }
  };

  // ── 2. FILESYSTEM ──────────────────────────────────────────────────

  const FS_KEY = "outloop_fs";
  const MAX_FILE = 256 * 1024;
  const MAX_LOG_LINES = 500;
  const FS_ERRORS = {
    ENOENT: "No such file or directory",
    ENOTDIR: "Not a directory",
    EISDIR: "Is a directory",
    EEXIST: "File exists",
    ENOTEMPTY: "Directory not empty",
    ENOSPC: "No space left on device"
  };

  class FsError extends Error {
    constructor(code) {
      super(FS_ERRORS[code]);
      this.code = code;
    }
  }

  const newDir = () => ({ dir: new Map(), mtime: new Date() });
  const newFile = (content = "") => ({ content, mtime: new Date() });
  const split = (path) => path.split("/").filter(Boolean);
  const baseName = (path) => split(path).pop() || "/";
  const parentOf = (path) => "/" + split(path).slice(0, -1).join("/");
  const join = (dir, name) => (dir === "/" ? "/" : `${dir}/`) + name;

  class FileSystem {
    constructor() {
      this.root = newDir();
      this.defaults = new Map();
      this.watchers = new Map();
    }

    /** Load the default files, then the visitor's saved changes on top. */
    load(files) {
      this.files = files;
      this.root = newDir();
      for (const dir of [HOME, "/tmp", "/dev", parentOf(THREAT_LOG)]) this._makeParents(join(dir, "x"));
      for (const [path, content] of Object.entries(files)) {
        this._makeParents(path);
        this.lookup(parentOf(path)).dir.set(baseName(path), newFile(content));
      }
      this.lookup("/dev").dir.set("null", { ...newFile(), device: true });
      this.lookup(parentOf(THREAT_LOG)).dir.set(baseName(THREAT_LOG), newFile());
      this.defaults = this._flatten();

      let changes = {};
      try { changes = JSON.parse(storageGet(FS_KEY) || "{}"); } catch (e) { /* unreadable: start clean */ }
      for (const [path, content] of Object.entries(changes)) {
        try {
          if (content === null) this.lookup(parentOf(path)).dir.delete(baseName(path));
          else if (path.endsWith("/")) this._makeParents(path + "x");
          else {
            this._makeParents(path);
            this.lookup(parentOf(path)).dir.set(baseName(path), newFile(String(content)));
          }
        } catch (e) { /* a saved path no longer fits the defaults: skip it */ }
      }
    }

    reset() {
      const log = this.exists(THREAT_LOG) ? this.lookup(THREAT_LOG).content : "";
      storageSet(FS_KEY, null);
      this.load(this.files);
      this.lookup(THREAT_LOG).content = log;
    }

    _makeParents(path) {
      let node = this.root;
      for (const name of split(path).slice(0, -1)) {
        if (!node.dir.has(name)) node.dir.set(name, newDir());
        node = node.dir.get(name);
        if (!node.dir) throw new FsError("ENOTDIR");
      }
    }

    /** Every path with its content. Directories end in "/" and map to "". The log is live, so it is left out. */
    _flatten() {
      const all = new Map();
      const walk = (path, node) => {
        for (const [name, child] of node.dir) {
          const childPath = join(path, name);
          if (childPath === THREAT_LOG || child.device) continue;
          if (child.dir) {
            all.set(childPath + "/", "");
            walk(childPath, child);
          } else {
            all.set(childPath, child.content);
          }
        }
      };
      walk("/", this.root);
      return all;
    }

    save() {
      const now = this._flatten();
      const changes = {};
      // Removed paths first, deepest last, so that a replaced file is deleted before it is created
      for (const path of this.defaults.keys()) if (!now.has(path)) changes[path.replace(/\/$/, "")] = null;
      for (const [path, content] of now) if (this.defaults.get(path) !== content) changes[path] = content;
      const text = Object.keys(changes).length ? JSON.stringify(changes) : null;
      if (!storageSet(FS_KEY, text)) throw new FsError("ENOSPC");
    }

    lookup(path) {
      let node = this.root;
      for (const name of split(path)) {
        if (!node.dir) throw new FsError("ENOTDIR");
        node = node.dir.get(name);
        if (!node) throw new FsError("ENOENT");
      }
      return node;
    }

    exists(path) {
      try { return Boolean(this.lookup(path)); } catch (e) { return false; }
    }
    isDir(path) {
      return this.exists(path) && Boolean(this.lookup(path).dir);
    }

    read(path) {
      const node = this.lookup(path);
      if (node.dir) throw new FsError("EISDIR");
      return node.content;
    }

    write(path, content, { append = false, save = true } = {}) {
      const parent = this.lookup(parentOf(path));
      if (!parent.dir) throw new FsError("ENOTDIR");
      let node = parent.dir.get(baseName(path));
      if (path === "/" || (node && node.dir)) throw new FsError("EISDIR");
      if (node && node.device) return;
      if ((append && node ? node.content.length : 0) + content.length > MAX_FILE) throw new FsError("ENOSPC");
      if (!node) {
        node = newFile();
        parent.dir.set(baseName(path), node);
      }
      node.content = append ? node.content + content : content;
      node.mtime = new Date();
      for (const watcher of this.watchers.get(path) || []) watcher(append ? content : null, node.content);
      if (save) this.save();
    }

    /** Add a line to the live threat log. It is kept for this page view only. */
    log(line) {
      if (!this.exists(THREAT_LOG)) return;
      const node = this.lookup(THREAT_LOG);
      const lines = node.content.split("\n");
      if (lines.length > MAX_LOG_LINES) node.content = lines.slice(-MAX_LOG_LINES).join("\n");
      this.write(THREAT_LOG, line + "\n", { append: true, save: false });
    }

    mkdir(path) {
      const parent = this.lookup(parentOf(path));
      if (!parent.dir) throw new FsError("ENOTDIR");
      if (path === "/" || parent.dir.has(baseName(path))) throw new FsError("EEXIST");
      parent.dir.set(baseName(path), newDir());
      this.save();
    }

    remove(path) {
      this.lookup(path);
      this.lookup(parentOf(path)).dir.delete(baseName(path));
      this.save();
    }

    copyNode(node) {
      if (!node.dir) return newFile(node.content);
      const copy = newDir();
      for (const [name, child] of node.dir) copy.dir.set(name, this.copyNode(child));
      return copy;
    }

    place(path, node) {
      const parent = this.lookup(parentOf(path));
      if (!parent.dir) throw new FsError("ENOTDIR");
      parent.dir.set(baseName(path), node);
      this.save();
    }

    watch(path, callback) {
      if (!this.watchers.has(path)) this.watchers.set(path, new Set());
      this.watchers.get(path).add(callback);
      return () => this.watchers.get(path).delete(callback);
    }
  }

  const fs = new FileSystem();
  fs.load({});
  const filesUrl = document.querySelector('meta[name="terminal-files"]');
  const ready = (filesUrl ? fetch(filesUrl.content) : Promise.reject(new Error("no file list")))
    .then((response) => {
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      return response.json();
    })
    .then((files) => fs.load(files))
    .catch((err) => console.warn("Terminal files did not load, starting with an empty home:", err));

  // ── 3. SHELL ───────────────────────────────────────────────────────

  class ShellSyntaxError extends Error {}
  const unexpected = (token) => new ShellSyntaxError(`syntax error near unexpected token \`${token}'`);

  /**
   * Split a line into operators and words. A word is a list of parts, each
   * {text, quoted} or {name, quoted} for a variable, expanded when it runs.
   */
  function lex(line) {
    const tokens = [];
    let word = null;
    let i = 0;
    const add = (part) => { (word = word || []).push(part); };
    const endWord = () => {
      if (word) tokens.push({ word });
      word = null;
    };

    const readDollar = (quoted) => {
      // $(...) has no meaning here. It stays as text, which is also what a payload needs.
      if (line[i + 1] === "(") {
        let depth = 0;
        let j = i + 1;
        do {
          if (line[j] === "(") depth++;
          if (line[j] === ")") depth--;
          j++;
        } while (depth > 0 && j < line.length);
        add({ text: line.slice(i, j), quoted: true });
        i = j;
        return;
      }
      const match = /^\$(?:\{([A-Za-z_]\w*|\?)\}|([A-Za-z_]\w*|\?))/.exec(line.slice(i));
      if (match) {
        add({ name: match[1] || match[2], quoted });
        i += match[0].length;
      } else {
        add({ text: "$", quoted: true });
        i++;
      }
    };

    while (i < line.length) {
      const char = line[i];
      const two = line.slice(i, i + 2);
      if (/\s/.test(char)) {
        endWord();
        i++;
      } else if (char === "#" && !word) {
        break;
      } else if (char === "\\") {
        add({ text: line[i + 1] || "", quoted: true });
        i += 2;
      } else if (char === "'") {
        const end = line.indexOf("'", i + 1);
        if (end < 0) throw new ShellSyntaxError("unexpected EOF while looking for matching `''");
        add({ text: line.slice(i + 1, end), quoted: true });
        i = end + 1;
      } else if (char === "`") {
        const end = line.indexOf("`", i + 1);
        if (end < 0) throw new ShellSyntaxError("unexpected EOF while looking for matching ``'");
        add({ text: line.slice(i, end + 1), quoted: true });
        i = end + 1;
      } else if (char === '"') {
        add({ text: "", quoted: true });
        i++;
        while (i < line.length && line[i] !== '"') {
          if (line[i] === "\\" && '"\\$`'.includes(line[i + 1] || " ")) {
            add({ text: line[i + 1], quoted: true });
            i += 2;
          } else if (line[i] === "$") {
            readDollar(true);
          } else {
            add({ text: line[i], quoted: true });
            i++;
          }
        }
        if (i >= line.length) throw new ShellSyntaxError("unexpected EOF while looking for matching `\"'");
        i++;
      } else if (char === "$") {
        readDollar(false);
      } else if (line.startsWith("2>&1", i) && !word) {
        tokens.push({ op: "2>&1" });
        i += 4;
      } else if (two === "2>" && !word) {
        tokens.push({ op: "2>" });
        i += 2;
      } else if (["&&", "||", ">>"].includes(two)) {
        endWord();
        tokens.push({ op: two });
        i += 2;
      } else if ("|;<>".includes(char)) {
        endWord();
        tokens.push({ op: char });
        i++;
      } else if ("&()".includes(char)) {
        throw unexpected(char);
      } else {
        add({ text: char, quoted: false });
        i++;
      }
    }
    endWord();
    return tokens;
  }

  /** Group tokens into [{when, commands: [{words, redirects}]}]. */
  function parse(line) {
    const steps = [];
    let command = { words: [], redirects: [] };
    let commands = [];
    let when = ";";
    const tokens = lex(line);
    const endCommand = (token) => {
      if (!command.words.length && !command.redirects.length) throw unexpected(token);
      commands.push(command);
      command = { words: [], redirects: [] };
    };
    const endStep = (token) => {
      endCommand(token);
      steps.push({ when, commands });
      commands = [];
    };
    for (let i = 0; i < tokens.length; i++) {
      const { op, word } = tokens[i];
      if (word) {
        command.words.push(word);
      } else if (op === "2>&1") {
        command.redirects.push({ op });
      } else if ([">", ">>", "<", "2>"].includes(op)) {
        const target = tokens[++i];
        if (!target || !target.word) throw unexpected(target ? target.op : "newline");
        command.redirects.push({ op, target: target.word });
      } else if (op === "|") {
        endCommand(op);
        if (i === tokens.length - 1) throw unexpected("newline");
      } else {
        endStep(op);
        when = op;
        if (op !== ";" && i === tokens.length - 1) throw unexpected("newline");
      }
    }
    if (command.words.length || command.redirects.length) endStep("newline");
    return steps;
  }

  const escapeRegex = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const globRegex = (pattern, flags = "") => new RegExp(
    `^${pattern.replace(/\\(.)|[*?]|[.+^${}()|[\]]/g, (match, escaped) => {
      if (escaped) return escapeRegex(escaped);
      return { "*": "[^/]*", "?": "[^/]" }[match] || `\\${match}`;
    })}$`, flags);

  /** Carries text from one command to the next. */
  class Pipe {
    constructor() {
      this.chunks = [];
      this.closed = false;
      this.broken = false;
      this.wake = () => {};
    }
    write(text) {
      if (this.broken) throw new BrokenPipe();
      this.chunks.push(text);
      this.wake();
    }
    close() {
      this.closed = true;
      this.wake();
    }
    async *read(signal) {
      const onAbort = () => this.wake();
      signal.addEventListener("abort", onAbort);
      try {
        for (;;) {
          if (signal.aborted) throw new Interrupted();
          if (this.chunks.length) yield this.chunks.shift();
          else if (this.closed) return;
          else await new Promise((resolve) => { this.wake = resolve; });
        }
      } finally {
        signal.removeEventListener("abort", onAbort);
      }
    }
  }

  async function readAll(stdin, signal) {
    let text = "";
    for await (const chunk of stdin.read(signal)) text += chunk;
    return text;
  }

  async function* readLines(stdin, signal) {
    let rest = "";
    for await (const chunk of stdin.read(signal)) {
      const lines = (rest + chunk).split("\n");
      rest = lines.pop();
      yield* lines;
    }
    if (rest) yield rest;
  }

  class Shell {
    constructor(terminal) {
      this.terminal = terminal;
      this.cwd = HOME;
      this.status = 0;
      this.vars = new Map(Object.entries({
        HOME, USER: "root", LOGNAME: "root", SHELL: "/bin/bash", HOSTNAME, PWD: HOME,
        PATH: "/usr/local/bin:/usr/bin:/bin", LANG: "en_US.UTF-8", TERM: "xterm-256color"
      }));
      this.exported = new Set(this.vars.keys());
    }

    get prompt() {
      const where = this.cwd === HOME || this.cwd.startsWith(HOME + "/") ? "~" + this.cwd.slice(HOME.length) : this.cwd;
      return `root@${HOSTNAME}:${where}$ `;
    }

    path(input) {
      const parts = [];
      for (const part of (input.startsWith("/") ? input : `${this.cwd}/${input}`).split("/")) {
        if (part === "..") parts.pop();
        else if (part && part !== ".") parts.push(part);
      }
      return "/" + parts.join("/");
    }

    chdir(path) {
      this.vars.set("OLDPWD", this.cwd);
      this.exported.add("OLDPWD");
      this.cwd = path;
      this.vars.set("PWD", path);
    }

    /** Expand one word into zero or more arguments: ~, $VAR, splitting, then * and ?. */
    expand(word) {
      let fields = [];
      let field = null;
      const open = () => (field = field || { text: "", pattern: "", glob: false });
      const close = () => {
        if (field) fields.push(field);
        field = null;
      };
      word.forEach((part, index) => {
        if (part.name !== undefined) {
          const value = part.name === "?" ? String(this.status) : this.vars.get(part.name) || "";
          if (part.quoted) {
            open().text += value;
            field.pattern += value.replace(/[*?\\]/g, "\\$&");
            return;
          }
          value.split(/(\s+)/).forEach((piece) => {
            if (/^\s+$/.test(piece)) close();
            else if (piece) {
              open().text += piece;
              field.pattern += piece;
              field.glob = field.glob || /[*?]/.test(piece);
            }
          });
          return;
        }
        let text = part.text;
        const next = word[index + 1];
        if (index === 0 && text === "~" && !part.quoted && (!next || (next.text || "").startsWith("/"))) text = HOME;
        open().text += text;
        field.pattern += part.quoted ? text.replace(/[*?\\]/g, "\\$&") : text;
        if (!part.quoted && /[*?]/.test(text)) field.glob = true;
      });
      close();
      return fields.flatMap(({ text, pattern, glob }) => {
        const matches = glob ? this.glob(pattern) : [];
        return matches.length ? matches : [text];
      });
    }

    glob(pattern) {
      const absolute = pattern.startsWith("/");
      let found = [{ shown: absolute ? "/" : "", path: absolute ? "/" : this.cwd }];
      split(pattern).forEach((segment, index, all) => {
        const last = index === all.length - 1;
        found = found.flatMap(({ shown, path }) => {
          if (!fs.isDir(path)) return [];
          const plain = segment.replace(/\\(.)/g, "$1");
          const isPattern = /(^|[^\\])[*?]/.test(segment);
          const regex = globRegex(segment);
          const names = isPattern
            ? [...fs.lookup(path).dir.keys()].filter((name) => regex.test(name) && (segment[0] === "." || name[0] !== ".")).sort()
            : [plain];
          return names
            .map((name) => ({ shown: shown + name + (last ? "" : "/"), path: this.path(join(path, name)) }))
            .filter((entry) => fs.exists(entry.path) && (last || fs.isDir(entry.path)));
        });
      });
      return found.map((entry) => entry.shown);
    }

    /** Run a full line. `io` has stdin, out(text, style) and err(text). */
    async run(line, io, signal) {
      let steps;
      try {
        steps = parse(line);
      } catch (err) {
        if (!(err instanceof ShellSyntaxError)) throw err;
        io.err(`bash: ${err.message}\n`);
        this.status = 2;
        return;
      }
      for (const { when, commands } of steps) {
        if (when === "&&" && this.status !== 0) continue;
        if (when === "||" && this.status === 0) continue;
        this.status = await this.pipeline(commands, io, signal);
        if (signal.aborted) return;
      }
    }

    async pipeline(commands, io, signal) {
      const pipes = commands.slice(1).map(() => new Pipe());
      const codes = await Promise.all(commands.map(async (command, index) => {
        const input = index ? pipes[index - 1] : io.stdin;
        const output = pipes[index];
        try {
          return await this.command(command, {
            stdin: input,
            out: output ? (text) => output.write(text) : io.out,
            err: io.err,
            tty: !output && io.tty
          }, signal);
        } finally {
          if (index) input.broken = true;
          if (output) output.close();
        }
      }));
      return codes[codes.length - 1];
    }

    async command({ words, redirects }, io, signal) {
      let toFile = null;
      try {
        for (const { op, target } of redirects) {
          if (op === "2>&1") {
            io = { ...io, err: io.out };
            continue;
          }
          const [name] = this.expand(target);
          const path = this.path(name);
          try {
            if (op === "<") {
              const text = fs.read(path);
              const stdin = new Pipe();
              stdin.write(text);
              stdin.close();
              io = { ...io, stdin };
            } else {
              const file = { path, append: op === ">>", text: "" };
              if (op !== ">>" || !fs.exists(path)) fs.write(path, "");
              else if (fs.isDir(path)) throw new FsError("EISDIR");
              const collect = (text) => { file.text += text; };
              if (op === "2>") {
                io = { ...io, err: () => {} };
                if (path !== "/dev/null") io.err = (text) => fs.write(path, text, { append: true });
              } else {
                toFile = file;
                io = { ...io, out: collect, tty: false };
              }
            }
          } catch (err) {
            if (!(err instanceof FsError)) throw err;
            io.err(`bash: ${name}: ${err.message}\n`);
            return 1;
          }
        }

        const assignments = [];
        let rest = words;
        while (rest.length && rest[0][0].quoted === false) {
          const plain = rest[0].findIndex((part) => part.text === "=" && !part.quoted);
          const name = rest[0].slice(0, plain).map((part) => part.text).join("");
          if (plain < 1 || !/^[A-Za-z_]\w*$/.test(name)) break;
          assignments.push([name, this.expand([{ text: "", quoted: true }, ...rest[0].slice(plain + 1)]).join(" ")]);
          rest = rest.slice(1);
        }
        const [name, ...args] = rest.flatMap((word) => this.expand(word));
        for (const [key, value] of assignments) this.vars.set(key, value);
        if (name === undefined) return 0;
        return await this.invoke(name, args, io, signal);
      } finally {
        if (toFile) {
          try {
            fs.write(toFile.path, toFile.text, { append: true });
          } catch (err) {
            io.err(`bash: ${baseName(toFile.path)}: ${err.message}\n`);
          }
        }
      }
    }

    async invoke(name, args, io, signal) {
      if (name.includes("/")) {
        const path = this.path(name);
        const reason = !fs.exists(path) ? FS_ERRORS.ENOENT : fs.isDir(path) ? FS_ERRORS.EISDIR : "Permission denied";
        io.err(`bash: ${name}: ${reason}\n`);
        return reason === FS_ERRORS.ENOENT ? 127 : 126;
      }
      const command = COMMANDS.get(name);
      if (!command) {
        io.err(`bash: ${name}: command not found\n`);
        return 127;
      }
      const ctx = {
        name, args, signal, shell: this, terminal: this.terminal, stdin: io.stdin, tty: io.tty,
        out: io.out,
        err: io.err,
        line: (text = "", style) => io.out(text + "\n", style),
        fail: (text, code = 1) => {
          io.err(`${name}: ${text}\n`);
          return code;
        }
      };
      try {
        if (args[0] === "--help" && !["echo", "waf"].includes(name)) {
          io.out(manPage(name));
          return 0;
        }
        return (await command.run(ctx)) || 0;
      } catch (err) {
        if (signal.aborted || err instanceof Interrupted) return 130;
        if (err instanceof BrokenPipe) return 0;
        if (err instanceof UsageError) {
          io.err(`${name}: ${err.message}\nTry '${name} --help' for more information.\n`);
          return err.code;
        }
        return ctx.fail(err.message);
      }
    }
  }

  // ── 4. FILE COMMANDS ───────────────────────────────────────────────

  class UsageError extends Error {
    constructor(message, code = 1) {
      super(message);
      this.code = code;
    }
  }

  const COMMANDS = new Map();
  /** Register a command. `options` is a list of [flag, meaning] shown in its manual page. */
  function define(names, group, usage, about, options, run) {
    names.split(" ").forEach((name, index) => {
      COMMANDS.set(name, { group, usage, about, options, run, alias: index > 0 });
    });
  }

  /** Split arguments into single-letter flags, flags that take a value, and the rest. */
  function flags(args, allowed, withValue = "") {
    const found = {};
    const rest = [];
    for (let i = 0; i < args.length; i++) {
      const arg = args[i];
      if (arg === "--") {
        rest.push(...args.slice(i + 1));
        break;
      }
      if (arg.startsWith("--")) throw new UsageError(`unrecognized option '${arg}'`, 2);
      if (arg[0] !== "-" || arg === "-") {
        rest.push(arg);
        continue;
      }
      for (let j = 1; j < arg.length; j++) {
        const flag = arg[j];
        if (withValue.includes(flag)) {
          const value = arg.slice(j + 1) || args[++i];
          if (value === undefined) throw new UsageError(`option requires an argument -- '${flag}'`, 2);
          found[flag] = value;
          break;
        }
        if (!allowed.includes(flag)) throw new UsageError(`invalid option -- '${flag}'`, 2);
        found[flag] = true;
      }
    }
    return [found, rest];
  }

  const byteLength = (text) => new TextEncoder().encode(text).length;
  const nodeSize = (node) => (node.dir ? 4096 : byteLength(node.content));
  const byName = (a, b) => a.replace(/^\./, "").localeCompare(b.replace(/^\./, "")) || (a < b ? -1 : 1);
  const MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(" ");
  const DAYS = "Sun Mon Tue Wed Thu Fri Sat".split(" ");
  const two = (number) => String(number).padStart(2, "0");
  const plural = (count, one, many) => `${count} ${count === 1 ? one : many}`;

  function nameStyle(name, node) {
    if (node.dir) return "term-dir";
    return /\.(sh|ps1|py)$/.test(name) ? "term-exec" : undefined;
  }

  /** Print names in columns like ls does on a terminal, or one to a line otherwise. */
  function printNames(ctx, entries, onePerLine) {
    if (!ctx.tty || onePerLine) {
      entries.forEach(([name, node]) => ctx.line(name, ctx.tty ? nameStyle(name, node) : undefined));
      return;
    }
    if (!entries.length) return;
    const width = ctx.terminal.columns();
    let rows = 1;
    let widths;
    for (; ; rows++) {
      widths = [];
      entries.forEach(([name], i) => {
        const column = Math.floor(i / rows);
        widths[column] = Math.max(widths[column] || 0, name.length + 2);
      });
      if (rows >= entries.length || widths.reduce((sum, w) => sum + w, 0) - 2 <= width) break;
    }
    for (let row = 0; row < rows; row++) {
      for (let i = row; i < entries.length; i += rows) {
        const [name, node] = entries[i];
        ctx.out(name, nameStyle(name, node));
        if (i + rows < entries.length) ctx.out(" ".repeat(widths[Math.floor(i / rows)] - name.length));
      }
      ctx.out("\n");
    }
  }

  function printLong(ctx, entries, human) {
    const size = (node) => {
      const bytes = nodeSize(node);
      return human && bytes >= 1024 ? `${(bytes / 1024).toFixed(1)}K` : String(bytes);
    };
    const width = Math.max(...entries.map(([, node]) => size(node).length));
    for (const [name, node] of entries) {
      const style = nameStyle(name, node);
      const mode = node.dir ? "drwxr-xr-x" : style ? "-rwxr-xr-x" : "-rw-r--r--";
      const links = node.dir ? 2 + [...node.dir.values()].filter((child) => child.dir).length : 1;
      const time = node.mtime;
      const date = `${MONTHS[time.getUTCMonth()]} ${String(time.getUTCDate()).padStart(2)} ${two(time.getUTCHours())}:${two(time.getUTCMinutes())}`;
      ctx.out(`${mode} ${links} root root ${size(node).padStart(width)} ${date} `);
      ctx.out(name + "\n", ctx.tty ? style : undefined);
    }
  }

  define("ls dir", "Files", "ls [-a] [-l] [-h] [-1] [file ...]", "List the contents of a directory.", [
    ["-a", "include names that start with a dot"], ["-l", "one line for each entry, with size and date"],
    ["-h", "with -l, show sizes in K"], ["-1", "one name on each line"]
  ], (ctx) => {
    const [opt, names] = flags(ctx.args, "alhA1");
    let code = 0;
    const files = [];
    const dirs = [];
    for (const name of names.length ? names : ["."]) {
      const path = ctx.shell.path(name);
      try {
        const node = fs.lookup(path);
        if (name.endsWith("/") && !node.dir) throw new FsError("ENOTDIR");
        (node.dir ? dirs : files).push([name, node, path]);
      } catch (err) {
        code = ctx.fail(`cannot access '${name}': ${err.message}`, 2);
      }
    }
    const print = (entries) => (opt.l ? printLong(ctx, entries, opt.h) : printNames(ctx, entries, opt[1]));
    if (files.length) print(files.sort((a, b) => byName(a[0], b[0])));
    dirs.forEach(([name, node, path], index) => {
      if (names.length > 1) {
        if (index || files.length) ctx.line();
        ctx.line(`${name}:`);
      }
      let entries = [...node.dir].sort((a, b) => byName(a[0], b[0]));
      if (!opt.a && !opt.A) entries = entries.filter(([entry]) => entry[0] !== ".");
      if (opt.a) entries.unshift([".", node], ["..", fs.lookup(parentOf(path))]);
      if (opt.l) ctx.line(`total ${entries.reduce((sum, [, child]) => sum + Math.ceil(nodeSize(child) / 4096) * 4, 0)}`);
      if (entries.length) print(entries);
    });
    return code;
  });

  define("cd", "Files", "cd [directory]", "Change the current directory.", [
    ["..", "the parent directory"], ["~", "your home directory, also the default"], ["-", "the previous directory"]
  ], (ctx) => {
    const { shell, args } = ctx;
    if (args.length > 1) {
      ctx.err("bash: cd: too many arguments\n");
      return 1;
    }
    let target = args[0] === undefined ? HOME : args[0];
    if (target === "-") {
      target = shell.vars.get("OLDPWD");
      if (!target) {
        ctx.err("bash: cd: OLDPWD not set\n");
        return 1;
      }
      ctx.line(target);
    }
    const path = shell.path(target);
    try {
      if (!fs.lookup(path).dir) throw new FsError("ENOTDIR");
    } catch (err) {
      ctx.err(`bash: cd: ${target}: ${err.message}\n`);
      return 1;
    }
    shell.chdir(path);
    return 0;
  });

  define("pwd", "Files", "pwd", "Print the current directory.", [], (ctx) => ctx.line(ctx.shell.cwd));

  define("tree", "Files", "tree [-a] [directory]", "Show a directory and everything in it as a tree.", [
    ["-a", "include names that start with a dot"]
  ], (ctx) => {
    const [opt, [name = "."]] = flags(ctx.args, "a");
    const path = ctx.shell.path(name);
    if (!fs.isDir(path)) {
      ctx.line(`${name}  [error opening dir]`);
      ctx.line("\n0 directories, 0 files");
      return 2;
    }
    const count = { dirs: 0, files: 0 };
    const walk = (node, indent) => {
      const entries = [...node.dir].filter(([entry]) => opt.a || entry[0] !== ".").sort((a, b) => byName(a[0], b[0]));
      entries.forEach(([entry, child], index) => {
        const last = index === entries.length - 1;
        count[child.dir ? "dirs" : "files"]++;
        ctx.out(indent + (last ? "└── " : "├── "));
        ctx.line(entry, ctx.tty ? nameStyle(entry, child) : undefined);
        if (child.dir) walk(child, indent + (last ? "    " : "│   "));
      });
    };
    ctx.line(name, ctx.tty ? "term-dir" : undefined);
    walk(fs.lookup(path), "");
    ctx.line(`\n${plural(count.dirs, "directory", "directories")}, ${plural(count.files, "file", "files")}`);
    return 0;
  });

  /** Call `use(text, name)` for each named file, or once for stdin. Returns the exit code. */
  async function eachInput(ctx, names, use, message = (name, err) => `${name}: ${err.message}`) {
    let code = 0;
    for (const name of names.length ? names : ["-"]) {
      let text;
      if (name === "-") {
        text = await readAll(ctx.stdin, ctx.signal);
      } else {
        try {
          text = fs.read(ctx.shell.path(name));
        } catch (err) {
          code = ctx.fail(message(name, err));
          continue;
        }
      }
      await use(text, name);
    }
    return code;
  }

  define("cat", "Files", "cat [-n] [file ...]", "Print files. With no file, copy what you type until Ctrl+D.", [
    ["-n", "number the lines"]
  ], async (ctx) => {
    const [opt, names] = flags(ctx.args, "n");
    let number = 0;
    const numbered = (line) => `${String(++number).padStart(6)}\t${line}`;
    if (!names.length) {
      for await (const line of readLines(ctx.stdin, ctx.signal)) ctx.line(opt.n ? numbered(line) : line);
      return 0;
    }
    return eachInput(ctx, names, (text) => {
      ctx.out(opt.n ? text.replace(/.*\n|.+$/g, numbered) : text);
    });
  });

  const toLines = (text) => {
    const lines = text.split("\n");
    if (lines[lines.length - 1] === "") lines.pop();
    return lines;
  };

  function lineCount(ctx, value = "10") {
    if (!/^[+-]?\d+$/.test(value)) throw new UsageError(`invalid number of lines: '${value}'`);
    return Math.abs(Number(value));
  }

  /** `head -5` and `tail -5` are short for -n 5. */
  const shortCount = (args) => args.flatMap((arg) => (/^-\d+$/.test(arg) ? ["-n", arg.slice(1)] : [arg]));
  const openError = (name, err) => (err.code === "EISDIR"
    ? `error reading '${name}': ${err.message}` : `cannot open '${name}' for reading: ${err.message}`);

  function fileHeaders(ctx, names) {
    let first = true;
    return (name) => {
      if (names.length < 2) return;
      ctx.line(`${first ? "" : "\n"}==> ${name} <==`);
      first = false;
    };
  }

  define("head", "Files", "head [-n lines] [file ...]", "Print the first lines of a file (10 by default).", [
    ["-n N", "print N lines"]
  ], async (ctx) => {
    const [opt, names] = flags(shortCount(ctx.args), "", "n");
    const count = lineCount(ctx, opt.n);
    if (!names.length) {
      let left = count;
      if (left) {
        for await (const line of readLines(ctx.stdin, ctx.signal)) {
          ctx.line(line);
          if (--left === 0) break;
        }
      }
      return 0;
    }
    const header = fileHeaders(ctx, names);
    return eachInput(ctx, names, (text, name) => {
      header(name);
      toLines(text).slice(0, count).forEach((line) => ctx.line(line));
    }, openError);
  });

  define("tail", "Files", "tail [-n lines] [-f] [file ...]", "Print the last lines of a file (10 by default).", [
    ["-n N", "print N lines"], ["-f", "keep printing lines as they are added, until Ctrl+C"]
  ], async (ctx) => {
    const [opt, names] = flags(shortCount(ctx.args), "f", "n");
    const count = lineCount(ctx, opt.n);
    const header = fileHeaders(ctx, names);
    const code = await eachInput(ctx, names, (text, name) => {
      header(name);
      (count ? toLines(text).slice(-count) : []).forEach((line) => ctx.line(line, logStyle(line)));
    }, openError);
    const followed = opt.f ? names.map((name) => ctx.shell.path(name)).filter((path) => fs.exists(path) && !fs.isDir(path)) : [];
    if (!followed.length) return code;
    const stops = [];
    try {
      await new Promise((_, reject) => {
        for (const path of followed) {
          stops.push(fs.watch(path, (added, all) => {
            try {
              if (added === null) ctx.err(`tail: ${baseName(path)}: file truncated\n`);
              toLines(added === null ? all : added).forEach((line) => ctx.line(line, logStyle(line)));
            } catch (err) {
              reject(err);
            }
          }));
        }
        ctx.signal.addEventListener("abort", () => reject(new Interrupted()));
      });
    } finally {
      stops.forEach((stop) => stop());
    }
    return code;
  });

  const logStyle = (line) => {
    const match = / (CRITICAL|HIGH|MEDIUM|LOW) /.exec(line);
    return match ? `term-${match[1].toLowerCase()}` : undefined;
  };

  const missing = (what) => new UsageError(what);

  define("touch", "Files", "touch file ...", "Create empty files, or update their dates.", [], (ctx) => {
    const [, names] = flags(ctx.args, "");
    if (!names.length) throw missing("missing file operand");
    let code = 0;
    for (const name of names) {
      const path = ctx.shell.path(name);
      try {
        if (fs.exists(path)) fs.lookup(path).mtime = new Date();
        else fs.write(path, "");
      } catch (err) {
        code = ctx.fail(`cannot touch '${name}': ${err.message}`);
      }
    }
    return code;
  });

  define("mkdir", "Files", "mkdir [-p] directory ...", "Create directories.", [
    ["-p", "create parent directories too, and accept ones that exist"]
  ], (ctx) => {
    const [opt, names] = flags(ctx.args, "p");
    if (!names.length) throw missing("missing operand");
    let code = 0;
    for (const name of names) {
      try {
        const parts = split(ctx.shell.path(name));
        parts.forEach((_, index) => {
          const path = "/" + parts.slice(0, index + 1).join("/");
          if (!opt.p && index < parts.length - 1) return;
          if (opt.p && fs.isDir(path)) return;
          fs.mkdir(path);
        });
        if (!parts.length && !opt.p) throw new FsError("EEXIST");
      } catch (err) {
        code = ctx.fail(`cannot create directory ‘${name}’: ${err.message}`);
      }
    }
    return code;
  });

  define("rm", "Files", "rm [-r] [-f] file ...", "Remove files. There is no undo, but `reset` restores the defaults.", [
    ["-r", "remove directories and what is in them"], ["-f", "ignore files that do not exist"]
  ], (ctx) => {
    const [opt, names] = flags(ctx.args, "rRf");
    if (!names.length) {
      if (opt.f) return 0;
      throw missing("missing operand");
    }
    let code = 0;
    for (const name of names) {
      const path = ctx.shell.path(name);
      try {
        const node = fs.lookup(path);
        if (path === "/") {
          ctx.err("rm: it is dangerous to operate recursively on '/'\nrm: use --no-preserve-root to override this failsafe\n");
          code = 1;
        } else if (node.dir && !opt.r && !opt.R) {
          code = ctx.fail(`cannot remove '${name}': ${FS_ERRORS.EISDIR}`);
        } else if ((ctx.shell.cwd + "/").startsWith(path + "/")) {
          code = ctx.fail(`refusing to remove '${name}': it contains the current directory`);
        } else {
          fs.remove(path);
        }
      } catch (err) {
        if (!(opt.f && err.code === "ENOENT")) code = ctx.fail(`cannot remove '${name}': ${err.message}`);
      }
    }
    return code;
  });

  define("rmdir", "Files", "rmdir directory ...", "Remove empty directories.", [], (ctx) => {
    if (!ctx.args.length) throw missing("missing operand");
    let code = 0;
    for (const name of ctx.args) {
      try {
        const path = ctx.shell.path(name);
        const node = fs.lookup(path);
        if (!node.dir) throw new FsError("ENOTDIR");
        if (node.dir.size) throw new FsError("ENOTEMPTY");
        fs.remove(path);
      } catch (err) {
        code = ctx.fail(`failed to remove '${name}': ${err.message}`);
      }
    }
    return code;
  });

  /** Shared by cp and mv: work out where each source goes, then call `action(from, to, name, shownTarget)`. */
  function transfer(ctx, names, action) {
    if (!names.length) throw missing("missing file operand");
    if (names.length === 1) throw missing(`missing destination file operand after '${names[0]}'`);
    const target = names.pop();
    const targetPath = ctx.shell.path(target);
    const intoDir = fs.isDir(targetPath);
    if (!intoDir && (names.length > 1 || target.endsWith("/"))) {
      return ctx.fail(names.length > 1
        ? `target '${target}': ${fs.exists(targetPath) ? FS_ERRORS.ENOTDIR : FS_ERRORS.ENOENT}`
        : `cannot create regular file '${target}': ${FS_ERRORS.ENOTDIR}`);
    }
    let code = 0;
    for (const name of names) {
      const from = ctx.shell.path(name);
      if (!fs.exists(from)) {
        code = ctx.fail(`cannot stat '${name}': ${FS_ERRORS.ENOENT}`);
        continue;
      }
      const to = intoDir ? join(targetPath, baseName(from)) : targetPath;
      const shown = intoDir ? `${target.replace(/\/$/, "")}/${baseName(from)}` : target;
      try {
        if (from === to) throw new Error(`'${name}' and '${shown}' are the same file`);
        action(from, to, name, shown);
      } catch (err) {
        code = ctx.fail(err instanceof FsError ? `cannot create regular file '${shown}': ${err.message}` : err.message);
      }
    }
    return code;
  }

  function replaceCheck(from, to, shown) {
    if (!fs.exists(to)) return;
    if (fs.isDir(to) && !fs.isDir(from)) throw new Error(`cannot overwrite directory '${shown}' with non-directory`);
    if (!fs.isDir(to) && fs.isDir(from)) throw new Error(`cannot overwrite non-directory '${shown}' with directory`);
  }

  define("cp", "Files", "cp [-r] source ... target", "Copy files.", [["-r", "copy directories and what is in them"]], (ctx) => {
    const [opt, names] = flags(ctx.args, "rRa");
    return transfer(ctx, names, (from, to, name, shown) => {
      if (fs.isDir(from)) {
        if (!opt.r && !opt.R && !opt.a) throw new Error(`-r not specified; omitting directory '${name}'`);
        if (to.startsWith(from + "/")) throw new Error(`cannot copy a directory, '${name}', into itself, '${shown}'`);
      }
      replaceCheck(from, to, shown);
      fs.place(to, fs.copyNode(fs.lookup(from)));
    });
  });

  define("mv", "Files", "mv source ... target", "Move or rename files.", [], (ctx) => {
    const [, names] = flags(ctx.args, "f");
    return transfer(ctx, names, (from, to, name, shown) => {
      if (to.startsWith(from + "/")) throw new Error(`cannot move '${name}' to a subdirectory of itself, '${shown}'`);
      replaceCheck(from, to, shown);
      const node = fs.lookup(from);
      if (fs.exists(to) && fs.isDir(to) && fs.lookup(to).dir.size) throw new Error(`cannot move '${name}' to '${shown}': ${FS_ERRORS.ENOTEMPTY}`);
      fs.place(to, node);
      fs.remove(from);
      if ((ctx.shell.cwd + "/").startsWith(from + "/")) ctx.shell.chdir(to + ctx.shell.cwd.slice(from.length));
    });
  });

  define("echo", "Files", "echo [-n] [-e] [text ...]", "Print text.", [
    ["-n", "no newline at the end"], ["-e", "turn \\n and \\t into a newline and a tab"]
  ], (ctx) => {
    const args = [...ctx.args];
    let newline = true;
    let escapes = false;
    while (args.length && /^-[neE]+$/.test(args[0])) {
      const option = args.shift();
      if (option.includes("n")) newline = false;
      if (option.includes("e")) escapes = true;
    }
    let text = args.join(" ");
    if (escapes) text = text.replace(/\\([nt\\])/g, (_, char) => ({ n: "\n", t: "\t", "\\": "\\" })[char]);
    ctx.out(text + (newline ? "\n" : ""));
  });

  /** Basic regular expressions keep + ? | ( ) { } literal unless they are escaped; JavaScript is the reverse. */
  const fromBasicRegex = (pattern) => pattern.replace(/\\?[+?|(){}]/g, (match) => (match.length === 2 ? match[1] : `\\${match}`));

  define("grep egrep fgrep", "Files", "grep [-i] [-v] [-n] [-c] [-l] [-r] [-E] [-F] pattern [file ...]", "Print the lines that match a pattern.", [
    ["-i", "ignore case"], ["-v", "print the lines that do not match"], ["-n", "show line numbers"], ["-c", "count matching lines"],
    ["-l", "print only the names of files that match"], ["-r", "search directories"], ["-E", "extended regular expression"], ["-F", "plain text, not a pattern"]
  ], async (ctx) => {
    const [opt, [pattern, ...names]] = flags(ctx.args, "ivnclrREFhH");
    if (pattern === undefined) {
      ctx.err("Usage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n");
      return 2;
    }
    let regex;
    try {
      const plain = opt.F || ctx.name === "fgrep";
      const source = plain ? escapeRegex(pattern) : opt.E || ctx.name === "egrep" ? pattern : fromBasicRegex(pattern);
      regex = new RegExp(source, opt.i ? "gi" : "g");
    } catch (err) {
      return ctx.fail("Invalid regular expression", 2);
    }

    const recursive = opt.r || opt.R;
    let code = 1;
    let failed = false;
    const files = [];
    const collect = (name) => {
      const path = ctx.shell.path(name);
      try {
        const node = fs.lookup(path);
        if (!node.dir) files.push([name, node.content]);
        else if (recursive) [...node.dir.keys()].sort(byName).forEach((entry) => collect(`${name.replace(/\/$/, "")}/${entry}`));
        else {
          ctx.err(`${ctx.name}: ${name}: Is a directory\n`);
          failed = true;
        }
      } catch (err) {
        ctx.err(`${ctx.name}: ${name}: ${err.message}\n`);
        failed = true;
      }
    };
    names.length || !recursive ? names.forEach(collect) : [...fs.lookup(ctx.shell.cwd).dir.keys()].sort(byName).forEach(collect);
    const withNames = (files.length > 1 || recursive || opt.H) && !opt.h;

    const search = async (lines, name) => {
      let count = 0;
      let number = 0;
      for await (const line of lines) {
        number++;
        regex.lastIndex = 0;
        if (regex.test(line) === Boolean(opt.v)) continue;
        count++;
        if (opt.c || opt.l) continue;
        if (withNames) ctx.out(`${name}:`, ctx.tty ? "term-dim" : undefined);
        if (opt.n) ctx.out(`${number}:`, ctx.tty ? "term-dim" : undefined);
        if (opt.v || !ctx.tty) {
          ctx.line(line);
          continue;
        }
        let end = 0;
        for (const match of line.matchAll(regex)) {
          if (!match[0]) continue;
          ctx.out(line.slice(end, match.index));
          ctx.out(match[0], "term-match");
          end = match.index + match[0].length;
        }
        ctx.line(line.slice(end));
      }
      if (count) code = 0;
      if (opt.l && count) ctx.line(name);
      else if (opt.c && !opt.l) ctx.line((withNames ? `${name}:` : "") + count);
    };
    if (names.length || recursive) for (const [name, content] of files) await search(toLines(content), name);
    else await search(readLines(ctx.stdin, ctx.signal), "(standard input)");
    return failed ? 2 : code;
  });

  define("find", "Files", "find [directory ...] [-name pattern] [-iname pattern] [-type f|d] [-maxdepth n]", "Find files by name.", [
    ["-name P", "names that match P, for example \"*.txt\""], ["-iname P", "the same, ignoring case"],
    ["-type T", "f for files, d for directories"], ["-maxdepth N", "go down at most N levels"]
  ], (ctx) => {
    const args = [...ctx.args];
    const starts = [];
    while (args.length && args[0][0] !== "-") starts.push(args.shift());
    const tests = [];
    let maxDepth = Infinity;
    while (args.length) {
      const test = args.shift();
      if (!["-name", "-iname", "-type", "-maxdepth"].includes(test)) return ctx.fail(`unknown predicate \`${test}'`);
      const value = args.shift();
      if (value === undefined) return ctx.fail(`missing argument to \`${test}'`);
      if (test === "-maxdepth") {
        if (!/^\d+$/.test(value)) return ctx.fail(`Expected a positive decimal integer argument to -maxdepth, but got ‘${value}’`);
        maxDepth = Number(value);
      } else if (test === "-type") {
        if (!["f", "d"].includes(value)) return ctx.fail(`Unknown argument to -type: ${value}`);
        tests.push((name, node) => Boolean(node.dir) === (value === "d"));
      } else {
        const regex = globRegex(value, test === "-iname" ? "i" : "");
        tests.push((name) => regex.test(name));
      }
    }
    let code = 0;
    const walk = (shown, path, node, depth) => {
      if (tests.every((test) => test(shown === "." ? "." : baseName(path), node))) ctx.line(shown);
      if (!node.dir || depth >= maxDepth) return;
      for (const [name, child] of node.dir) walk(`${shown.replace(/\/$/, "")}/${name}`, join(path, name), child, depth + 1);
    };
    for (const start of starts.length ? starts : ["."]) {
      const path = ctx.shell.path(start);
      if (fs.exists(path)) walk(start, path, fs.lookup(path), 0);
      else code = ctx.fail(`‘${start}’: ${FS_ERRORS.ENOENT}`);
    }
    return code;
  });

  define("wc", "Files", "wc [-l] [-w] [-c] [file ...]", "Count lines, words and bytes.", [
    ["-l", "lines"], ["-w", "words"], ["-c", "bytes"]
  ], async (ctx) => {
    const [opt, names] = flags(ctx.args, "lwc");
    const all = !opt.l && !opt.w && !opt.c;
    const rows = [];
    const code = await eachInput(ctx, names, (text, name) => rows.push([
      [(text.match(/\n/g) || []).length, (text.match(/\S+/g) || []).length, byteLength(text)], names.length ? name : ""
    ]));
    if (names.length > 1) rows.push([rows.reduce((sum, [row]) => sum.map((n, i) => n + row[i]), [0, 0, 0]), "total"]);
    const pick = (row) => row.filter((_, i) => all || [opt.l, opt.w, opt.c][i]);
    const single = rows.length === 1 && pick(rows[0][0]).length === 1;
    const width = single ? 1 : names.length ? Math.max(...rows.map(([row]) => String(row[2]).length), 1) : 7;
    for (const [row, name] of rows) ctx.line(`${pick(row).map((n) => String(n).padStart(width)).join(" ")}${name && ` ${name}`}`);
    return code;
  });

  define("nano", "Files", "nano file", "Edit a file. Ctrl+O saves, Ctrl+X exits.", [], async (ctx) => {
    const [name] = ctx.args;
    if (!ctx.tty) return ctx.fail("standard output is not a terminal");
    if (!name) throw missing("missing file name");
    const path = ctx.shell.path(name);
    let text = "";
    let isNew = false;
    try {
      text = fs.read(path);
    } catch (err) {
      if (err.code !== "ENOENT" || !fs.isDir(parentOf(path))) return ctx.fail(`${name}: ${err.message}`);
      isNew = true;
    }
    await openEditor(ctx.terminal, { name, text, isNew, save: (content) => fs.write(path, content) });
    return 0;
  });

  // ── 5. SYSTEM COMMANDS ─────────────────────────────────────────────

  const fixed = (text) => (ctx) => ctx.line(text);
  define("whoami", "System", "whoami", "Print your user name.", [], fixed("root"));
  define("hostname", "System", "hostname", "Print the name of this machine.", [], fixed(HOSTNAME));
  define("uname", "System", "uname [-a]", "Print the system name.", [["-a", "print everything"]], (ctx) => {
    const [opt] = flags(ctx.args, "asnrm");
    ctx.line(opt.a ? `Linux ${HOSTNAME} 6.1.0-browser #1 SMP virtual x86_64 GNU/Linux`
      : opt.n ? HOSTNAME : opt.r ? "6.1.0-browser" : opt.m ? "x86_64" : "Linux");
  });

  define("date", "System", "date [+format]", "Print the date and time in UTC.", [
    ["+FORMAT", "%Y %m %d %H %M %S %F %T %a %b %s %Z"]
  ], (ctx) => {
    const now = new Date();
    const values = {
      Y: now.getUTCFullYear(), m: two(now.getUTCMonth() + 1), d: two(now.getUTCDate()), e: String(now.getUTCDate()).padStart(2),
      H: two(now.getUTCHours()), M: two(now.getUTCMinutes()), S: two(now.getUTCSeconds()), a: DAYS[now.getUTCDay()],
      b: MONTHS[now.getUTCMonth()], s: Math.floor(now / 1000), Z: "UTC", F: now.toISOString().slice(0, 10), T: now.toISOString().slice(11, 19), "%": "%"
    };
    const args = ctx.args.filter((arg) => arg !== "-u");
    if (args[0] && args[0][0] !== "+") return ctx.fail(`invalid date '${args[0]}'`);
    const format = args[0] ? args[0].slice(1) : "%a %b %e %T %Z %Y";
    ctx.line(format.replace(/%([YmdeHMSabsZFT%])/g, (_, code) => values[code]));
    return 0;
  });

  define("uptime", "System", "uptime", "Show how long this page has been open. `waf stats` shows the server.", [], (ctx) => {
    const minutes = Math.floor((Date.now() - STARTED) / 60000);
    const time = minutes < 60 ? `${minutes} min` : `${Math.floor(minutes / 60)}:${two(minutes % 60)}`;
    ctx.line(` ${new Date().toISOString().slice(11, 19)} up ${time},  1 user`);
  });

  define("history", "System", "history [-c]", "Show the commands you have run.", [["-c", "clear the list"]], (ctx) => {
    const [opt] = flags(ctx.args, "c");
    if (opt.c) ctx.terminal.clearHistory();
    else ctx.terminal.history.forEach((line, index) => ctx.line(`${String(index + 1).padStart(5)}  ${line}`));
  });

  define("env printenv", "System", "env", "Show the environment variables.", [], (ctx) => {
    if (ctx.name === "printenv" && ctx.args[0]) {
      if (!ctx.shell.exported.has(ctx.args[0])) return 1;
      ctx.line(ctx.shell.vars.get(ctx.args[0]));
      return 0;
    }
    for (const name of ctx.shell.exported) ctx.line(`${name}=${ctx.shell.vars.get(name)}`);
    return 0;
  });

  define("export", "System", "export [name[=value] ...]", "Set environment variables for this terminal.", [], (ctx) => {
    if (!ctx.args.length) {
      for (const name of [...ctx.shell.exported].sort()) ctx.line(`declare -x ${name}="${ctx.shell.vars.get(name)}"`);
      return 0;
    }
    let code = 0;
    for (const arg of ctx.args) {
      const [, name, value] = /^([^=]*)(?:=([\s\S]*))?$/.exec(arg);
      if (!/^[A-Za-z_]\w*$/.test(name)) {
        ctx.err(`bash: export: \`${arg}': not a valid identifier\n`);
        code = 1;
        continue;
      }
      if (value !== undefined) ctx.shell.vars.set(name, value);
      if (ctx.shell.vars.has(name)) ctx.shell.exported.add(name);
    }
    return code;
  });

  define("unset", "System", "unset name ...", "Remove environment variables.", [], (ctx) => {
    ctx.args.forEach((name) => {
      ctx.shell.vars.delete(name);
      ctx.shell.exported.delete(name);
    });
  });

  define("clear cls", "System", "clear", "Clear the screen. Ctrl+L does the same.", [], (ctx) => ctx.terminal.clear());

  define("reset", "System", "reset", "Undo every change to the files and restore the defaults.", [], (ctx) => {
    fs.reset();
    if (!fs.isDir(ctx.shell.cwd)) ctx.shell.chdir(HOME);
    ctx.terminal.clear();
    ctx.line("The default files are back.");
  });

  function manPage(name) {
    const { usage, about, options } = COMMANDS.get(name);
    const width = Math.max(0, ...options.map(([flag]) => flag.length));
    const lines = ["NAME", `    ${name} - ${about}`, "", "SYNOPSIS", ...usage.split("\n").map((line) => `    ${line}`)];
    if (options.length) lines.push("", "OPTIONS", ...options.map(([flag, text]) => `    ${flag.padEnd(width)}  ${text}`));
    return lines.join("\n") + "\n";
  }

  define("man", "System", "man command", "Show the manual page for a command.", [], (ctx) => {
    const [name] = ctx.args;
    if (!name) {
      ctx.err("What manual page do you want?\nFor example, try 'man waf'.\n");
      return 1;
    }
    if (!COMMANDS.has(name)) {
      ctx.err(`No manual entry for ${name}\n`);
      return 16;
    }
    ctx.out(manPage(name));
    return 0;
  });

  define("help", "System", "help", "List the commands and shortcuts.", [], (ctx) => {
    for (const group of ["WAF", "Files", "System"]) {
      const names = [...COMMANDS].filter(([, command]) => command.group === group).map(([name]) => name);
      ctx.line(group, "term-accent");
      ctx.line(`  ${names.join("  ")}`);
    }
    ctx.line("Shell", "term-accent");
    ctx.line("  a | b   a && b   a ; b   > file   >> file   $VAR   *.txt   'quotes'");
    ctx.line("Keys", "term-accent");
    ctx.line("  Tab complete   Up/Down history   Ctrl+C stop   Ctrl+L clear   Esc then Tab leave");
    ctx.line("\nTry `waf inspect \"1 OR 1=1\"`, `cat README.md`, or `man waf`.");
  });

  for (const name of ["true", "false"]) {
    define(name, "System", name, `Do nothing and ${name === "true" ? "succeed" : "fail"}.`, [], () => (name === "true" ? 0 : 1));
  }

  // ── 6. WAF COMMANDS ────────────────────────────────────────────────

  const NEED_KEY = "this command needs the admin key. Run 'waf login' first.";

  class ApiError extends Error {}

  /** Turn a failed API response into a sentence. */
  function describeFailure({ status, headers, data }) {
    if (status === 429) return `too many requests (${data.limit} limit). Wait ${headers.get("Retry-After") || 60} seconds and try again.`;
    if (status === 403) return `the WAF blocked this request (403, ${data.request_id || "no request ID"})`;
    if (typeof data.detail === "string") return `${data.detail} (HTTP ${status})`;
    return `the server answered HTTP ${status}`;
  }

  async function adminRequest(ctx, path, options = {}) {
    if (!auth.key) throw new ApiError(NEED_KEY);
    const result = await api.json(path, { ...options, admin: true, signal: ctx.signal });
    if (result.status === 401) {
      auth.set(null);
      throw new ApiError("the server no longer accepts this admin key, so it was removed. Run 'waf login' again.");
    }
    if (result.status !== 200) throw new ApiError(describeFailure(result));
    return result.data;
  }

  function statusRows(stats) {
    return [
      ["Engine", "running", "text-green"],
      ["Rules", String(stats.total_rules)],
      ["Requests inspected", stats.requests_analyzed.toLocaleString("en-US")],
      ["Requests blocked", stats.blocked_requests.toLocaleString("en-US")],
      ["Blocked addresses", String(stats.blocked_ips)],
      ["State", stats.backend === "redis" ? "in Redis" : "in memory, cleared by a restart"],
      live.streamConnected ? ["Threat stream", "connected"] : ["Threat stream", "not connected", "text-orange"]
    ].map(([label, value, style]) => [label.padEnd(20), value, style]);
  }

  async function wafStatus(ctx, args) {
    const stats = await live.refresh(ctx.signal);
    const rows = statusRows(stats);
    if (!args.includes("--live") || !ctx.tty) {
      rows.forEach(([label, value, style]) => {
        ctx.out(label);
        ctx.line(value, style);
      });
      return 0;
    }
    // Live values are updated in place. Nothing around them moves: not the
    // scrollback, and not the line being typed.
    const values = rows.map(([label, value, style]) => {
      ctx.out(label);
      const span = ctx.terminal.write(value, style);
      ctx.out("\n");
      return span;
    });
    const update = () => {
      if (!values.some((span) => span.isConnected)) {
        live.removeEventListener("stats", update);
        live.removeEventListener("stream", update);
        return;
      }
      statusRows(live.stats).forEach(([, value, style], index) => {
        values[index].textContent = value;
        values[index].className = style || "";
      });
    };
    ctx.terminal.setLive(() => {
      live.removeEventListener("stats", update);
      live.removeEventListener("stream", update);
    });
    live.addEventListener("stats", update);
    live.addEventListener("stream", update);
    return 0;
  }

  /** Inspect one payload and print the verdict. The terminal announces it so the page can draw the pipeline. */
  async function inspectPayload(ctx, payload) {
    if (payload.length > MAX_PAYLOAD) return ctx.fail(`payload is longer than ${MAX_PAYLOAD} characters`);
    const request = api.inspect(payload, ctx.signal);
    request.catch(() => {});
    ctx.terminal.element.dispatchEvent(new CustomEvent("waf:inspect", { bubbles: true, detail: { payload, request } }));
    const result = await request;
    const { status, data } = result;
    if (status === 200) {
      ctx.out("ALLOWED (200)", "text-green");
      ctx.line(`  ${result.headers.get("X-WAF-Request-ID") || ""}`, "term-dim");
      return 0;
    }
    if (status !== 403) return ctx.fail(describeFailure(result));
    ctx.out("BLOCKED (403)", "text-red");
    ctx.line(`  ${data.request_id}`, "term-dim");
    for (const violation of data.violations || []) {
      ctx.out(`  ${violation.rule_id.padEnd(9)} `, "text-blue");
      ctx.out(`${violation.threat_level.toUpperCase().padEnd(9)}`, `term-${violation.threat_level}`);
      ctx.line(violation.rule_name);
      ctx.line(`            matched: ${violation.matched_content}`, "term-dim");
    }
    return 0;
  }

  async function wafInspect(ctx, args) {
    if (args.length) return inspectPayload(ctx, args.join(" "));
    if (!ctx.stdin.tty) return inspectPayload(ctx, (await readAll(ctx.stdin, ctx.signal)).replace(/\n$/, ""));
    ctx.line("Type a payload and press Enter. It is sent exactly as typed, no quotes needed.", "term-dim");
    ctx.line("Ctrl+C or `exit` returns to the shell.", "term-dim");
    for (;;) {
      const payload = await ctx.terminal.readLine({ prompt: "inspect> ", mode: "inspect", signal: ctx.signal });
      if (payload === null || payload.trim() === "exit") return 0;
      if (!payload.trim()) continue;
      try {
        await inspectPayload(ctx, payload);
      } catch (err) {
        if (err instanceof Interrupted) throw err;
        ctx.fail(err.message);
      }
    }
  }

  async function wafRules(ctx, args) {
    let level = null;
    if (args.length) {
      const match = /^--level(?:=(.*))?$/.exec(args[0]);
      if (!match) return ctx.fail(`rules: unrecognized option '${args[0]}'`, 2);
      level = (match[1] || args[1] || "").toLowerCase();
      if (!LEVELS.includes(level)) return ctx.fail(`rules: --level must be one of: ${LEVELS.join(", ")}`, 2);
    }
    const { rules } = await adminRequest(ctx, "/api/admin/rules");
    const shown = rules.filter((rule) => !level || rule.threat_level === level);
    for (const rule of shown) {
      ctx.out(`${rule.id.padEnd(9)} `, ctx.tty ? "text-blue" : undefined);
      ctx.out(rule.threat_level.toUpperCase().padEnd(9), ctx.tty ? `term-${rule.threat_level}` : undefined);
      ctx.line(rule.name);
    }
    if (ctx.tty) ctx.line(`${plural(shown.length, "rule", "rules")}${level ? ` at level ${level}` : ""}`, "term-dim");
    return 0;
  }

  async function wafStats(ctx) {
    const stats = await live.refresh(ctx.signal);
    const levels = LEVELS.map((level) => `${level} ${stats.rules_by_level[level]}`).join(", ");
    [
      ["Requests inspected", stats.requests_analyzed], ["Requests blocked", stats.blocked_requests],
      ["Blocked addresses", stats.blocked_ips], ["Rules", `${stats.total_rules} (${levels})`],
      ["State", stats.backend], ["Server uptime", `${Math.round(stats.uptime_seconds)} s`]
    ].forEach(([label, value]) => ctx.line(label.padEnd(20) + value));
    return 0;
  }

  async function wafBlock(ctx, [ip, ...reason]) {
    if (!ip) return ctx.fail("usage: waf block <ip> [reason]", 2);
    await adminRequest(ctx, "/api/admin/blocklist", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ip, reason: reason.join(" ") })
    });
    ctx.line(`Blocked ${ip}`);
    changedBlocklist();
    return 0;
  }

  async function wafUnblock(ctx, [ip]) {
    if (!ip) return ctx.fail("usage: waf unblock <ip>", 2);
    const data = await adminRequest(ctx, `/api/admin/blocklist/${encodeURIComponent(ip)}`, { method: "DELETE" });
    if (!data.was_present) return ctx.fail(`${ip} is not on the blocklist`);
    ctx.line(`Unblocked ${ip}`);
    changedBlocklist();
    return 0;
  }

  function changedBlocklist() {
    live.dispatchEvent(new Event("blocklist"));
    live.refresh().catch(() => {});
  }

  async function wafBlocklist(ctx) {
    const { blocked_ips: ips } = await adminRequest(ctx, "/api/admin/blocklist");
    if (!ips.length) ctx.line("No IPs are blocked.");
    [...ips].sort().forEach((ip) => ctx.line(ip));
    return 0;
  }

  async function wafLogin(ctx, args) {
    if (args.length) return ctx.fail("login: do not put the key on the command line. Run 'waf login' and type it at the prompt.", 2);
    if (!ctx.stdin.tty || !ctx.tty) return ctx.fail("login: needs a terminal to ask for the key");
    const key = await ctx.terminal.readLine({ prompt: "Admin key: ", mask: true, signal: ctx.signal });
    if (!key) return ctx.fail("login: no key entered");
    if (!/^[\x21-\x7e]+$/.test(key)) return ctx.fail("login: the key has characters that cannot be sent in a header");
    const result = await api.json("/api/admin/stats", { signal: ctx.signal, headers: { "X-Admin-Key": key } });
    if (result.status === 401) return ctx.fail("login: the server rejected this key");
    if (result.status !== 200) return ctx.fail(`login: ${describeFailure(result)}`);
    auth.set(key);
    ctx.line("Logged in. The key is stored in this browser until you run 'waf logout'.", "text-green");
    return 0;
  }

  function wafLogout(ctx) {
    if (!auth.key) return ctx.fail("logout: you are not logged in");
    auth.set(null);
    ctx.line("Logged out. The key was removed from this browser.");
    return 0;
  }

  const WAF = {
    status: [wafStatus, "[--live]", "engine status; --live keeps the numbers current"],
    inspect: [wafInspect, "[\"payload\"]", "send a payload through the WAF; no payload opens a prompt"],
    stats: [wafStats, "", "counters, rule levels and state store"],
    rules: [wafRules, "[--level L]", "list the rules (admin key)"],
    blocklist: [wafBlocklist, "", "list the blocked IPs (admin key)"],
    block: [wafBlock, "<ip> [reason]", "block an IP address (admin key)"],
    unblock: [wafUnblock, "<ip>", "unblock an IP address (admin key)"],
    login: [wafLogin, "", "enter the admin key; it is hidden and never kept in history"],
    logout: [wafLogout, "", "remove the admin key from this browser"]
  };

  define("waf", "WAF", "waf <command> [options]", "Control the firewall through this site's real API.",
    Object.entries(WAF).map(([name, [, usage, about]]) => [`${name} ${usage}`.trim(), about]), async (ctx) => {
      const [name, ...args] = ctx.args;
      if (!name || name === "help" || name === "--help") {
        ctx.out(manPage("waf"));
        return name ? 0 : 1;
      }
      if (!Object.hasOwn(WAF, name)) return ctx.fail(`'${name}' is not a waf command. See 'waf help'.`, 2);
      try {
        return await WAF[name][0](ctx, args);
      } catch (err) {
        if (err instanceof TypeError) throw new Error("could not reach the API");
        throw err;
      }
    });

  define("curl", "WAF", "curl [-i] [-I] [-X method] [-H header] [-d data] /api/path", "Send a request to this site's API. No other address is allowed.", [
    ["-i", "show the response status and headers"], ["-I", "send HEAD and show only the headers"], ["-X M", "use method M"],
    ["-H 'N: V'", "add a header (may be repeated)"], ["-d DATA", "send DATA with POST; @file reads a file"],
    ["", "Requests to /api/admin/ use the key from `waf login`."]
  ], async (ctx) => {
    const headers = {};
    let method = null;
    let body = null;
    let show = false;
    let target = null;
    for (let i = 0; i < ctx.args.length; i++) {
      const arg = ctx.args[i];
      const value = () => {
        if (ctx.args[++i] === undefined) throw new UsageError(`option ${arg}: requires parameter`, 2);
        return ctx.args[i];
      };
      if (arg === "-X" || arg === "--request") method = value().toUpperCase();
      else if (arg === "-H" || arg === "--header") {
        const [, name, content] = /^([^:]+):\s*(.*)$/.exec(value()) || [];
        if (name) headers[name.trim()] = content;
      } else if (arg === "-d" || arg === "--data") {
        const data = value();
        body = data[0] === "@" ? fs.read(ctx.shell.path(data.slice(1))) : data;
      } else if (arg === "-i") show = true;
      else if (arg === "-I") method = "HEAD";
      else if (["-s", "-sS", "-N"].includes(arg)) continue;
      else if (arg[0] === "-") throw new UsageError(`option ${arg}: is unknown`, 2);
      else target = arg;
    }
    if (!target) {
      ctx.err("curl: (2) no URL specified\n");
      return 2;
    }
    const url = api.resolve(target);
    if (!url) {
      ctx.err("curl: (6) only this site's own /api/ paths can be used here, for example: curl /api/health\n");
      return 6;
    }
    if (body !== null && !Object.keys(headers).some((name) => name.toLowerCase() === "content-type")) {
      headers["Content-Type"] = "application/x-www-form-urlencoded";
    }
    let response;
    try {
      response = await api.fetch(url, {
        method: method || (body === null ? "GET" : "POST"), headers, body, signal: ctx.signal, admin: url.pathname.startsWith("/api/admin/")
      });
    } catch (err) {
      if (err instanceof Interrupted) throw err;
      ctx.err(`curl: (7) ${err.message}\n`);
      return 7;
    }
    if (show || method === "HEAD") {
      ctx.line(`HTTP ${response.status} ${response.statusText}`.trim(), response.ok ? "text-green" : "text-red");
      response.headers.forEach((value, name) => ctx.line(`${name}: ${value}`, ctx.tty ? "term-dim" : undefined));
      ctx.line();
    }
    if (!response.body || method === "HEAD") return 0;
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        ctx.out(decoder.decode(value, { stream: true }));
      }
    } finally {
      reader.cancel().catch(() => {});
    }
    return 0;
  });

  // ── 7. EDITOR ──────────────────────────────────────────────────────

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  /** A small nano: resolves when the visitor leaves it. */
  function openEditor(terminal, { name, text, isNew, save }) {
    return new Promise((resolve) => {
      const root = el("div", "term-editor");
      const title = el("div", "term-editor-title");
      const flag = el("span", "", "");
      title.append(el("span", "", "nano"), el("span", "", name), flag);
      const area = el("textarea", "term-editor-text");
      area.value = text;
      area.spellcheck = false;
      area.autocapitalize = "off";
      area.setAttribute("autocomplete", "off");
      area.setAttribute("aria-label", `Editing ${name}. Ctrl+O saves, Ctrl+X exits, Escape then Tab moves on.`);
      const status = el("div", "term-editor-status", isNew ? "[ New File ]" : `[ Read ${plural(toLines(text).length, "line", "lines")} ]`);
      status.setAttribute("role", "status");
      const keys = el("div", "term-editor-keys");
      root.append(title, area, status, keys);

      let saved = text;
      let asking = false;
      let escaped = false;
      const modified = () => area.value !== saved;
      const close = () => {
        root.remove();
        terminal.element.classList.remove("editing");
        resolve();
        terminal.focus();
      };
      const write = () => {
        const content = area.value && !area.value.endsWith("\n") ? area.value + "\n" : area.value;
        try {
          save(content);
        } catch (err) {
          status.textContent = `[ Error writing ${name}: ${err.message} ]`;
          return false;
        }
        if (content !== area.value) {
          const at = area.selectionStart;
          area.value = content;
          area.setSelectionRange(at, at);
        }
        saved = content;
        flag.textContent = "";
        status.textContent = `[ Wrote ${plural(toLines(content).length, "line", "lines")} ]`;
        return true;
      };
      const showKeys = (buttons) => {
        keys.replaceChildren(...buttons.map(([key, label, action]) => {
          const button = el("button", "term-editor-key");
          button.type = "button";
          button.append(el("kbd", "", key), ` ${label}`);
          button.addEventListener("click", () => {
            action();
            if (root.isConnected) area.focus();
          });
          return button;
        }));
      };
      const mainKeys = () => showKeys([["^O", "Save", write], ["^X", "Exit", exit]]);
      const answer = (choice) => {
        asking = false;
        area.readOnly = false;
        mainKeys();
        status.textContent = "";
        if (choice === "n" || (choice === "y" && write())) close();
      };
      function exit() {
        if (!modified()) {
          close();
          return;
        }
        asking = true;
        area.readOnly = true;
        status.textContent = "Save modified buffer?";
        showKeys([["Y", "Yes", () => answer("y")], ["N", "No", () => answer("n")], ["^C", "Cancel", () => answer("c")]]);
      }

      area.addEventListener("input", () => { flag.textContent = modified() ? "Modified" : ""; });
      root.addEventListener("keydown", (event) => {
        event.stopPropagation();
        const key = event.key.toLowerCase();
        const ctrl = event.ctrlKey && !event.altKey && !event.metaKey;
        if (asking && (key === "y" || key === "n" || key === "escape" || (ctrl && key === "c"))) {
          event.preventDefault();
          answer(ctrl || key === "escape" ? "c" : key);
        } else if (ctrl && (key === "o" || key === "s")) {
          event.preventDefault();
          write();
        } else if (ctrl && key === "x") {
          event.preventDefault();
          if (!asking) exit();
        } else if (key === "tab" && event.target === area && !escaped && !event.shiftKey && !asking) {
          event.preventDefault();
          area.setRangeText("\t", area.selectionStart, area.selectionEnd, "end");
          area.dispatchEvent(new Event("input"));
        }
        escaped = key === "escape" || (escaped && key === "shift");
      });

      mainKeys();
      terminal.element.classList.add("editing");
      terminal.element.append(root);
      area.focus({ preventScroll: true });
      area.setSelectionRange(0, 0);
      area.scrollTop = 0;
    });
  }

  // ── 8. TERMINAL ────────────────────────────────────────────────────

  const MAX_SPANS = 3000;
  const MAX_HISTORY = 300;
  /** Lines that carry a secret stay out of the history. */
  const SECRET = /x-admin-key|\bwaf\s+login\s+\S/i;
  let nextId = 1;

  class Terminal {
    /**
     * @param {HTMLElement} element  container to fill
     * @param {object} options       name: key for the saved history, label: name for screen readers
     */
    constructor(element, { name, label }) {
      this.element = element;
      this.historyKey = `outloop_history:${name}`;
      this.shell = new Shell(this);
      this.reader = null;
      this.controller = null;
      this.pending = [];
      this.spans = [];
      this.auto = Promise.resolve();
      this.waiting = [];
      try { this.history = JSON.parse(storageGet(this.historyKey)) || []; } catch (e) { this.history = []; }
      this._build(label);
      this._listen();
      this._loop();
    }

    // -- layout

    _build(label) {
      const hint = el("p", "sr-only", "Press Tab to complete a command. Press Escape, then Tab, to leave the terminal.");
      hint.id = `term-hint-${nextId++}`;
      this.scroll = el("div", "term-scroll");
      this.output = el("div", "term-output");
      this.output.setAttribute("role", "log");
      this.output.setAttribute("aria-label", `${label} output`);
      this.lineBox = el("div", "term-line");
      this.mirror = el("div", "term-mirror");
      this.mirror.setAttribute("aria-hidden", "true");
      this.promptText = el("span", "term-prompt");
      this.before = el("span");
      this.cursor = el("span", "term-cursor", " ");
      this.after = el("span");
      this.mirror.append(this.promptText, this.before, this.cursor, this.after);

      this.textInput = el("textarea", "term-input");
      this.textInput.rows = 1;
      this.secretInput = el("input", "term-input");
      this.secretInput.type = "password";
      this.secretInput.hidden = true;
      this.secretInput.setAttribute("data-1p-ignore", "");
      this.secretInput.setAttribute("data-lpignore", "true");
      for (const input of [this.textInput, this.secretInput]) {
        input.spellcheck = false;
        input.autocapitalize = "off";
        input.setAttribute("autocomplete", input === this.secretInput ? "new-password" : "off");
        input.setAttribute("autocorrect", "off");
        input.setAttribute("enterkeyhint", "send");
        input.setAttribute("aria-label", `${label} input`);
        input.setAttribute("aria-describedby", hint.id);
      }
      this.input = this.textInput;
      this.lineBox.append(this.mirror, this.textInput, this.secretInput);
      this.scroll.append(this.output, this.lineBox);

      // Phones have no Tab, arrows or Ctrl
      this.keys = el("div", "term-keys");
      for (const [text, name, action] of [
        ["Tab", "Complete", () => this.complete()], ["↑", "Previous command", () => this.recall(-1)],
        ["↓", "Next command", () => this.recall(1)], ["Ctrl+C", "Stop", () => this.interrupt()]
      ]) {
        const button = el("button", "term-key", text);
        button.type = "button";
        button.setAttribute("aria-label", name);
        button.addEventListener("pointerdown", (event) => event.preventDefault());
        button.addEventListener("click", () => {
          action();
          this.focus();
        });
        this.keys.append(button);
      }
      this.element.classList.add("term");
      this.element.replaceChildren(hint, this.scroll, this.keys);
      this.block = null;
      this._render();
    }

    columns() {
      const probe = el("span", "term-probe", "0".repeat(50));
      this.mirror.append(probe);
      const width = probe.getBoundingClientRect().width / 50;
      probe.remove();
      return width ? Math.max(20, Math.floor(this.output.clientWidth / width)) : 80;
    }

    focus() {
      this.input.focus({ preventScroll: true });
    }

    // -- output

    _newBlock() {
      this.block = el("div", "term-block");
      this.output.append(this.block);
    }

    /** Append text and return its element, so that a live value can be updated later. */
    write(text, style) {
      const atEnd = this._atEnd();
      if (!this.block) this._newBlock();
      const span = el("span", style || "", String(text));
      this.block.append(span);
      this.spans.push(span);
      while (this.spans.length > MAX_SPANS) {
        const old = this.spans.shift();
        const { parentNode } = old;
        old.remove();
        if (parentNode && parentNode !== this.block && !parentNode.childNodes.length) parentNode.remove();
      }
      if (atEnd) this._scrollToEnd();
      return span;
    }

    /** Print a message from the page itself, without touching the current line. */
    print(text, style) {
      this._newBlock();
      this.write(text, style);
      if (!this.controller) this.block = null;
      else this._newBlock();
    }

    clear() {
      this.output.replaceChildren();
      this.spans = [];
      this.block = null;
    }

    /** Only the newest live block keeps updating. `stop` ends the previous one. */
    setLive(stop) {
      if (this.stopLive) this.stopLive();
      this.stopLive = stop;
    }

    _atEnd() {
      return this.scroll.scrollHeight - this.scroll.scrollTop - this.scroll.clientHeight < 24;
    }
    _scrollToEnd() {
      this.scroll.scrollTop = this.scroll.scrollHeight;
    }

    // -- the line being typed

    get value() { return this.input.value; }
    setValue(text, cursor = text.length) {
      this.input.value = text;
      this.input.setSelectionRange(cursor, cursor);
      this._changed();
    }

    _changed() {
      this._render();
      this._scrollToEnd();
      this.element.dispatchEvent(new CustomEvent("term:input", { detail: { value: this.masked ? "" : this.value } }));
    }

    /** Draw the line under the invisible input, with a block cursor. */
    _render() {
      const prompt = this.reader ? this.reader.prompt : "";
      const text = this.masked ? "•".repeat(this.value.length) : this.value;
      const at = this.input.selectionDirection === "backward" ? this.input.selectionStart : this.input.selectionEnd;
      this.promptText.textContent = prompt;
      this.before.textContent = text.slice(0, at);
      this.cursor.textContent = text[at] || " ";
      this.after.textContent = text.slice(at + 1);
      this.lineBox.style.setProperty("--prompt", `${prompt.length}ch`);
    }

    /**
     * Ask for one line. Resolves with the text, or null for Ctrl+D. Rejects with
     * Interrupted for Ctrl+C. `mode` names who is asking, see run().
     */
    readLine({ prompt = "", mode = "read", mask = false, signal } = {}) {
      return new Promise((resolve, reject) => {
        const finish = (settle, value) => {
          this.reader = null;
          if (mask) {
            this.masked = false;
            this.secretInput.value = "";
            this._useInput(this.textInput);
          }
          this._render();
          settle(value);
        };
        this.reader = {
          prompt, mode, mask,
          submit: (line) => finish(resolve, line),
          cancel: () => finish(reject, new Interrupted())
        };
        this.recallIndex = this.history.length;
        if (signal) signal.addEventListener("abort", () => { if (this.reader && this.reader.mode === mode) this.reader.cancel(); }, { once: true });
        if (mask) {
          this.masked = true;
          this._useInput(this.secretInput);
        } else if (this.draft && !this.pending.length) {
          this.setValue(this.draft);
          this.draft = "";
        }
        this._render();
        this._scrollToEnd();
        this.waiting.splice(0).forEach((notify) => notify());
        if (!mask && this.pending.length) this.submit(this.pending.shift());
      });
    }

    _useInput(input) {
      const focused = document.activeElement === this.input;
      this.input = input;
      this.textInput.hidden = input !== this.textInput;
      this.secretInput.hidden = input !== this.secretInput;
      if (focused) this.focus();
    }

    /** Enter was pressed. While a command runs, the line waits its turn. */
    submit(line = this.value) {
      this.input.value = "";
      if (!this.reader) {
        this.pending.push(line);
        this._changed();
        return;
      }
      const { prompt, mask, mode } = this.reader;
      this._echo(prompt, mask ? "" : line);
      if (!mask && (mode === "shell" || mode === "inspect")) this._remember(line);
      this.reader.submit(line);
      this._changed();
    }

    _echo(prompt, text) {
      this._newBlock();
      this.write(prompt, "term-prompt");
      this.write(text + "\n");
    }

    _remember(line) {
      if (!line.trim() || line[0] === " " || SECRET.test(line) || line === this.history[this.history.length - 1]) return;
      this.history.push(line);
      this.history = this.history.slice(-MAX_HISTORY);
      storageSet(this.historyKey, JSON.stringify(this.history));
    }

    clearHistory() {
      this.history = [];
      storageSet(this.historyKey, null);
    }

    recall(step) {
      if (!this.reader || this.masked || !["shell", "inspect"].includes(this.reader.mode)) return;
      const index = this.recallIndex + step;
      if (index < 0 || index > this.history.length) return;
      if (this.recallIndex === this.history.length) this.unsent = this.value;
      this.recallIndex = index;
      this.setValue(index === this.history.length ? this.unsent : this.history[index]);
    }

    interrupt() {
      this.pending = [];
      if (this.reader) {
        this._echo(this.reader.prompt, `${this.masked ? "" : this.value}^C`);
        this.input.value = "";
        this.reader.cancel();
        this._changed();
      } else if (this.controller) {
        this.write("^C\n");
        this.controller.abort();
      }
    }

    // -- running commands

    async _loop() {
      await ready;
      const stdin = {
        tty: true,
        read: async function* (signal) {
          for (;;) {
            const line = await this.terminal.readLine({ signal });
            if (line === null) return;
            yield line + "\n";
          }
        },
        terminal: this
      };
      for (;;) {
        let line;
        try {
          line = await this.readLine({ prompt: this.shell.prompt, mode: "shell" });
        } catch (err) {
          if (!(err instanceof Interrupted)) throw err;
          this.shell.status = 130;
          continue;
        }
        if (!line || !line.trim()) continue;
        this.controller = new AbortController();
        this._newBlock();
        try {
          await this.shell.run(line, {
            stdin, tty: true,
            out: (text, style) => { this.write(text, style); },
            err: (text) => { this.write(text, "term-error"); }
          }, this.controller.signal);
        } catch (err) {
          if (!(err instanceof Interrupted)) {
            console.error(err);
            this.write(`bash: internal error: ${err.message}\n`, "term-error");
          }
        }
        this.controller = null;
      }
    }

    _nextPrompt() {
      return this.reader ? Promise.resolve() : new Promise((resolve) => this.waiting.push(resolve));
    }

    /**
     * Type a line for the visitor and press Enter. Whatever they had typed is
     * put back afterwards. `mode` is the prompt it is meant for: a running
     * command is stopped, and the payload prompt is opened when needed.
     */
    run(line, { mode = "shell", wait = true } = {}) {
      this.auto = this.auto.then(async () => {
        await ready;
        if (this.element.classList.contains("editing")) return;
        await this._reach(mode);
        this.draft = this.value;
        await this._type(line);
        const done = wait ? new Promise((resolve) => this.waiting.push(resolve)) : null;
        this.submit(line);
        if (done) await done;
      });
      return this.auto;
    }

    async _reach(mode) {
      if (!this.reader && !this.controller) await this._nextPrompt();
      if (this.reader && this.reader.mode === mode) return;
      while (!this.reader || this.reader.mode !== "shell") {
        this.draft = "";
        const prompt = new Promise((resolve) => this.waiting.push(resolve));
        this.interrupt();
        await prompt;
      }
      if (mode === "inspect") {
        const prompt = new Promise((resolve) => this.waiting.push(resolve));
        this.submit("waf inspect");
        await prompt;
      }
    }

    async _type(line) {
      this.setValue("");
      this.typing = !prefersReducedMotion();
      const step = Math.max(1, Math.ceil(line.length / 25));
      for (let i = step; this.typing && i < line.length; i += step) {
        this.setValue(line.slice(0, i));
        await sleep(20);
      }
      this.typing = false;
      this.setValue(line);
    }

    // -- completion

    /** Complete the word before the cursor, or list the choices. Returns false if there was nothing to do. */
    complete() {
      if (!this.reader || this.reader.mode !== "shell") return false;
      const at = this.input.selectionStart;
      const left = this.value.slice(0, at);
      const words = /(?:^|[|;&])\s*((?:[^|;&"'\\]|\\.|"[^"]*"?|'[^']*'?)*)$/.exec(left);
      const parts = (words ? words[1] : left).match(/(?:\\.|"[^"]*"?|'[^']*'?|[^\s"'\\])+|\s+$/g) || [""];
      const current = /^\s*$/.test(parts[parts.length - 1]) ? "" : parts[parts.length - 1];
      const previous = parts.filter((part) => part.trim()).slice(0, current ? -1 : undefined);
      const quote = /^["']/.test(current) ? current[0] : "";
      const typed = quote ? current.slice(1) : current.replace(/\\(.)/g, "$1");
      const matches = this._candidates(previous, typed.replace(/^>+/, ""));
      const redirect = (/^>+/.exec(typed) || [""])[0];
      if (!matches.length) return true;

      const texts = matches.map((match) => match.text);
      let common = texts[0];
      for (const text of texts) while (!text.startsWith(common)) common = common.slice(0, -1);
      const escape = (text) => (quote ? quote + text : text.replace(/[\s"'\\$*?;&|<>()`]/g, "\\$&"));
      let insert = redirect + escape(common);
      if (matches.length === 1 && !common.endsWith("/")) insert += `${quote} `;
      if (matches.length > 1 && common === typed.slice(redirect.length)) {
        this._echo(this.reader.prompt, this.value);
        const names = matches.map((match) => match.shown).sort(byName);
        const width = Math.max(...names.map((name) => name.length)) + 2;
        const perRow = Math.max(1, Math.floor(this.columns() / width));
        for (let i = 0; i < names.length; i += perRow) {
          this.write(names.slice(i, i + perRow).map((name) => name.padEnd(width)).join("").trimEnd() + "\n");
        }
        this._scrollToEnd();
        return true;
      }
      const start = at - current.length;
      this.setValue(this.value.slice(0, start) + insert + this.value.slice(at), start + insert.length);
      return true;
    }

    _candidates(previous, typed) {
      const from = (names) => [...names].filter((name) => name.startsWith(typed)).map((name) => ({ text: name, shown: name }));
      const [command, sub] = previous;
      if (!previous.length && !typed.includes("/")) return from(COMMANDS.keys());
      if (command === "man") return from(COMMANDS.keys());
      if (command === "waf") {
        if (previous.length === 1) return from(Object.keys(WAF));
        if (sub === "status") return from(["--live"]);
        if (sub === "rules") return from(previous[previous.length - 1] === "--level" ? LEVELS : ["--level"]);
        return [];
      }
      if (command === "curl" && typed.startsWith("/")) {
        return from(["/api/health", "/api/health/detailed", "/api/ready", "/api/live", "/api/version", "/api/metrics", "/api/gravity",
          "/api/secure/info", "/api/secure/test?payload=", "/api/events/threats", "/api/admin/stats", "/api/admin/rules", "/api/admin/blocklist"]);
      }
      if (typed.startsWith("$")) return from([...this.shell.vars.keys()].map((name) => `$${name}`));
      const slash = typed.lastIndexOf("/") + 1;
      const dir = typed.slice(0, slash);
      const name = typed.slice(slash);
      const path = this.shell.path(dir.startsWith("~/") ? HOME + dir.slice(1) : dir || ".");
      if (!fs.isDir(path)) return [];
      return [...fs.lookup(path).dir]
        .filter(([entry, node]) => entry.startsWith(name) && (name[0] === "." || entry[0] !== ".") && (command !== "cd" || node.dir))
        .map(([entry, node]) => ({ text: dir + entry + (node.dir ? "/" : ""), shown: entry + (node.dir ? "/" : "") }));
    }

    // -- events

    _listen() {
      for (const input of [this.textInput, this.secretInput]) {
        input.addEventListener("keydown", (event) => this._key(event));
        input.addEventListener("beforeinput", (event) => {
          // Phone keyboards may send a line break without a keydown for Enter
          if (event.inputType !== "insertLineBreak" && event.inputType !== "insertParagraph") return;
          event.preventDefault();
          this.submit();
        });
        input.addEventListener("input", () => {
          const lines = input.value.split(/\r?\n/);
          if (lines.length > 1) {
            // A pasted block runs line by line; the last piece stays for editing
            const last = lines.pop();
            this.submit(lines.shift());
            this.pending.push(...lines);
            if (last) this.draft = last;
          }
          this._changed();
        });
        for (const type of ["focus", "blur", "keyup", "select"]) input.addEventListener(type, () => this._render());
      }
      document.addEventListener("selectionchange", () => {
        if (document.activeElement === this.input) this._render();
      });
      this.scroll.addEventListener("click", () => {
        // Leave a selection alone, so that output can be copied
        if (!String(window.getSelection())) this.focus();
      });
      // Typing after selecting output goes to the prompt again
      this.scroll.tabIndex = -1;
      this.scroll.addEventListener("keydown", (event) => {
        if (event.target !== this.scroll) return;
        const paste = (event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "v";
        if (paste || (event.key.length === 1 && !event.ctrlKey && !event.metaKey && !event.altKey)) this.focus();
      });
    }

    _key(event) {
      if (event.isComposing) return;
      const { key, ctrlKey, shiftKey } = event;
      const leaving = this.escaped;
      this.escaped = key === "Escape" || (leaving && key === "Shift");
      if (this.typing) {
        this.typing = false;
        if (key.length === 1 || key === "Enter") event.preventDefault();
        return;
      }
      const handled = () => event.preventDefault();

      if (key === "Tab") {
        // Shift+Tab, Escape then Tab, and Tab with nothing to complete all move on as usual
        if (shiftKey || leaving || !this.value.trim()) return;
        if (this.complete()) handled();
        return;
      }
      if (key === "Enter") {
        handled();
        this.submit();
      } else if (key === "ArrowUp" || key === "ArrowDown") {
        handled();
        this.recall(key === "ArrowUp" ? -1 : 1);
      } else if (key === "PageUp" || key === "PageDown") {
        handled();
        this.scroll.scrollTop += (key === "PageUp" ? -0.9 : 0.9) * this.scroll.clientHeight;
      } else if (ctrlKey && !event.altKey && !event.metaKey) {
        const { selectionStart: start, selectionEnd: end } = this.input;
        const text = this.value;
        const letter = key.toLowerCase();
        if (letter === "c" && !shiftKey) {
          if (start !== end) return; // copy
          handled();
          this.interrupt();
        } else if (letter === "l") {
          handled();
          this.clear();
        } else if (letter === "a" || letter === "e") {
          handled();
          const to = letter === "a" ? 0 : text.length;
          this.input.setSelectionRange(to, to);
          this._render();
        } else if (letter === "u") {
          handled();
          this.setValue(text.slice(end), 0);
        } else if (letter === "k") {
          handled();
          this.setValue(text.slice(0, start));
        } else if (letter === "d") {
          handled();
          if (!text && this.reader && this.reader.mode !== "shell") this.reader.submit(null);
        }
      }
    }
  }

  window.Outloop = { api, auth, live, fs, ready, Terminal, commands: COMMANDS, MAX_PAYLOAD, THREAT_LOG };
})();

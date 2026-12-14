// QSplintNX interactive demo. SPDX-License-Identifier: Apache-2.0
import { loadSplint } from "./splint.js";

const $ = (id) => document.getElementById(id);
const esc = (s) => s.replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" })[c]);
const plural = (n, w) => `${n} ${w}${n === 1 ? "" : w.endsWith("ch") ? "es" : "s"}`;
const hex8 = (n) => "0x" + (n >>> 0).toString(16).padStart(8, "0");

/* ------------------------------------------------------------------ */
/* 01  Recording                                                       */
/* ------------------------------------------------------------------ */
// Times are seconds on the recording's own clock (docs/video/console.cast).
const CHAPTERS = [
  [45.2, "Live patch demo", "run_demo.sh starts the vendor CAN driver behind splintd"],
  [64.5, "The driver crashes", "one oversized SET_FILTER, no rule loaded"],
  [68.6, "Patch loaded live", "signed rule, splintctl reload"],
  [71.6, "Same exploit refused", "EPERM from splintd, traffic keeps flowing"],
  [75.7, "Event log", "rule, line and decision latency"],
  [78.8, "Bypass refused", "the kernel denies a direct connect (secpol)"],
  [88.6, "Stock QNX driver", "devc-ser8250 on /dev/ser2, never restarted"],
  [103.8, "Speed change refused", "tcsetattr gets EPERM, data still flows"],
  [123.7, "Signed rules", "tampered, unsigned and older rulesets refused"],
];

function initPlayer() {
  if (!window.AsciinemaPlayer) return;
  const player = window.AsciinemaPlayer.create("console.cast", $("player"), {
    cols: 110, rows: 30, fit: "width", terminalFontSize: "small", poster: "npt:1:16",
    theme: "asciinema", markers: CHAPTERS.map(([t, l]) => [t, l]), controls: true,
    terminalFontFamily: "'Fira Mono', ui-monospace, monospace",
  });
  const box = $("chapters");
  const fmt = (t) => `${Math.floor(t / 60)}:${String(Math.floor(t % 60)).padStart(2, "0")}`;
  const buttons = CHAPTERS.map(([t, label, sub]) => {
    const b = document.createElement("button");
    b.innerHTML = `<b>${fmt(t)}</b><span>${esc(label)}<small>${esc(sub)}</small></span>`;
    b.addEventListener("click", async () => {
      await player.seek(t);
      player.play();
    });
    box.appendChild(b);
    return b;
  });
  setInterval(async () => {
    const t = await player.getCurrentTime?.();
    if (typeof t !== "number") return;
    let k = -1;
    CHAPTERS.forEach(([c], i) => { if (t >= c - 0.05) k = i; });
    buttons.forEach((b, i) => b.classList.toggle("on", i === k));
  }, 400);
}

/* ------------------------------------------------------------------ */
/* 02  Playground                                                      */
/* ------------------------------------------------------------------ */
// Full dcmd values as a QNX client sends them (direction | size << 16 | class << 8 | cmd).
// The vendor_can values follow demo/include/vendor_can_api.h; the serial ones are
// what demo/clients/sertest printed on the target.
const VCAN = "/dev/vendor_can";
const MSGS = {
  vcan: [
    { label: "Exploit: SET_FILTER, 200 bytes", danger: true, m: { op: "devctl", path: VCAN, dcmd: 0x80400505, declared: 200, len: 200, client: "exploit" } },
    { label: "SET_FILTER, 32 bytes", m: { op: "devctl", path: VCAN, dcmd: 0x80400505, declared: 32, len: 32, client: "can_client" } },
    { label: "SEND_FRAME", m: { op: "devctl", path: VCAN, dcmd: 0x80100502, declared: 16, len: 16, client: "can_client" } },
    { label: "GET_STATUS", m: { op: "devctl", path: VCAN, dcmd: 0x40100501, declared: 16, len: 0, client: "can_client" } },
    { label: "read 64 bytes", m: { op: "read", path: VCAN, dcmd: 0, declared: 64, len: 64, client: "can_client" } },
    { label: "SET_FILTER from another app", m: { op: "devctl", path: VCAN, dcmd: 0x80400505, declared: 32, len: 32, client: "other_app" } },
  ],
  ser: [
    { label: "tcsetattr on /dev/ser2", danger: true, m: { op: "devctl", path: "/dev/ser2", dcmd: 0x804c7414, declared: 76, len: 76, client: "sertest" } },
    { label: "DTR toggle (SERCTL)", danger: true, m: { op: "devctl", path: "/dev/ser2", dcmd: 0x80040314, declared: 4, len: 4, client: "sertest" } },
    { label: "tcgetattr on /dev/ser2", m: { op: "devctl", path: "/dev/ser2", dcmd: 0x404c7413, declared: 76, len: 0, client: "sertest" } },
    { label: "write 32 bytes", m: { op: "write", path: "/dev/ser2", dcmd: 0, declared: 32, len: 32, client: "sertest" } },
    { label: "tcsetattr on /dev/ser1", m: { op: "devctl", path: "/dev/ser1", dcmd: 0x804c7414, declared: 76, len: 76, client: "sertest" } },
  ],
};

const RULESETS = [
  { file: "cve-demo-0042", label: "CVE-DEMO-0042 virtual patch", msgs: "vcan" },
  { file: "stock-ser2", label: "Lock /dev/ser2 (stock driver)", msgs: "ser" },
  { file: "learned-example", label: "Allow-list profile + patch", msgs: "vcan" },
  { file: "patch-v1", label: "Versioned patch, v1", msgs: "vcan" },
  { file: "patch-v2", label: "Versioned patch, v2", msgs: "vcan" },
  { file: "patch-v3", label: "Versioned patch, v3", msgs: "vcan" },
  { file: "empty", label: "Empty ruleset", msgs: "vcan" },
];

const KW = new Set("patch profile path match when and action block log allow default rate per s client errno len declared byte u16 u32 maxlen any mode enforce learn version uid gid open read write devctl lseek close other".split(" "));

let sp, current, originals = {}, sigs = {};
let active = { name: null, version: 0, signed: false, patches: 0, profiles: 0 };
let activeText = null;
const tally = { decided: 0, allowed: 0, blocked: 0, logged: 0 };
let floor = 0, seq = 0, hitLine = 0, errLine = 0, pktTimer;

function highlight(text) {
  return text.split("\n").map((line, i) => {
    const n = i + 1;
    let h = "";
    const ci = line.indexOf("#");
    const code = ci >= 0 ? line.slice(0, ci) : line, com = ci >= 0 ? line.slice(ci) : "";
    h += code.replace(/("[^"]*")|(\/[\w./-]+)|(\b0x[0-9a-fA-F]+\b|\b\d+\b)|([A-Za-z_][\w-]*)|([&<>])/g, (m, str, path, num, word, sym) => {
      if (str) return `<span class="tk-str">${esc(str)}</span>`;
      if (path) return `<span class="tk-path">${esc(path)}</span>`;
      if (num) return `<span class="tk-num">${num}</span>`;
      if (word) return KW.has(word) ? `<span class="tk-kw">${word}</span>` : /^[A-Z0-9-]+$/.test(word) && word.length > 2 ? `<span class="tk-id">${word}</span>` : word;
      return esc(sym);
    });
    if (com) h += `<span class="tk-com">${esc(com)}</span>`;
    return n === hitLine ? `<span class="ln-hit">${h || " "}</span>` : h;
  }).join("\n") + "\n";
}

function renderEditor() {
  const ta = $("rules"), text = ta.value;
  const lines = text.split("\n").length;
  $("hl").innerHTML = highlight(text);
  $("gutter").innerHTML = Array.from({ length: lines }, (_, i) => {
    const n = i + 1;
    return n === errLine ? `<span class="bad">${n}</span>` : n === hitLine ? `<span class="hit">${n}</span>` : String(n);
  }).join("\n");
  // The textarea grows to fit its text; the surrounding box scrolls, so the
  // highlighted copy underneath always lines up with it.
  ta.style.height = "auto"; ta.style.width = "100%";
  ta.style.height = Math.max(300, ta.scrollHeight) + "px";
  ta.style.width = Math.max(ta.parentElement.clientWidth, ta.scrollWidth) + "px";
}

function setStatus(el, kind, html) {
  el.className = "st " + kind;
  el.children[1].innerHTML = html;
}

function sigFor(name) { return sigs[name]; }
const sameText = () => current && $("rules").value === originals[current.file];

function refreshChecks() {
  const text = $("rules").value;
  const r = sp.check(text);
  errLine = r.ok ? 0 : r.line;
  if (r.ok) {
    setStatus($("stParse"), "ok", `<b>Parses.</b> ${r.patches} patch${r.patches === 1 ? "" : "es"}, ${r.profiles} profile${r.profiles === 1 ? "" : "s"}${r.version ? `, version ${r.version}` : ", unversioned"}.`);
  } else {
    setStatus($("stParse"), "bad", `<b>Parse error at line ${r.line}, column ${r.col}:</b> ${esc(r.message)}<small>splintd refuses the whole ruleset and keeps the active one.</small>`);
  }
  const sig = sigFor(current.file);
  const ok = sig && sp.verify(text, sig);
  if (ok) setStatus($("stSig"), "ok", `<b>Signature valid.</b> Ed25519 over these exact bytes, checked against the public key built into splintd.`);
  else if (sameText()) setStatus($("stSig"), "bad", `<b>Signature missing.</b>`);
  else setStatus($("stSig"), $("noVerify").checked ? "warn" : "bad",
    `<b>Signature does not match.</b> The text differs from what <code>${current.file}.rules.sig</code> signed.<small>${$("noVerify").checked ? "--no-verify is on, so splintd would skip this check." : "splintd will refuse this reload. Revert, or turn on --no-verify to experiment."}</small>`);
  renderEditor();
  return { parse: r, signed: !!ok };
}

function renderActive() {
  const a = active;
  const differs = a.name && activeText !== $("rules").value;
  $("activeRs").innerHTML = (a.name
    ? `<span>active: <b>${esc(a.name)}</b></span><span>version <b>${a.version || "none"}</b></span><span>${a.signed ? "<b>signed</b>" : "<b>unsigned (--no-verify)</b>"}</span><span>${plural(a.patches, "patch")} · ${plural(a.profiles, "profile")}</span><span>version floor <b>${floor}</b></span>`
    : `<span>No ruleset active: splintd forwards every message. Press <b>splintctl reload</b>.</span>`)
    + (a.name || floor ? `<button class="btn ghost" id="restart" title="Start a fresh splintd with no ruleset and no stored version floor">restart splintd</button>` : "")
    + (differs ? `<span class="warn">The editor shows something other than the active ruleset. Messages are decided by the active one.</span>` : "");
  const r = $("restart");
  if (r) r.addEventListener("click", restart);
}

// A fresh splintd without --version-store: no rules, version floor 0.
function restart() {
  sp.load("");
  active = { name: null, version: 0, signed: false, patches: 0, profiles: 0 };
  activeText = null; floor = 0; hitLine = 0;
  logLine("m", "# splintd restarted: no ruleset, version floor 0");
  renderActive(); renderEditor();
}

function logLine(cls, text) {
  const d = document.createElement("div");
  d.className = cls;
  d.textContent = text;
  $("log").appendChild(d);
  $("log").scrollTop = $("log").scrollHeight;
}

// The order and messages follow splintd_load_rules() in src/qnx/splintd_main.c.
function reload() {
  const text = $("rules").value, name = current.file + ".rules";
  const { parse, signed } = refreshChecks();
  const verify = !$("noVerify").checked;
  logLine("m", `$ splintctl reload ${name}`);
  if (verify && !signed) { logLine("b", `ERROR: signature verification failed for ${name}; active ruleset unchanged`); return flash(false); }
  if (!parse.ok) { logLine("b", `ERROR: ${name}:${parse.line}:${parse.col}: ${parse.message}; active ruleset unchanged`); return flash(false); }
  const v = parse.version;
  // splintd accepts the ruleset that is already active again at the floor
  // version (same bytes, same SHA-512), so a restart or a repeated reload of
  // the current patch is not mistaken for a rollback.
  const sameAsActive = activeText !== null && text === activeText;
  if (floor > 0 && v <= floor && !(v === floor && sameAsActive)) {
    logLine("b", v === 0
      ? `ERROR: rollback refused: unversioned ruleset while version ${floor} is active`
      : `ERROR: rollback refused: version ${v} is not newer than active ${floor}`);
    return flash(false);
  }
  const r = sp.load(text);
  if (!r.ok) { logLine("b", `ERROR: ${r.message}`); return flash(false); }
  if (v > floor) floor = v;
  activeText = text;
  active = { name, version: v, signed, patches: r.patches, profiles: r.profiles };
  logLine("a", `OK: rules activated (${plural(r.patches, "patch")}, ${plural(r.profiles, "profile")}${v ? `, version ${v}` : ""})`);
  hitLine = 0;
  renderActive(); renderEditor(); flash(true);
}

function flash(ok) {
  const el = $("activeRs");
  el.style.transition = "none";
  el.style.borderColor = ok ? "var(--green)" : "var(--red)";
  requestAnimationFrame(() => { el.style.transition = "border-color 1.2s"; el.style.borderColor = ""; });
}

function selectRuleset(file) {
  current = RULESETS.find((r) => r.file === file);
  $("rules").value = originals[file];
  $("rules").parentElement.scrollLeft = 0;
  hitLine = 0;
  refreshChecks();
  renderPresets();
  renderActive();
}

function renderPresets() {
  const box = $("msgPresets");
  box.innerHTML = "";
  MSGS[current.msgs].forEach((p, i) => {
    const b = document.createElement("button");
    b.className = "chip" + (p.danger ? " danger" : "");
    b.textContent = p.label;
    b.addEventListener("click", () => { fillMsg(p.m); [...box.children].forEach((c) => c.classList.remove("on")); b.classList.add("on"); send(); });
    box.appendChild(b);
    if (i === 0) fillMsg(p.m);
  });
}

function fillMsg(m) {
  $("mOp").value = m.op; $("mPath").value = m.path; $("mDcmd").value = m.dcmd ? hex8(m.dcmd) : "0";
  $("mClient").value = m.client; $("mDecl").value = m.declared; $("mLen").value = m.len; $("mData").value = "";
}

function readMsg() {
  const raw = $("mData").value.replace(/0x/gi, "").replace(/[^0-9a-f]/gi, "");
  const bytes = (raw.match(/../g) || []).slice(0, 256).map((h) => parseInt(h, 16));
  const len = Math.max(0, parseInt($("mLen").value, 10) || 0);
  const data = new Uint8Array(Math.min(len, 256));
  data.set(bytes.slice(0, data.length));
  const dcmd = Number($("mDcmd").value.trim() || 0);
  return {
    op: $("mOp").value, path: $("mPath").value.trim(), dcmd: Number.isFinite(dcmd) ? dcmd >>> 0 : 0,
    client: $("mClient").value.trim() || "client", declared: Math.max(0, parseInt($("mDecl").value, 10) || 0),
    len, data, uid: 0, gid: 0, nowMs: performance.now(),
  };
}

function send() {
  const m = readMsg();
  const v = sp.decide(m);
  seq++;
  const blocked = v.action === "block";
  const vd = $("verdict");
  vd.className = "verdict " + v.action;
  let what, why;
  if (blocked) {
    what = v.reason === "patch"
      ? `Refused with <b>${v.errno}</b> by patch <b>${esc(v.rule)}</b>. The driver never sees it.`
      : v.reason === "default"
        ? `Refused with <b>${v.errno}</b>: no <code>allow</code> line in the profile matches, so <code>default block</code> applies.`
        : `Refused with <b>${v.errno}</b>: rate limit exceeded.`;
  } else {
    what = !active.name
      ? "Forwarded to the driver: no ruleset is active. Press <b>splintctl reload</b> to load the selected one."
      : v.reason === "allow" ? "Forwarded to the driver: an <code>allow</code> line in the profile matches." : "Forwarded to the driver: no rule matches this message.";
  }
  why = `reason=${v.reason} rule=${v.rule || "-"} line=${v.line}${v.log ? " · logged" : ""}`;
  vd.innerHTML = `<div class="big">${blocked ? "BLOCK" : "ALLOW"}</div><div class="what">${what}</div><div class="why">${esc(why)}</div>`;
  hitLine = v.line && active.name && sameRules() ? v.line : 0;
  renderEditor();
  const d = m.dcmd >>> 0;
  logLine(blocked ? "b" : "a",
    `#${seq} client=${m.client} op=${m.op} dcmd=${hex8(d)} len=${m.len} declared=${m.declared} ${blocked ? "BLOCK" : "ALLOW"} reason=${v.reason} rule=${v.rule || "-"} line=${v.line} path=${m.path}${v.log ? "  [event logged]" : ""}`);
  tally.decided++; tally[blocked ? "blocked" : "allowed"]++; if (v.log) tally.logged++;
  $("counters").innerHTML = Object.entries(tally).map(([k, n]) => `<span>${k} <b>${n}</b></span>`).join("");
  animate(blocked, m, v);
}

// The editor only shows the matched line when it holds the active ruleset.
const sameRules = () => activeText === $("rules").value;

function animate(blocked, m, v) {
  $("fClient").textContent = m.client.slice(0, 12);
  $("fDrv").textContent = m.path.split("/").pop().slice(0, 12) || "driver";
  const pkt = $("pkt"), lab = $("pktLabel");
  clearTimeout(pktTimer);
  const col = blocked ? "var(--red)" : "var(--green)";
  pkt.style.fill = col; pkt.style.filter = `drop-shadow(0 0 6px ${col})`;
  const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const path = blocked ? [[120, 46], [222, 46], [120, 46]] : [[120, 46], [440, 46]];
  const dur = reduce ? 0 : blocked ? 900 : 800;
  const t0 = performance.now();
  lab.textContent = blocked ? v.errno : "forwarded";
  lab.style.fill = col;
  function step(now) {
    const k = dur ? Math.min(1, (now - t0) / dur) : 1;
    const segs = path.length - 1, f = k * segs, i = Math.min(segs - 1, Math.floor(f)), u = f - i;
    const e = u < 0.5 ? 2 * u * u : 1 - Math.pow(-2 * u + 2, 2) / 2;
    const x = path[i][0] + (path[i + 1][0] - path[i][0]) * e;
    pkt.setAttribute("cx", x); pkt.style.opacity = k < 1 ? 1 : 0.9;
    lab.setAttribute("x", blocked ? 170 : 390); lab.style.opacity = k > 0.45 ? 1 : 0;
    if (k < 1) requestAnimationFrame(step);
    else pktTimer = setTimeout(() => { pkt.style.opacity = 0; lab.style.opacity = 0; }, 1600);
  }
  requestAnimationFrame(step);
}

function bench() {
  const m = readMsg(), n = 1_000_000;
  $("benchOut").textContent = "running…";
  setTimeout(() => {
    const ms = sp.bench(m, n);
    const ns = (ms * 1e6) / n;
    $("benchOut").innerHTML = `<b>${ns.toFixed(ns < 10 ? 1 : 0)} ns</b> per decision in this browser (${ms.toFixed(0)} ms for ${n.toLocaleString("en")}). On the QEMU target, splintd's full decision including bookkeeping measured about 1.3&nbsp;µs.`;
  }, 30);
}

async function initPlayground() {
  sp = await loadSplint("splint.wasm");
  await Promise.all(RULESETS.map(async (r) => {
    const [t, s] = await Promise.all([fetch(`rules/${r.file}.rules`), fetch(`rules/${r.file}.rules.sig`)]);
    originals[r.file] = await t.text();
    sigs[r.file] = new Uint8Array(await s.arrayBuffer());
  }));
  const sel = $("rsPreset");
  RULESETS.forEach((r) => { const o = document.createElement("option"); o.value = r.file; o.textContent = r.label; sel.appendChild(o); });
  sel.addEventListener("change", () => selectRuleset(sel.value));
  $("rules").addEventListener("input", () => { hitLine = 0; refreshChecks(); renderActive(); });
  $("rules").addEventListener("keydown", (e) => {
    if (e.key === "Tab") { e.preventDefault(); document.execCommand("insertText", false, "  "); }
  });
  $("revert").addEventListener("click", () => selectRuleset(current.file));
  $("noVerify").addEventListener("change", refreshChecks);
  $("reload").addEventListener("click", reload);
  $("send").addEventListener("click", send);
  $("clearLog").addEventListener("click", () => { $("log").innerHTML = ""; for (const k in tally) tally[k] = 0; $("counters").innerHTML = ""; });
  $("benchBtn").addEventListener("click", bench);
  selectRuleset(RULESETS[0].file);
  renderActive();
}

initPlayer();
initPlayground().catch((e) => {
  $("verdict").innerHTML = `<div>Could not load the WebAssembly module: ${esc(String(e))}</div>`;
});

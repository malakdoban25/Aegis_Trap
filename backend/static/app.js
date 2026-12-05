// Aegis-Trap dashboard. Every value from the API is attacker data: it is only
// ever put into the page with textContent (never innerHTML), after removing
// terminal escape codes and characters that can hide or reorder text.
"use strict";

const PAGE = 100;
const MAX_SHOWN = 4000;  // longer responses are cut until "Show all" is clicked

let selectedId = null;
let selected = null;       // full session object of the selected session
let offset = 0;
let reloadTimer = null;
let libraryRows = [];      // sessions currently listed (feeds the totals in the hero)

// ATT&CK v20 tactics in the order an intrusion usually reaches them (ids: insight_schema.STAGES).
const TACTICS = [
  ["discovery", "Discovery", "TA0007"],
  ["credential-access", "Credential access", "TA0006"],
  ["execution", "Execution", "TA0002"],
  ["persistence", "Persistence", "TA0003"],
  ["privilege-escalation", "Privilege escalation", "TA0004"],
  ["stealth", "Stealth", "TA0005"],
  ["defense-impairment", "Defense impairment", "TA0112"],
  ["lateral-movement", "Lateral movement", "TA0008"],
  ["collection", "Collection", "TA0009"],
  ["command-and-control", "Command and control", "TA0011"],
  ["exfiltration", "Exfiltration", "TA0010"],
  ["impact", "Impact", "TA0040"],
];
const DANGERS = ["low", "medium", "high", "critical"];
const STAGE_LABEL = Object.fromEntries(TACTICS.map(t => [t[0], t[1]]));

// ---- helpers ----------------------------------------------------------------

function clean(value) {
  if (value === null || value === undefined) return "";
  return String(value)
    .replace(/\x1b\[[0-9;?]*[ -\/]*[@-~]/g, "")      // ANSI CSI sequences
    .replace(/\x1b\][^\x07\x1b]*(\x07|\x1b\\)?/g, "")   // OSC sequences
    .replace(/[\x00-\x08\x0b-\x1f\x7f]/g, "")          // control chars (keeps \t \n)
    // Bidi / zero-width characters can reorder or hide text: shown as a visible code.
    .replace(/[​-‏‪-‮⁦-⁩﻿]/g,
             ch => `[U+${ch.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0")}]`);
}

function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined) node.textContent = clean(text);
  return node;
}

function when(ts) {
  return ts ? clean(ts).replace("T", " ").replace(/\.\d+$/, "") : "—";
}

function shortWhen(ts) {
  const t = when(ts);
  return t.length >= 16 ? t.slice(0, 16) : t;   // YYYY-MM-DD HH:MM
}

function duration(s) {
  if (s === null || s === undefined) return "—";
  const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), sec = s % 60;
  if (h) return `${h} h ${m} min`;
  return m ? `${m} min ${sec} s` : `${sec} s`;
}

async function getJSON(url) {
  const r = await fetch(url);
  if (!r.ok) throw new Error(`${url}: ${r.status}`);
  return r.json();
}

function isOpen(s) { return s.start_time && !s.end_time; }

function replaceById(id, node) {
  const old = document.getElementById(id);
  if (old) old.replaceWith(node);
}

// Location from the offline DB-IP database (see backend/geo.py).
function place(geo) {
  if (!geo) return "Location not available (no GeoIP database installed)";
  if (geo.status === "private") return "Private address (no location)";
  if (geo.status !== "ok") return "Unknown location";
  const where = [geo.city, geo.region, geo.country].filter(Boolean).join(", ") || "Unknown location";
  return geo.country_code ? `${where} (${geo.country_code})` : where;
}

function network(geo) {
  if (!geo || geo.status !== "ok" || !geo.asn) return "—";
  return `AS${geo.asn} ${geo.as_org ?? ""}`.trim();
}

function ccTag(geo) {
  if (geo?.status === "ok" && geo.country_code) return geo.country_code;
  if (geo?.status === "private") return "LAN";
  return "··";
}

function dangerBadge(d) {
  const b = el("span", "danger", d);
  b.dataset.danger = d;
  return b;
}

// ---- hero totals ---------------------------------------------------------------

function updateTotals() {
  const set = (id, v) => { document.getElementById(id).textContent = String(v); };
  const live = libraryRows.filter(isOpen).length;
  set("stat-sessions", libraryRows.length);
  set("stat-live", live);
  set("stat-commands", libraryRows.reduce((n, s) => n + (s.command_count ?? 0), 0));
  set("stat-countries", new Set(libraryRows
    .filter(s => s.geo?.status === "ok" && s.geo.country_code).map(s => s.geo.country_code)).size);
  document.getElementById("tile-live").classList.toggle("active", live > 0);
  document.getElementById("library-count").textContent = libraryRows.length ? `${libraryRows.length} shown` : "";
}

// ---- session library (left) ------------------------------------------------

function listItem(s) {
  const li = el("li");
  li.dataset.id = s.session_id;
  if (s.session_id === selectedId) li.classList.add("selected");
  const main = el("div");
  main.append(el("div", "ip", s.src_ip || "unknown"),
              el("div", "sub", `${s.username ?? "?"} · ${s.command_count ?? "…"} cmds · ${shortWhen(s.start_time)}`));
  const side = el("div", "side");
  if (isOpen(s)) side.append(el("span", "badge live", "LIVE"));
  else if (s.report_status) side.append(el("span", `badge ${s.report_status === "ok" ? "ok" : "failed"}`,
                                           s.report_status === "ok" ? "report" : "no report"));
  li.append(el("div", "cc", ccTag(s.geo)), main, side);
  li.addEventListener("click", async () => {
    await select(s.session_id);
    // One-column layout (phones): bring the session into view after tapping it.
    if (window.innerWidth <= 900) document.getElementById("detail").scrollIntoView({ behavior: "smooth" });
  });
  return li;
}

async function loadLibrary(append = false) {
  const ip = document.getElementById("ip-filter").value.trim();
  if (!append) offset = 0;
  const q = new URLSearchParams({ limit: PAGE, offset });
  if (ip) q.set("ip", ip);
  const rows = await getJSON(`/api/sessions?${q}`);
  const list = document.getElementById("session-list");
  if (!append) { list.replaceChildren(); libraryRows = []; }
  libraryRows.push(...rows);
  rows.forEach(s => list.append(listItem(s)));
  offset += rows.length;
  document.getElementById("load-more").hidden = rows.length < PAGE;
  document.getElementById("library-empty").hidden = list.children.length > 0;
  updateTotals();
}

function scheduleLibraryReload() {
  clearTimeout(reloadTimer);
  reloadTimer = setTimeout(() => loadLibrary().catch(console.error), 300);
}

// ---- selected session (right) ----------------------------------------------

function summaryOf(s) {
  const sum = s.insight_summary;
  const tactics = (sum?.tactics ?? []).filter(t => STAGE_LABEL[t.stage]);
  return { sum, tactics, iocs: sum?.iocs ?? [], danger: sum?.max_danger ?? null };
}

function headPanel(s) {
  const { sum, tactics, iocs, danger } = summaryOf(s);
  const p = el("section", "panel session-head");
  p.id = "sess-head";

  const who = el("div", "who");
  const top = el("div", "top");
  top.append(el("span", isOpen(s) ? "badge live" : "badge ended", isOpen(s) ? "LIVE" : "ended"),
             el("span", "eyebrow", `${s.mode ?? "shell"} session`));
  const ip = el("div", "big-ip", `${s.src_ip ?? "unknown"}:${s.src_port ?? "?"}`);
  const where = el("div", "where", `${place(s.geo)} · ${network(s.geo)}`);
  const creds = el("div", "creds");
  const cred = (k, v) => {
    const c = el("div", "cred");
    c.append(el("span", "k", k), el("span", "v", v));
    return c;
  };
  creds.append(cred("Username", s.username ?? "—"), cred("Password", s.password ?? "—"));
  who.append(top, ip, where, creds);

  const strip = el("div", "stat-strip");
  const stat = (num, lbl) => {
    const d = el("div", "stat");
    d.append(el("div", "num", num), el("div", "lbl", lbl));
    return d;
  };
  const dg = el("div", "stat sev");
  if (danger) dg.dataset.danger = danger;
  dg.append(el("div", "num", danger ?? "pending"), el("div", "lbl", "Highest danger"));
  const meter = el("div", "meter");
  DANGERS.forEach((d, i) => {
    const seg = el("i", danger && i <= DANGERS.indexOf(danger) ? "on" : "");
    meter.append(seg);
  });
  dg.append(meter);
  strip.append(stat(String(s.commands.length), "Commands"), dg,
               stat(duration(s.duration_s), isOpen(s) ? "Open so far" : "Duration"),
               stat(sum ? String(iocs.length) : "—", "IOCs seen"));
  p.append(who, strip);
  return p;
}

function trackPanel(s) {
  const { sum, tactics } = summaryOf(s);
  const p = el("section", "panel");
  p.id = "track";
  const head = el("div", "panel-head");
  head.append(el("h2", null, "ATT&CK tactics reached"),
              el("span", "count", sum ? `${tactics.length} of ${TACTICS.length}` : ""));
  p.append(head);
  const seen = new Map(tactics.map((t, i) => [t.stage, { ...t, order: i + 1 }]));
  const track = el("div", "track");
  TACTICS.forEach(([key, label, id]) => {
    const hit = seen.get(key);
    const step = el("div", hit ? "step hit" : "step");
    step.append(el("div", "name", label), el("div", "meta", hit ? `${id} · first at #${hit.first_seq}` : id));
    if (hit) step.append(el("span", "order", String(hit.order)));
    track.append(step);
  });
  p.append(track);
  p.append(el("p", "track-note muted", !sum || !sum.counts?.ok
    ? "No commands have been analyzed by the model yet. Tactics fill in as insights arrive."
    : "Numbers show the order in which the attacker first reached each tactic."));
  return p;
}

function factsPanel(s) {
  const p = el("section", "panel");
  p.append(el("h2", null, "Session details"));
  const dl = el("dl", "facts");
  const add = (label, value, mono) => {
    const d = el("div");
    d.append(el("dt", null, label), el("dd", mono ? "mono" : null, value));
    dl.append(d);
  };
  add("Started", when(s.start_time));
  add("Ended", s.end_time ? when(s.end_time) : "still connected");
  add("Duration", duration(s.duration_s));
  add("Mode", s.mode ?? "—");
  add("Session ID", s.session_id, true);
  p.append(dl);
  return p;
}

function iocPanel(s) {
  const { sum, iocs } = summaryOf(s);
  const p = el("section", "panel");
  p.id = "ioc-panel";
  const head = el("div", "panel-head");
  head.append(el("h2", null, "Indicators"), el("span", "count", sum ? String(iocs.length) : ""));
  p.append(head);
  if (!sum) { p.append(el("p", "muted", "Not available.")); return p; }
  if (!iocs.length) p.append(el("p", "muted", "No IPs, URLs, domains or hashes seen in the commands."));
  else {
    const ul = el("ul", "ioc-list");
    iocs.forEach(i => {
      const li = el("li");
      li.append(el("span", "ioc-type", i.type), el("span", "ioc-val", i.value + (i.truncated ? " …" : "")),
                el("span", "ioc-meta", `${i.source === "base64" ? "decoded from base64" : "as typed"} · command #${i.first_seq}`));
      ul.append(li);
    });
    p.append(ul);
  }
  p.append(el("p", "muted track-note", "Extracted from the attacker's text: seen, not verified."));
  return p;
}

function attempts(s) {
  const p = el("section", "panel");
  const head = el("div", "panel-head");
  head.append(el("h2", null, "Login attempts"), el("span", "count", String(s.auth_attempts.length)));
  p.append(head);
  const wrap = el("div", "scroll-x");
  const t = el("table", "grid");
  const hr = el("tr");
  ["Time", "User", "Password", "Result"].forEach(h => hr.append(el("th", null, h)));
  t.append(hr);
  s.auth_attempts.forEach(a => {
    const tr = el("tr");
    const ok = /accept|success|ok/i.test(String(a.result));
    tr.append(el("td", null, when(a.timestamp).slice(11)), el("td", "mono", a.username),
              el("td", "mono", a.password), el("td", ok ? "res-ok" : "res-bad", a.result));
    t.append(tr);
  });
  wrap.append(t);
  p.append(wrap);
  return p;
}

// Insight record from backend/insight_worker.py. intent/effect/stage/danger come
// from the model (null = "pending" until the model exists); IOCs come from code and
// are only "seen in the command", never verified.
function iocChip(ioc) {
  const via = ioc.source === "base64" ? " (base64)" : "";
  return el("span", "chip ioc", `${ioc.type}${via}: ${ioc.value}${ioc.truncated ? " …" : ""}`);
}

function insightView(rec) {
  const box = el("div", "insight");
  if (typeof rec === "string") { try { rec = JSON.parse(rec); } catch { rec = undefined; } }
  if (rec === null || rec === undefined) {
    box.classList.add("waiting");
    box.append(el("div", "head", "Insight queued"));
    return box;
  }
  if (typeof rec !== "object") { box.classList.add("waiting"); box.append(el("div", "head", "Insight unreadable")); return box; }

  const head = el("div", "head");
  if (rec.status === "ok") {
    if (DANGERS.includes(rec.danger)) head.append(dangerBadge(rec.danger));
    head.append(el("span", "chip", STAGE_LABEL[rec.stage] ?? String(rec.stage ?? "none")));
    if (rec.tactic_id) head.append(el("span", "chip id", rec.tactic_id));
  } else {
    box.classList.add("waiting");
    head.append(el("span", "chip pending", rec.status === "fallback" ? "Model output invalid" : "Waiting for the model"));
  }
  box.append(head);

  const why = el("div", "why");
  why.append(el("span", "k", "Intent"), el("span", "v", rec.status === "ok" ? rec.intent : "pending"),
             el("span", "k", "Effect"), el("span", "v", rec.status === "ok" ? rec.effect : "pending"));
  box.append(why);

  const iocs = Array.isArray(rec.iocs) ? rec.iocs : [];
  if (iocs.length) {
    const row = el("div", "iocs");
    iocs.forEach(i => row.append(iocChip(i)));
    box.append(row);
  }
  return box;
}

function turnView(c) {
  const li = el("li", "turn");
  li.dataset.seq = c.seq;
  let rec = c.insight;
  if (typeof rec === "string") { try { rec = JSON.parse(rec); } catch { rec = null; } }
  if (rec && rec.status === "ok" && DANGERS.includes(rec.danger)) li.dataset.danger = rec.danger;
  const meta = el("div", "meta");
  meta.append(el("span", "seq", `#${c.seq}`), el("span", null, when(c.timestamp)));
  if (c.typed_password !== null && c.typed_password !== undefined)
    meta.append(el("span", "chip", `typed password: ${c.typed_password}`));
  const term = el("pre", "term");
  term.append(el("div", "cmd", c.command));
  const text = clean(c.response);
  const out = el("div", "out", text.length > MAX_SHOWN ? text.slice(0, MAX_SHOWN) : text);
  term.append(out);
  li.append(meta, term);
  if (text.length > MAX_SHOWN) {
    const more = el("button", "btn link", `Show all (${text.length} characters)`);
    more.addEventListener("click", () => { out.textContent = text; more.remove(); });
    li.append(more);
  }
  li.append(insightView(c.insight));
  return li;
}

function timeline(s) {
  const p = el("section", "panel");
  const head = el("div", "panel-head");
  head.append(el("h2", null, "Command timeline"), el("span", "count timeline-count", `${s.commands.length} commands`));
  p.append(head);
  const ol = el("ol", "timeline");
  ol.id = "timeline";
  s.commands.forEach(c => ol.append(turnView(c)));
  if (!s.commands.length) ol.append(el("li", "muted", "No commands yet."));
  p.append(ol);
  return p;
}

function transfers(s) {
  const p = el("section", "panel");
  const head = el("div", "panel-head");
  head.append(el("h2", null, "File transfers"), el("span", "count", String(s.file_transfers.length)));
  p.append(head);
  const wrap = el("div", "scroll-x");
  const t = el("table", "grid");
  s.file_transfers.forEach(f => {
    const tr = el("tr");
    tr.append(el("td", null, when(f.timestamp).slice(11)), el("td", null, f.action),
              el("td", "mono", f.path), el("td", "mono", f.details));
    t.append(tr);
  });
  wrap.append(t);
  p.append(wrap);
  return p;
}

// Minimal Markdown for the Bedrock report: headings, lists, tables, code,
// **bold** and `code`. Built from DOM nodes, so nothing in it can be HTML.
function inline(parent, text) {
  const parts = clean(text).split(/(\*\*[^*]+\*\*|`[^`]+`)/);
  parts.forEach(part => {
    if (/^\*\*[^*]+\*\*$/.test(part)) parent.append(el("strong", null, part.slice(2, -2)));
    else if (/^`[^`]+`$/.test(part)) parent.append(el("code", null, part.slice(1, -1)));
    else if (part) parent.append(document.createTextNode(part));
  });
}

function renderMarkdown(md) {
  const root = el("div", "report");
  const lines = clean(md).split("\n");
  let list = null, table = null;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.startsWith("```")) {
      const code = [];
      while (++i < lines.length && !lines[i].startsWith("```")) code.push(lines[i]);
      root.append(el("pre", null, code.join("\n")));
      list = table = null;
      continue;
    }
    const h = line.match(/^(#{1,4})\s+(.*)$/);
    const li = line.match(/^\s*(?:[-*]|\d+\.)\s+(.*)$/);
    if (line.trim().startsWith("|")) {
      if (/^\s*\|?\s*:?-{2,}/.test(line.replace(/\|/g, ""))) continue;  // separator row
      if (!table) { table = el("table"); root.append(table); }
      const tr = el("tr");
      line.trim().replace(/^\||\|$/g, "").split("|").forEach(cell => {
        const td = el("td"); inline(td, cell.trim()); tr.append(td);
      });
      table.append(tr);
      list = null;
      continue;
    }
    table = null;
    if (h) { const node = el(h[1].length <= 2 ? "h3" : "h4"); inline(node, h[2]); root.append(node); list = null; }
    else if (li) {
      if (!list) { list = el("ul"); root.append(list); }
      const item = el("li"); inline(item, li[1]); list.append(item);
    } else if (line.trim()) { const para = el("p"); inline(para, line); root.append(para); list = null; }
    else list = null;
  }
  return root;
}

function reportPanel(s) {
  const p = el("section", "panel");
  p.id = "report";
  const head = el("div", "panel-head");
  head.append(el("h2", null, "Threat report"));
  if (s.report_status === "ok") head.append(el("span", "badge ok", "ready"));
  p.append(head);
  if (s.report_status === "ok") p.append(renderMarkdown(s.report));
  else if (s.report_status === "failed") p.append(el("p", "muted", "The report could not be generated (see the honeypot console)."));
  else if (isOpen(s)) p.append(el("p", "muted", "Generated when the session ends."));
  else p.append(el("p", "muted", "Being generated…"));
  return p;
}

function renderDetail() {
  const d = document.getElementById("detail");
  const s = selected;
  const main = el("div", "col");
  main.append(timeline(s), reportPanel(s));
  const rail = el("div", "col");
  rail.append(iocPanel(s), attempts(s));
  if (s.file_transfers.length) rail.append(transfers(s));
  rail.append(factsPanel(s));
  const cols = el("div", "cols");
  cols.append(main, rail);
  d.replaceChildren(headPanel(s), trackPanel(s), cols);
}

async function select(id) {
  selectedId = id;
  history.replaceState(null, "", `#${encodeURIComponent(id)}`);
  document.querySelectorAll("#session-list li").forEach(li =>
    li.classList.toggle("selected", li.dataset.id === id));
  try {
    selected = await getJSON(`/api/sessions/${encodeURIComponent(id)}`);
    if (selectedId === id) renderDetail();
  } catch (e) {
    console.error(e);
  }
}

// ---- live feed ---------------------------------------------------------------

function refreshSummaryParts() {
  replaceById("sess-head", headPanel(selected));
  replaceById("track", trackPanel(selected));
  replaceById("ioc-panel", iocPanel(selected));
}

function onInsight(ev) {
  const c = selected.commands.find(x => x.seq === ev.seq);
  if (!c) return;                     // the command itself arrives with the reload
  c.insight = ev.insight;
  const old = [...document.querySelectorAll("#timeline li.turn")].find(n => n.dataset.seq === String(ev.seq));
  if (old) old.replaceWith(turnView(c));
  selected.insight_summary = ev.summary;
  refreshSummaryParts();
}

function onEvent(ev) {
  if (ev.type !== "command" && ev.type !== "insight") scheduleLibraryReload();
  if (!selected || ev.session_id !== selectedId) return;
  if (ev.type === "insight") onInsight(ev);
  else if (ev.type === "command" && !selected.commands.some(c => c.seq === ev.seq)) {
    selected.commands.push({ seq: ev.seq, timestamp: ev.timestamp, command: ev.command,
                             response: ev.response, typed_password: ev.typed_password, insight: null });
    const ol = document.getElementById("timeline");
    if (ol) {
      if (selected.commands.length === 1) ol.replaceChildren();
      ol.append(turnView(selected.commands.at(-1)));
      const n = ol.closest(".panel").querySelector(".timeline-count");
      if (n) n.textContent = `${selected.commands.length} commands`;
      replaceById("sess-head", headPanel(selected));
    }
  } else {
    select(selectedId);  // session_end, report, file transfer, login: reload it whole
  }
}

function connectFeed() {
  const feed = document.getElementById("feed");
  const src = new EventSource("/api/stream");
  src.onopen = () => {
    feed.textContent = "Live feed: on"; feed.className = "feed on";
    scheduleLibraryReload();             // catch up on anything missed while away
    if (selectedId) select(selectedId);
  };
  src.onerror = () => { feed.textContent = "Live feed: reconnecting"; feed.className = "feed off"; };
  src.onmessage = msg => {
    try { onEvent(JSON.parse(msg.data)); } catch (e) { console.error(e); }
  };
}

// ---- start -------------------------------------------------------------------

document.addEventListener("DOMContentLoaded", () => {
  let filterTimer = null;
  document.getElementById("ip-filter").addEventListener("input", () => {
    clearTimeout(filterTimer);
    filterTimer = setTimeout(() => loadLibrary().catch(console.error), 250);
  });
  document.getElementById("load-more").addEventListener("click", () => loadLibrary(true).catch(console.error));
  loadLibrary().catch(console.error);
  const fromHash = decodeURIComponent(location.hash.slice(1));
  if (fromHash) select(fromHash);
  connectFeed();
});

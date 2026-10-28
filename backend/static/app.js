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

function duration(s) {
  if (s === null || s === undefined) return "—";
  const m = Math.floor(s / 60), sec = s % 60;
  return m ? `${m} min ${sec} s` : `${sec} s`;
}

async function getJSON(url) {
  const r = await fetch(url);
  if (!r.ok) throw new Error(`${url}: ${r.status}`);
  return r.json();
}

function isOpen(s) { return s.start_time && !s.end_time; }

// Location from the offline DB-IP database (see backend/geo.py).
function place(geo) {
  if (!geo) return "not available (no GeoIP database installed)";
  if (geo.status === "private") return "private address (no location)";
  if (geo.status !== "ok") return "unknown";
  const where = [geo.city, geo.region, geo.country].filter(Boolean).join(", ") || "unknown";
  return geo.country_code ? `${where} (${geo.country_code})` : where;
}

function network(geo) {
  if (!geo || geo.status !== "ok" || !geo.asn) return "—";
  return `AS${geo.asn} ${geo.as_org ?? ""}`.trim();
}

// ---- session library (left) ------------------------------------------------

function listItem(s) {
  const li = el("li");
  li.dataset.id = s.session_id;
  if (s.session_id === selectedId) li.classList.add("selected");
  const row1 = el("div", "row1");
  row1.append(el("span", "ip", s.src_ip || "unknown"));
  if (isOpen(s)) row1.append(el("span", "badge live", "LIVE"));
  else if (s.report_status) row1.append(el("span", `badge ${s.report_status === "ok" ? "ok" : "failed"}`,
                                           s.report_status === "ok" ? "report" : "no report"));
  const country = s.geo?.status === "ok" && s.geo.country_code ? ` · ${s.geo.country_code}` : "";
  const row2 = el("div", "row2",
    `${when(s.start_time)}${country} · ${s.username ?? "?"} · ${s.command_count ?? "…"} cmds`);
  li.append(row1, row2);
  li.addEventListener("click", () => select(s.session_id));
  return li;
}

async function loadLibrary(append = false) {
  const ip = document.getElementById("ip-filter").value.trim();
  if (!append) offset = 0;
  const q = new URLSearchParams({ limit: PAGE, offset });
  if (ip) q.set("ip", ip);
  const rows = await getJSON(`/api/sessions?${q}`);
  const list = document.getElementById("session-list");
  if (!append) list.replaceChildren();
  rows.forEach(s => list.append(listItem(s)));
  offset += rows.length;
  document.getElementById("load-more").hidden = rows.length < PAGE;
  document.getElementById("library-empty").hidden = list.children.length > 0;
}

function scheduleLibraryReload() {
  clearTimeout(reloadTimer);
  reloadTimer = setTimeout(() => loadLibrary().catch(console.error), 300);
}

// ---- selected session (right) ----------------------------------------------

function facts(s) {
  const p = el("section", "panel");
  const head = el("div", "section-head");
  head.append(el("h2", null, "Session"));
  head.append(el("span", isOpen(s) ? "badge live" : "badge", isOpen(s) ? "LIVE" : "ended"));
  p.append(head);
  const dl = el("dl", "facts");
  const add = (label, value, mono) => {
    const d = el("div");
    d.append(el("dt", null, label), el("dd", mono ? "mono" : null, value));
    dl.append(d);
  };
  add("Attacker IP", `${s.src_ip ?? "unknown"}:${s.src_port ?? "?"}`, true);
  add("Location", place(s.geo));
  add("Network", network(s.geo));
  add("Username", s.username ?? "—", true);
  add("Password", s.password ?? "—", true);
  add("Started", when(s.start_time));
  add("Ended", s.end_time ? when(s.end_time) : "still connected");
  add("Duration", duration(s.duration_s));
  add("Mode", s.mode ?? "—");
  add("Session ID", s.session_id, true);
  p.append(dl);
  return p;
}

function attempts(s) {
  const p = el("section", "panel");
  p.append(el("h2", null, `Login attempts (${s.auth_attempts.length})`));
  const t = el("table", "attempts");
  const hr = el("tr");
  ["Time", "Username", "Password", "Result"].forEach(h => hr.append(el("th", null, h)));
  t.append(hr);
  s.auth_attempts.forEach(a => {
    const tr = el("tr");
    tr.append(el("td", null, when(a.timestamp)), el("td", "mono", a.username),
              el("td", "mono", a.password), el("td", null, a.result));
    t.append(tr);
  });
  p.append(t);
  return p;
}

function insightView(raw) {
  const box = el("div", "insight");
  if (!raw) { box.append(el("span", "muted", "Insight: pending")); return box; }
  let data;
  try { data = JSON.parse(raw); } catch { box.append(el("span", "muted", "Insight: unreadable")); return box; }
  box.append(el("span", "muted", "Insight:"));
  Object.entries(data).forEach(([k, v]) =>
    box.append(el("span", "chip", `${k}: ${typeof v === "object" ? JSON.stringify(v) : v}`)));
  return box;
}

function turnView(c) {
  const li = el("li", "turn");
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
  p.append(el("h2", "timeline-title", `Commands (${s.commands.length})`));
  const ol = el("ol", "timeline");
  ol.id = "timeline";
  s.commands.forEach(c => ol.append(turnView(c)));
  if (!s.commands.length) ol.append(el("li", "muted", "No commands yet."));
  p.append(ol);
  return p;
}

function transfers(s) {
  const p = el("section", "panel");
  p.append(el("h2", null, `File transfers (${s.file_transfers.length})`));
  const t = el("table", "attempts");
  s.file_transfers.forEach(f => {
    const tr = el("tr");
    tr.append(el("td", null, when(f.timestamp)), el("td", null, f.action),
              el("td", "mono", f.path), el("td", "mono", f.details));
    t.append(tr);
  });
  p.append(t);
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
  p.append(el("h2", null, "Threat report"));
  if (s.report_status === "ok") p.append(renderMarkdown(s.report));
  else if (s.report_status === "failed") p.append(el("p", "muted", "The report could not be generated (see the honeypot console)."));
  else if (isOpen(s)) p.append(el("p", "muted", "Generated when the session ends."));
  else p.append(el("p", "muted", "Being generated…"));
  return p;
}

function renderDetail() {
  const d = document.getElementById("detail");
  const s = selected;
  const parts = [facts(s), attempts(s), timeline(s)];
  if (s.file_transfers.length) parts.push(transfers(s));
  parts.push(reportPanel(s));
  d.replaceChildren(...parts);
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

function onEvent(ev) {
  if (ev.type !== "command") scheduleLibraryReload();
  if (!selected || ev.session_id !== selectedId) return;
  if (ev.type === "command" && !selected.commands.some(c => c.seq === ev.seq)) {
    selected.commands.push({ seq: ev.seq, timestamp: ev.timestamp, command: ev.command,
                             response: ev.response, typed_password: ev.typed_password, insight: null });
    const ol = document.getElementById("timeline");
    if (ol) {
      if (selected.commands.length === 1) ol.replaceChildren();
      ol.append(turnView(selected.commands.at(-1)));
      ol.closest(".panel").querySelector(".timeline-title").textContent =
        `Commands (${selected.commands.length})`;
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

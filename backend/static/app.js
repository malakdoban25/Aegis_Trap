// Aegis-Trap analyst console. Every value from the API is attacker data: it only
// ever enters the page as text nodes (never innerHTML). Characters that could hide,
// reorder or style text (terminal escapes, bidi and zero-width marks) are shown as
// visible tags such as [ESC] or [U+202E] instead of acting.
"use strict";

const PAGE = 100;
const MAX_SHOWN = 4000;    // longer responses are cut until "Show all" is clicked

// ATT&CK v20 tactics (ids: backend/insight_schema.STAGES), in the order an intrusion usually reaches them.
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
const STAGE_LABEL = Object.fromEntries(TACTICS.map(t => [t[0], t[1]]));
STAGE_LABEL.none = "None";
const DANGERS = ["low", "medium", "high", "critical"];
const IOC_LABEL = {
  ipv4: "IP", ipv6: "IPv6", url: "URL", domain: "Domain", md5: "MD5", sha1: "SHA-1", sha256: "SHA-256",
  pool: "Pool", wallet_monero: "XMR wallet", wallet_bitcoin: "BTC wallet", wallet_ethereum: "ETH wallet",
};

const state = {
  selectedId: null,
  selected: null,       // full session object (GET /api/sessions/{id})
  library: [],          // rows currently listed
  offset: 0,
  view: "commands",     // or "report"
};
let reloadTimer = null;

// ---- text and elements ------------------------------------------------------

const HIDDEN = /[\x00-\x08\x0b-\x1f\x7f​-‏‪-‮⁠-⁤⁦-⁩﻿]/g;

function tagFor(ch) {
  const c = ch.charCodeAt(0);
  if (c === 0x1b) return "ESC";
  if (c === 0x7f) return "DEL";
  if (c < 0x20) return "^" + String.fromCharCode(c + 64);
  return "U+" + c.toString(16).toUpperCase().padStart(4, "0");
}

// Append attacker text to a node: plain text, hidden characters as visible tags.
function put(node, value) {
  if (value === null || value === undefined) return node;
  const s = String(value).replace(/\r\n/g, "\n");
  let last = 0;
  for (const m of s.matchAll(HIDDEN)) {
    if (m.index > last) node.append(s.slice(last, m.index));
    const tag = document.createElement("span");
    tag.className = "ctl";
    tag.title = "Hidden character shown as a tag";
    tag.textContent = `[${tagFor(m[0])}]`;
    node.append(tag);
    last = m.index + 1;
  }
  if (last < s.length) node.append(s.slice(last));
  return node;
}

function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined) put(node, text);
  return node;
}

const SVG_NS = "http://www.w3.org/2000/svg";
const ICONS = {
  chev: ["M9 6l6 6-6 6"],
  clock: ["M12 7v5l3 2", "circle:12,12,9"],
  warn: ["M12 4l9 16H3z", "M12 10v4", "M12 17.5v.01"],
  doc: ["M7 3h7l5 5v13H7z", "M10 12h6M10 16h6"],
};
function icon(name) {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("class", "ic");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("aria-hidden", "true");
  for (const d of ICONS[name]) {
    let shape;
    if (d.startsWith("circle:")) {
      const [cx, cy, r] = d.slice(7).split(",");
      shape = document.createElementNS(SVG_NS, "circle");
      shape.setAttribute("cx", cx); shape.setAttribute("cy", cy); shape.setAttribute("r", r);
    } else {
      shape = document.createElementNS(SVG_NS, "path");
      shape.setAttribute("d", d);
    }
    svg.append(shape);
  }
  return svg;
}

function sevBadge(danger, big) {
  const b = el("span", `sev sev-${danger}${big ? " sev-lg" : ""}`);
  const bars = el("span", "sev-bars");
  bars.setAttribute("aria-hidden", "true");
  for (let i = 0; i < 4; i++) bars.append(el("i"));
  b.append(bars, danger[0].toUpperCase() + danger.slice(1));
  return b;
}

function stageChip(stage, big) {
  return el("span", `stg${big ? " stg-lg" : ""}${stage === "none" ? " stg-none" : ""}`, STAGE_LABEL[stage] ?? stage);
}

// ---- formatting --------------------------------------------------------------

function str(ts) { return ts ? String(ts) : ""; }
function clock(ts) { return str(ts).slice(11, 19) || "—"; }                       // HH:MM:SS
function shortWhen(ts) { return str(ts).replace("T", " ").slice(5, 16) || "—"; }  // MM-DD HH:MM
function when(ts) { return str(ts).replace("T", " ").slice(0, 19) || "—"; }

function duration(s) {
  if (s === null || s === undefined) return null;
  const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), sec = s % 60;
  if (h) return `${h} h ${m} min`;
  return m ? `${m} min ${sec} s` : `${sec} s`;
}

function plural(n, word) { return `${n} ${word}${n === 1 ? "" : "s"}`; }

function isLive(s) { return Boolean(s.start_time && !s.end_time); }
function isPrivate(s) { return s.geo?.status === "private"; }

function place(geo) {
  if (!geo) return "No location (GeoIP database not installed)";
  if (geo.status === "private") return "Private address · no location";
  if (geo.status !== "ok") return "Unknown location";
  const where = [geo.city, geo.country].filter(Boolean).join(", ") || "Unknown location";
  return geo.country_code ? `${where} (${geo.country_code})` : where;
}

function network(geo) {
  if (!geo || geo.status !== "ok" || !geo.asn) return null;
  return `AS${geo.asn} ${geo.as_org ?? ""}`.trim();
}

// IOCs are shown defanged so a copy-paste never becomes a working link.
function defangHost(host) {
  const i = host.lastIndexOf(".");
  return i > 0 ? `${host.slice(0, i)}[.]${host.slice(i + 1)}` : host;
}
function defang(ioc) {
  const v = String(ioc.value ?? "");
  switch (ioc.type) {
    case "url": {
      const m = v.match(/^([a-z][a-z0-9+.-]*):\/\/([^/:?#]*)(.*)$/i);
      if (!m) return v;
      return `${m[1].replace(/^http/i, "hxxp")}://${defangHost(m[2])}${m[3]}`;
    }
    case "ipv4": case "domain": return defangHost(v);
    case "pool": {
      const i = v.lastIndexOf(":");
      return i > 0 ? defangHost(v.slice(0, i)) + v.slice(i) : defangHost(v);
    }
    default: return v;
  }
}

function iocChip(ioc) {
  const value = defang(ioc) + (ioc.truncated ? " …" : "");
  const chip = el("span", "ioc");
  chip.title = value;
  chip.append(el("span", "ioc-k", IOC_LABEL[ioc.type] ?? ioc.type), el("span", "ioc-v", value));
  if (ioc.source === "base64") chip.append(el("span", "ioc-src", "base64"));
  return chip;
}

// ---- data --------------------------------------------------------------------

async function getJSON(url) {
  const r = await fetch(url);
  if (!r.ok) throw new Error(`${url}: ${r.status}`);
  return r.json();
}

function insightOf(c) {
  let rec = c.insight;
  if (typeof rec === "string") { try { rec = JSON.parse(rec); } catch { rec = null; } }
  return rec && typeof rec === "object" ? rec : null;
}

// One of: queued (worker has not reached it), pending (no model yet), fallback
// (model answer failed the schema), ok.
function statusOf(rec) {
  if (!rec) return "queued";
  if (rec.status === "ok" && STAGE_LABEL[rec.stage] && DANGERS.includes(rec.danger)) return "ok";
  return rec.status === "pending" ? "pending" : "fallback";
}

function summary(s) {
  const sum = s.insight_summary ?? {};
  return {
    tactics: (sum.tactics ?? []).filter(t => STAGE_LABEL[t.stage] && t.stage !== "none"),
    iocs: sum.iocs ?? [],
    danger: DANGERS.includes(sum.max_danger) ? sum.max_danger : null,
    analyzed: sum.counts?.ok ?? 0,
  };
}

// ---- top bar -----------------------------------------------------------------

function updateTotals() {
  const set = (id, v) => { document.getElementById(id).textContent = String(v); };
  set("stat-sessions", state.library.length);
  set("stat-live", state.library.filter(isLive).length);
  set("stat-commands", state.library.reduce((n, s) => n + (s.command_count ?? 0), 0));
  document.getElementById("library-count").textContent = state.library.length ? `${state.library.length} shown` : "";
}

function setFeed(on, text) {
  document.getElementById("feed").textContent = text;
  document.getElementById("feed-dot").className = on ? "dot on" : "dot";
}

// ---- session library ------------------------------------------------------------

function statusPill(s) {
  if (isLive(s)) { const p = el("span", "st st-live"); p.append(el("span", "live-dot"), "Live"); return p; }
  if (s.report_status === "ok") return el("span", "st st-ready", "Report ready");
  if (s.report_status === "partial") return el("span", "st st-warn", "Report partial");
  if (s.report_status === "failed") return el("span", "st st-fail", "Report: no AI");
  return el("span", "st st-none", "Ended");
}

function libraryRow(s) {
  const li = el("li");
  const b = el("button", "srow");
  b.type = "button";
  b.dataset.id = s.session_id;
  if (DANGERS.includes(s.max_danger)) b.classList.add(`pk-${s.max_danger}`);
  if (s.session_id === state.selectedId) b.classList.add("is-sel");
  const top = el("span", "srow-top");
  top.append(el("span", "srow-ip", s.src_ip || "unknown"), statusPill(s));
  const bot = el("span", "srow-bot");
  if (isPrivate(s)) bot.append(el("span", "loctag", "Lab"));
  else if (s.geo?.status === "ok" && s.geo.country_code) bot.append(el("span", "cc", s.geo.country_code));
  const user = el("span", "srow-user trunc", s.username ?? "?");
  user.title = s.username ?? "";
  bot.append(user, el("span", null, plural(s.command_count ?? 0, "cmd")), el("time", null, shortWhen(s.start_time)));
  b.append(top, bot);
  b.addEventListener("click", () => select(s.session_id));
  li.append(b);
  return li;
}

async function loadLibrary(append = false) {
  const ip = document.getElementById("ip-filter").value.trim();
  if (!append) state.offset = 0;
  const q = new URLSearchParams({ limit: PAGE, offset: state.offset });
  if (ip) q.set("ip", ip);
  const rows = await getJSON(`/api/sessions?${q}`);
  const list = document.getElementById("session-list");
  if (!append) { list.replaceChildren(); state.library = []; }
  state.library.push(...rows);
  rows.forEach(s => list.append(libraryRow(s)));
  state.offset += rows.length;
  document.getElementById("load-more").hidden = rows.length < PAGE;
  document.getElementById("library-empty").hidden = list.children.length > 0;
  updateTotals();
}

function scheduleLibraryReload() {
  clearTimeout(reloadTimer);
  reloadTimer = setTimeout(() => loadLibrary().catch(console.error), 300);
}

// ---- session details (two lines) -----------------------------------------------

function detailsHead(s) {
  const { iocs, danger } = summary(s);
  const sec = el("section", "det");
  sec.id = "det";
  sec.setAttribute("aria-label", "Session details");

  const l1 = el("div", "det-1");
  const h1 = el("h1", null, s.src_ip ?? "unknown");
  h1.append(el("span", null, `:${s.src_port ?? "?"}`));
  l1.append(statusPill(s), h1);
  if (isPrivate(s)) l1.append(el("span", "loctag", "Lab"));
  const sid = el("span", "sid", s.session_id);
  sid.title = s.session_id;
  l1.append(el("span", "det-k", `${s.mode ?? "shell"} session`), sid);

  const l2 = el("div", "det-2");
  const pair = (k, v, mono) => {
    const span = el("span");
    span.append(el("span", "k", k), el("span", mono ? "mono" : null, v));
    return span;
  };
  const peak = el("span");
  peak.append(el("span", "k", "peak"));
  if (danger) peak.append(sevBadge(danger)); else peak.append(el("span", "mut", "not analyzed yet"));
  l2.append(peak, el("span", null, place(s.geo)));
  const net = network(s.geo);
  if (net) l2.append(el("span", null, net));
  l2.append(pair("login", `${s.username ?? "?"} / ${s.password ?? "?"}`, true),
            pair(isLive(s) ? "since" : "time", isLive(s) ? when(s.start_time)
              : `${when(s.start_time)} → ${clock(s.end_time)}${duration(s.duration_s) ? ` (${duration(s.duration_s)})` : ""}`),
            el("span", null, `${plural(s.commands.length, "cmd")} · ${plural(iocs.length, "IOC")}`));
  sec.append(l1, l2);
  return sec;
}

// ---- command timeline -------------------------------------------------------------

function responseBlock(text) {
  const wrap = el("div");
  const s = String(text ?? "").replace(/\r\n/g, "\n").replace(/\n+$/, "");
  const lab = el("div", "lab", "Honeypot response");
  if (!s) { wrap.append(lab, el("p", "noout", "No output")); return wrap; }
  lab.append(el("span", "meta", `${plural(s.split("\n").length, "line")} · ${s.length} chars`));
  const out = el("pre", "out", s.length > MAX_SHOWN ? s.slice(0, MAX_SHOWN) : s);
  wrap.append(lab, out);
  if (s.length > MAX_SHOWN) {
    const more = el("button", "linkbtn more", `Show all (${s.length} chars)`);
    more.type = "button";
    more.addEventListener("click", () => { out.replaceChildren(); put(out, s); more.remove(); });
    wrap.append(more);
  }
  return wrap;
}

function insightBlock(rec, st) {
  if (st === "queued") {
    const p = el("p", "pend");
    p.append(icon("clock"), el("span", null, "Queued for analysis."));
    return p;
  }
  if (st === "pending") {
    const p = el("p", "pend");
    p.append(icon("clock"), el("span", null, "Waiting for the insight model. Intent, effect, stage and danger appear here once it runs."));
    return p;
  }
  if (st === "fallback") {
    const p = el("div", "badbox");
    const t = el("span");
    t.append(el("strong", null, "Not analyzed."), " The model's answer did not match the schema, so it was discarded. IOCs below are still extracted by code.");
    p.append(icon("warn"), t);
    return p;
  }
  const dl = el("dl", "ins");
  const field = (cls, k, dd) => { const d = el("div", cls); d.append(el("dt", null, k), dd); dl.append(d); };
  field("ins-i", "Intent", el("dd", null, rec.intent));
  field("ins-e", "Effect on a real server", el("dd", null, rec.effect));
  const sdd = el("dd");
  sdd.append(stageChip(rec.stage, true));
  if (rec.tactic_id) sdd.append(el("span", "tid", rec.tactic_id));
  field("ins-s", "Stage", sdd);
  const ddd = el("dd");
  ddd.append(sevBadge(rec.danger, true));
  const rules = Array.isArray(rec.danger_rules) ? rec.danger_rules.filter(r => typeof r === "string") : [];
  if (rules.length && DANGERS.includes(rec.model_danger)) {
    ddd.append(el("span", "dg-rule", `Raised from ${rec.model_danger} by rule: ${rules.join(", ")}`));
  }
  field("ins-d", "Danger", ddd);
  dl.append(el("p", "ins-src", `Written by the insight model${rec.model ? ` (${rec.model})` : ""}. Treat as an opinion, not a fact.`));
  return dl;
}

function commandRow(c) {
  const rec = insightOf(c);
  const st = statusOf(rec);
  const d = el("details", "crow");
  d.id = `cmd-${c.seq}`;
  d.dataset.seq = c.seq;

  const row = el("summary", "c-row");
  const chev = el("span", "c-chev");
  chev.append(icon("chev"));
  const cmd = el("span", "c-cmd", c.command);
  row.append(chev, el("span", "c-n", `#${c.seq}`), el("time", "c-t", clock(c.timestamp)), cmd);
  if (st === "ok") {
    const stage = el("span", "c-stage"); stage.append(stageChip(rec.stage));
    const dg = el("span", "c-dg"); dg.append(sevBadge(rec.danger));
    row.append(stage, dg, el("span", "c-intent", rec.intent));
  } else {
    const s = el("span", st === "fallback" ? "c-state c-state-bad" : "c-state");
    if (st === "fallback") s.append(icon("warn"), "Model output invalid · not analyzed");
    else if (st === "pending") s.append(icon("clock"), "Waiting for the model");
    else s.append(el("span", "spin"), "Queued");
    row.append(s);
  }

  const open = el("div", "c-open");
  const left = el("div");
  left.append(insightBlock(rec, st));
  const right = el("div");
  const cl = el("div", "lab", "Command");
  right.append(cl, el("pre", "tx cmdfull", c.command));
  if (c.typed_password !== null && c.typed_password !== undefined) {
    const t = el("p", "typed");
    t.append("Password typed at a prompt: ", el("code", null, c.typed_password));
    right.append(t);
  }
  right.append(responseBlock(c.response));
  right.append(el("div", "lab", "IOCs · extracted by code"));
  const iocs = Array.isArray(rec?.iocs) ? rec.iocs : [];
  const box = el("div", "iocs");
  if (iocs.length) iocs.forEach(i => box.append(iocChip(i)));
  else box.append(el("span", "none", st === "queued" ? "Not extracted yet" : "None found"));
  right.append(box);
  open.append(left, right);
  d.append(row, open);
  return d;
}

function coverage(s) {
  const total = s.commands.length;
  const { analyzed } = summary(s);
  const cov = el("span", "cov");
  cov.id = "cov";
  const bar = el("span", "cov-bar");
  const fill = el("i");
  fill.style.width = total ? `${Math.round(100 * analyzed / total)}%` : "0";
  bar.append(fill);
  cov.append(bar, `${analyzed} of ${total} analyzed`);
  return cov;
}

function viewTabs(s) {
  const h = el("div", "tl-h");
  const seg = el("div", "seg");
  seg.setAttribute("role", "group");
  seg.setAttribute("aria-label", "View");
  const tab = (key, label, extra) => {
    const b = el("button", null, label);
    b.type = "button";
    b.setAttribute("aria-pressed", String(state.view === key));
    if (extra) b.append(extra);
    b.addEventListener("click", () => { state.view = key; renderDetail(); });
    return b;
  };
  let repExtra = null;
  if (s.report_status === "ok") repExtra = el("span", "st st-ready", "ready");
  else if (s.report_status === "partial") repExtra = el("span", "st st-warn", "partial");
  else if (s.report_status === "failed") repExtra = el("span", "st st-fail", "no AI");
  else if (!isLive(s)) repExtra = el("span", "spin");
  seg.append(tab("commands", `Commands (${s.commands.length})`), tab("report", "Threat report", repExtra));
  h.append(seg, coverage(s));
  return h;
}

function commandsView(s) {
  const v = el("div", "view");
  v.id = "view";
  if (!s.commands.length) {
    const e = el("div", "empty");
    e.append(icon("clock"), el("h2", null, "No commands yet"),
      el("p", null, isLive(s) ? `${s.src_ip} is connected as ${s.username}. Commands appear here as they are typed.`
                              : "The attacker logged in but typed no commands."));
    e.firstChild.setAttribute("class", "ic big");
    v.append(e);
    return v;
  }
  const head = el("div", "cols-h");
  head.append(el("span"), el("span", null, "#"), el("span", null, "Time"), el("span", null, "Command"),
              el("span", "ai", "Stage"), el("span", "ai", "Danger"), el("span", "ai", "Intent"));
  const list = el("div", "tl");
  list.id = "timeline";
  s.commands.forEach(c => list.append(commandRow(c)));
  v.append(head, list);
  return v;
}

// ---- threat report ---------------------------------------------------------------

// Minimal Markdown: headings, lists, tables, code blocks, **bold**, `code`.
// Built from DOM nodes, so nothing in the report can become HTML.
function inline(parent, text) {
  String(text).split(/(\*\*[^*]+\*\*|`[^`]+`)/).forEach(part => {
    if (/^\*\*[^*]+\*\*$/.test(part)) parent.append(el("strong", null, part.slice(2, -2)));
    else if (/^`[^`]+`$/.test(part)) parent.append(el("code", null, part.slice(1, -1)));
    else if (part) put(parent, part);
  });
}

function renderMarkdown(md) {
  const root = el("div", "md");
  const lines = String(md ?? "").replace(/\r\n/g, "\n").split("\n");
  let list = null, table = null;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.startsWith("```")) {
      const code = [];
      while (++i < lines.length && !lines[i].startsWith("```")) code.push(lines[i]);
      root.append(el("pre", "tx", code.join("\n")));
      list = table = null;
      continue;
    }
    if (line.trim().startsWith("|")) {
      if (/^[\s|:-]+$/.test(line)) continue;                    // separator row
      if (!table) { table = el("table"); root.append(table); }
      const tr = el("tr");
      line.trim().replace(/^\||\|$/g, "").split("|").forEach(cell => { const td = el("td"); inline(td, cell.trim()); tr.append(td); });
      table.append(tr);
      list = null;
      continue;
    }
    table = null;
    const h = line.match(/^(#{1,4})\s+(.*)$/);
    const li = line.match(/^\s*(?:[-*]|\d+\.)\s+(.*)$/);
    if (h) { const node = el(h[1].length <= 2 ? "h3" : "h4"); inline(node, h[2]); root.append(node); list = null; }
    else if (li) {
      if (!list) { list = el("ul"); root.append(list); }
      const item = el("li"); inline(item, li[1]); list.append(item);
    } else if (line.trim()) { const p = el("p"); inline(p, line); root.append(p); list = null; }
    else list = null;
  }
  return root;
}

const REPORT_BADGE = { ok: ["st-ready", "Ready"], partial: ["st-warn", "Partial"], failed: ["st-fail", "No AI sections"] };

function reportView(s) {
  const v = el("div", "view rep");
  v.id = "view";
  const card = el("div", "rcard");
  const head = el("div", "rcard-h");
  head.append(el("h3", null, `Threat report · ${s.src_ip ?? ""}`));
  card.append(head);
  const info = s.report_info && typeof s.report_info === "object" ? s.report_info : {};
  const dropped = Array.isArray(info.problems) ? info.problems.length : 0;
  if (REPORT_BADGE[s.report_status] && s.report) {
    const [cls, label] = REPORT_BADGE[s.report_status];
    const badge = el("span", `st ${cls}`, label);
    if (s.report_status === "partial") badge.title = info.engine === "bedrock"
      ? `${plural(dropped, "problem")} flagged by the checks: ` + (Array.isArray(info.problems) ? info.problems : []).map(String).join("; ").slice(0, 600)
      : `${plural(dropped, "item")} removed by the checks`;
    head.append(badge);
    // Fixed text (not part of the report): which parts a model wrote.
    card.append(el("p", "rnote", s.report_status === "failed"
      ? "The report model gave no usable answer, so only the sections written by code are shown."
      : info.engine === "bedrock"
        ? "This whole report was written by Claude on Amazon Bedrock from the full session record. "
          + "Code only defanged the indicators and flagged problems; it did not check the content."
        : "The summary, attack phases, techniques, assessment, notes and detections are written by a local "
          + "language model and checked by code. Everything else comes from the stored session."));
    card.append(renderMarkdown(s.report));
  } else if (isLive(s)) {
    const p = el("p", "m"); p.append(icon("doc"), "Written when the session ends."); card.append(p);
  } else if (s.report_status) {
    head.append(el("span", "st st-fail", "Failed"));
    card.append(el("p", "m", "The report could not be written (see the backend log). Commands and evidence are unaffected."));
  } else {
    const p = el("p", "m");
    p.append(el("span", "spin"), `Writing the report from ${plural(s.commands.length, "command")} `
      + "(it waits for the insight model, then the report model; this can take a few minutes)…");
    card.append(p);
  }
  v.append(card);
  return v;
}

// ---- evidence rail ----------------------------------------------------------------

function jumpButton(seq) {
  const b = el("button", "jump", `#${seq}`);
  b.type = "button";
  b.title = `Open command #${seq}`;
  b.addEventListener("click", () => jumpTo(seq));
  return b;
}

function railSection(title, count) {
  const sec = el("section", "rsec");
  const h = el("div", "rsec-h");
  h.append(el("h2", null, title));
  if (count !== undefined) h.append(el("span", null, count));
  sec.append(h);
  return sec;
}

function tacticsSection(s) {
  const { tactics, analyzed } = summary(s);
  const sec = railSection("Tactics reached", `${tactics.length} of ${TACTICS.length}`);
  sec.id = "rail-tactics";
  if (!analyzed) {
    sec.append(el("p", "rnote", "Fills in as the model analyzes commands, in the order the attacker reached each tactic."));
    return sec;
  }
  const ol = el("ol", "tacs");
  tactics.forEach((t, i) => {
    const li = el("li", "tac");
    const name = el("span", "tac-n", STAGE_LABEL[t.stage]);
    name.append(el("span", "tac-id", t.tactic_id ?? ""));
    li.append(el("span", "tac-o", String(i + 1)), name, jumpButton(t.first_seq));
    ol.append(li);
  });
  sec.append(ol);
  const seen = new Set(tactics.map(t => t.stage));
  const rest = TACTICS.filter(t => !seen.has(t[0]));
  if (rest.length) {
    const d = el("details", "notobs");
    const sm = el("summary");
    sm.append(icon("chev"), `Not observed (${rest.length})`);
    d.append(sm, el("p", null, rest.map(t => t[1]).join(", ")));
    sec.append(d);
  }
  return sec;
}

function iocSection(s) {
  const { iocs } = summary(s);
  const sec = railSection("Indicators", String(iocs.length));
  sec.id = "rail-iocs";
  sec.append(el("p", "rnote", "Seen in the attacker's text, not verified. Shown defanged."));
  if (!iocs.length) { sec.append(el("span", "none", "None found")); return sec; }
  const ul = el("ul", "ilist");
  iocs.forEach(i => {
    const li = el("li");
    const meta = el("div", "imeta");
    meta.append(i.source === "base64" ? "decoded from base64 in" : "first in", jumpButton(i.first_seq));
    li.append(iocChip(i), meta);
    ul.append(li);
  });
  sec.append(ul);
  return sec;
}

function loginSection(s) {
  const sec = railSection("Login attempts", String(s.auth_attempts.length));
  const t = el("table", "ltab");
  const hr = el("tr");
  ["Time", "User", "Password", "Result"].forEach(h => hr.append(el("th", null, h)));
  t.append(hr);
  s.auth_attempts.forEach(a => {
    const ok = /accept/i.test(String(a.result));
    const tr = el("tr");
    tr.append(el("td", null, clock(a.timestamp)), el("td", "mono", a.username), el("td", "mono", a.password),
              el("td", ok ? "res-ok" : "res-no", ok ? "accepted" : String(a.result ?? "").toLowerCase()));
    t.append(tr);
  });
  sec.append(t);
  return sec;
}

function filesSection(s) {
  const sec = railSection("File transfers", String(s.file_transfers.length));
  sec.append(el("p", "rnote", "Uploads are stored by hash and never executed."));
  const ul = el("ul", "flist");
  s.file_transfers.forEach(f => {
    const li = el("li", "frow");
    const top = el("div", "frow-top");
    top.append(el("b", null, f.action), el("span", null, clock(f.timestamp)));
    li.append(top, el("div", "fpath", f.path), el("div", "fdet", f.details));
    ul.append(li);
  });
  sec.append(ul);
  return sec;
}

function renderRail() {
  const s = state.selected;
  const rail = document.getElementById("rail");
  const parts = [tacticsSection(s), iocSection(s), loginSection(s)];
  if (s.file_transfers.length) parts.push(filesSection(s));
  rail.replaceChildren(...parts);
  rail.hidden = false;
}

// ---- selection and rendering ----------------------------------------------------------

function renderDetail(keepOpen = true) {
  const s = state.selected;
  const main = document.getElementById("detail");
  const opened = keepOpen ? [...main.querySelectorAll("details.crow[open]")].map(d => d.dataset.seq) : [];
  const oldView = document.getElementById("view");
  const scroll = oldView ? oldView.scrollTop : 0;
  const view = state.view === "report" ? reportView(s) : commandsView(s);
  main.replaceChildren(detailsHead(s), viewTabs(s), view);
  opened.forEach(seq => { const d = document.getElementById(`cmd-${seq}`); if (d) d.open = true; });
  view.scrollTop = scroll;
  renderRail();
  document.body.classList.remove("is-empty");
}

async function select(id) {
  const changed = id !== state.selectedId;
  state.selectedId = id;
  if (changed) state.view = "commands";
  history.replaceState(null, "", `#${encodeURIComponent(id)}`);
  document.querySelectorAll("#session-list .srow").forEach(b => b.classList.toggle("is-sel", b.dataset.id === id));
  try {
    const s = await getJSON(`/api/sessions/${encodeURIComponent(id)}`);
    if (state.selectedId !== id) return;
    state.selected = s;
    renderDetail(!changed);
    if (changed && isLive(s)) { const v = document.getElementById("view"); v.scrollTop = v.scrollHeight; }
    if (changed && window.innerWidth <= 760) document.getElementById("detail").scrollIntoView({ behavior: "smooth" });
  } catch (e) {
    console.error(e);
  }
}

function jumpTo(seq) {
  if (state.view !== "commands") { state.view = "commands"; renderDetail(); }
  const d = document.getElementById(`cmd-${seq}`);
  if (!d) return;
  d.open = true;
  d.scrollIntoView({ block: "center", behavior: "smooth" });
  d.classList.remove("is-new"); void d.offsetWidth; d.classList.add("is-new");
}

// ---- live feed ---------------------------------------------------------------------

function refreshSummary() {
  const s = state.selected;
  const det = document.getElementById("det");
  if (det) det.replaceWith(detailsHead(s));
  const cov = document.getElementById("cov");
  if (cov) cov.replaceWith(coverage(s));
  renderRail();
}

function onCommand(ev) {
  const s = state.selected;
  if (s.commands.some(c => c.seq === ev.seq)) return;
  const c = { seq: ev.seq, timestamp: ev.timestamp, command: ev.command, response: ev.response,
              typed_password: ev.typed_password, insight: null };
  s.commands.push(c);
  const list = document.getElementById("timeline");
  if (state.view !== "commands" || !list) { renderDetail(); return; }
  const view = document.getElementById("view");
  const atBottom = view.scrollHeight - view.scrollTop - view.clientHeight < 60;
  const row = commandRow(c);
  row.classList.add("is-new");
  list.append(row);
  const tabs = document.querySelector(".tl-h");
  if (tabs) tabs.replaceWith(viewTabs(s));
  refreshSummary();
  if (atBottom) view.scrollTop = view.scrollHeight;
}

function onInsight(ev) {
  const s = state.selected;
  const c = s.commands.find(x => x.seq === ev.seq);
  if (!c) return;                       // the command itself arrives with the reload
  c.insight = ev.insight;
  if (ev.summary) s.insight_summary = ev.summary;
  const old = document.getElementById(`cmd-${ev.seq}`);
  if (old) { const row = commandRow(c); row.open = old.open; old.replaceWith(row); }
  refreshSummary();
}

// Live update of one library row (command count, peak-danger stripe) without a reload.
function updateLibraryRow(sid, change) {
  const row = state.library.find(r => r.session_id === sid);
  if (!row) return;
  change(row);
  const b = document.querySelector(`#session-list .srow[data-id="${CSS.escape(sid)}"]`);
  if (b) b.parentElement.replaceWith(libraryRow(row));
  updateTotals();
}

function onEvent(ev) {
  if (ev.type === "command") {
    updateLibraryRow(ev.session_id, row => { row.command_count = (row.command_count ?? 0) + 1; });
  } else if (ev.type === "insight") {
    if (ev.summary) updateLibraryRow(ev.session_id, row => { row.max_danger = ev.summary.max_danger ?? null; });
  } else {
    scheduleLibraryReload();
  }
  if (!state.selected || ev.session_id !== state.selectedId) return;
  if (ev.type === "command") onCommand(ev);
  else if (ev.type === "insight") onInsight(ev);
  else select(state.selectedId);       // session_end, report, file transfer, login: reload it whole
}

function connectFeed() {
  const src = new EventSource("/api/stream");
  src.onopen = () => {
    setFeed(true, "on");
    scheduleLibraryReload();             // catch up on anything missed while away
    if (state.selectedId) select(state.selectedId);
  };
  src.onerror = () => setFeed(false, "reconnecting");
  src.onmessage = msg => {
    try { onEvent(JSON.parse(msg.data)); } catch (e) { console.error(e); }
  };
}

// ---- start --------------------------------------------------------------------------

function applyTheme(t) {
  document.documentElement.className = t === "light" ? "theme-light" : "theme-dark";
}

document.addEventListener("DOMContentLoaded", () => {
  applyTheme(localStorage.getItem("aegis-theme"));
  document.getElementById("theme").addEventListener("click", () => {
    const next = document.documentElement.classList.contains("theme-light") ? "dark" : "light";
    localStorage.setItem("aegis-theme", next);
    applyTheme(next);
  });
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

/* The Diagram tab on the Map page (tasks 334 to 339): the network as cards in columns, drawn from what the
 * monitor knows (GET /api/diagram). Lines are as thick as the link is fast, switches show their ports, Proxmox
 * hosts hold their guests, access points gather their Wi-Fi devices, cards take their network's colour.
 *
 * Everything is built as SVG elements (no HTML strings), so names from the network are only ever text, and the
 * same drawing exports as SVG or PNG. Colours are fixed here rather than taken from the theme: the diagram is
 * one dark drawing in every look, and an exported file needs them written in. */

const DG_TAB_STORE = "monitor.map.tab";
const DG_LIVE_STORE = "monitor.diagram.live";
const DG_SHOW_STORE = "monitor.diagram.show";
const DG_STALE_S = 1800;
const DG_NS = "http://www.w3.org/2000/svg";
const DG_FONT = "system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif";
const DG_C = { bg: "#0b0f17", panel: "#111827", card: "#151c2b", card2: "#1d2638", line: "#2a3448", text: "#e6ebf5",
  dim: "#8a96ad", faint: "#5d6880", up: "#34d399", warn: "#fbbf24", down: "#f87171", object: "#64748b" };
const DG_SPEED = {
  "10G": { c: "#f5b942", w: 6, label: "10 Gbit/s" },
  "5G": { c: "#c084fc", w: 5, label: "5 Gbit/s" },
  "2.5G": { c: "#38bdf8", w: 4, label: "2.5 Gbit/s" },
  "1G": { c: "#3b82f6", w: 3, label: "1 Gbit/s" },
  "100M": { c: "#94a3b8", w: 2, label: "100 Mbit/s" },
  "10M": { c: "#64748b", w: 1.5, label: "10 Mbit/s" },
  unknown: { c: "#475569", w: 2, label: "Speed not known" },
  wifi: { c: "#4ade80", w: 2, dash: "6 6", label: "Wi-Fi" },
  internet: { c: "#f97316", w: 3, dash: "1 7", label: "Internet" },
};
const DG_NET_COLORS = ["#22c55e", "#3b82f6", "#f59e0b", "#a855f7", "#ec4899", "#14b8a6", "#ef4444", "#84cc16"];
const DG_W = 250, DG_GAP_X = 30, DG_GAP_Y = 70, DG_STACK_AT = 4, DG_STACK_ROWS = 5, DG_TRUNK = 30, DG_COL_GAP = 26;
const DG_PORTS_PER_ROW = 16, DG_PORT_W = 20, DG_PORT_GAP = 3;
const DG_REFRESH_MS = 30000;

const dg = { data: null, model: null, live: true, priv: false, zoom: 1, drag: null, timer: null, fitted: false, showMon: true, showSeen: false };

function dgTab() { return storeGet(DG_TAB_STORE) === "diagram" ? "diagram" : "map"; }

/** The map route: the tab last chosen. */
function loadMapTab() {
  dgShowTab(dgTab());
}

function dgShowTab(tab) {
  storeSet(DG_TAB_STORE, tab);
  const diagram = tab === "diagram";
  document.querySelectorAll("#map-tabs button").forEach(b => {
    const on = b.dataset.tab === tab;
    b.classList.toggle("active", on);
    b.setAttribute("aria-selected", String(on));
  });
  document.getElementById("map-toolbar").classList.toggle("hidden", diagram);
  document.getElementById("map-live").classList.toggle("hidden", diagram);
  document.getElementById("diagram-toolbar").classList.toggle("hidden", !diagram);
  document.getElementById("diagram-view").classList.toggle("hidden", !diagram);
  if (diagram) loadDiagram();
  else loadMap();
}

function initDiagram() {
  document.querySelectorAll("#map-tabs button").forEach(b => b.addEventListener("click", () => dgShowTab(b.dataset.tab)));
  dg.live = storeGet(DG_LIVE_STORE) !== "0";
  const liveBtn = document.getElementById("diagram-live");
  const syncLive = () => { liveBtn.classList.toggle("btn-primary", dg.live); liveBtn.setAttribute("aria-pressed", String(dg.live)); };
  syncLive();
  liveBtn.addEventListener("click", () => { dg.live = !dg.live; storeSet(DG_LIVE_STORE, dg.live ? "1" : "0"); syncLive(); dgDraw(); });
  const privBtn = document.getElementById("diagram-private");
  privBtn.addEventListener("click", () => {
    dg.priv = !dg.priv;
    privBtn.classList.toggle("btn-primary", dg.priv);
    privBtn.setAttribute("aria-pressed", String(dg.priv));
    dgDraw();
  });
  // Monitored and Not monitored: either or both (task 342). One is always on.
  dg.showMon = storeGet(DG_SHOW_STORE) !== "seen";
  dg.showSeen = ["seen", "both"].includes(storeGet(DG_SHOW_STORE));
  const monBtn = document.getElementById("diagram-show-mon"), seenBtn = document.getElementById("diagram-show-seen");
  const syncShow = () => {
    for (const [b, on] of [[monBtn, dg.showMon], [seenBtn, dg.showSeen]]) { b.classList.toggle("btn-primary", on); b.setAttribute("aria-pressed", String(on)); }
    storeSet(DG_SHOW_STORE, dg.showMon && dg.showSeen ? "both" : dg.showSeen ? "seen" : "monitored");
  };
  syncShow();
  monBtn.addEventListener("click", () => { dg.showMon = !dg.showMon; if (!dg.showMon) dg.showSeen = true; syncShow(); dgDraw(); });
  seenBtn.addEventListener("click", () => { dg.showSeen = !dg.showSeen; if (!dg.showSeen) dg.showMon = true; syncShow(); dgDraw(); });
  document.getElementById("diagram-arrange").addEventListener("click", dgArrange);
  document.getElementById("diagram-zoom-in").addEventListener("click", () => dgZoom(dg.zoom * 1.2));
  document.getElementById("diagram-zoom-out").addEventListener("click", () => dgZoom(dg.zoom / 1.2));
  document.getElementById("diagram-fit").addEventListener("click", dgFit);
  document.getElementById("diagram-hidden-btn").addEventListener("click", ev => {
    ev.stopPropagation();
    document.getElementById("diagram-export-menu").classList.add("hidden");
    document.getElementById("diagram-hidden-menu").classList.toggle("hidden");
  });
  document.getElementById("diagram-export-btn").addEventListener("click", ev => {
    ev.stopPropagation();
    document.getElementById("diagram-hidden-menu").classList.add("hidden");
    document.getElementById("diagram-export-menu").classList.toggle("hidden");
  });
  document.querySelectorAll("#diagram-export-menu [data-format]").forEach(b => b.addEventListener("click", () => {
    document.getElementById("diagram-export-menu").classList.add("hidden");
    dgExport(b.dataset.format, document.getElementById("diagram-export-private").checked);
  }));
  for (const id of ["diagram-hidden-menu", "diagram-export-menu"]) {
    document.getElementById(id).addEventListener("click", ev => ev.stopPropagation());
  }
  document.addEventListener("click", () => {
    document.getElementById("diagram-hidden-menu").classList.add("hidden");
    document.getElementById("diagram-export-menu").classList.add("hidden");
  });
  const svg = document.getElementById("diagram-svg");
  svg.addEventListener("pointerdown", dgPointerDown);
  svg.addEventListener("pointermove", dgPointerMove);
  svg.addEventListener("pointerup", dgPointerUp);
  svg.addEventListener("pointercancel", () => { dg.drag = null; svg.classList.remove("panning"); });
  document.getElementById("diagram-stage").addEventListener("wheel", dgWheel, { passive: false });
  setInterval(() => {
    const hash = window.location.hash || "";
    if (hash === "#/map" && dgTab() === "diagram" && !dg.drag && !document.hidden) loadDiagram(true);
  }, DG_REFRESH_MS);
}

async function loadDiagram(quiet) {
  try {
    dg.data = await api("/api/diagram");
  } catch (err) {
    if (!quiet) showToast(`Could not load the diagram: ${err.message}`, "error");
    return;
  }
  dgDraw();
  if (!dg.fitted) { dg.fitted = true; dgFit(); }
}

// --- The model: which cards there are, what is in them, and the tree they hang in -----------------------

function dgLinkOf(data) {
  const by = {};
  for (const l of data.links) if (!l.hidden) by[[l.a, l.b].sort().join("|")] = l;
  return (a, b) => by[[a, b].sort().join("|")] || null;
}

/** Cards, their tree and their contents from the diagram data. Hidden devices leave with everything below them. */
function dgBuild(data) {
  const nodes = Object.fromEntries(data.nodes.map(n => [n.key, n]));
  const link = dgLinkOf(data);
  const kids = {};
  for (const [child, up] of Object.entries(data.parent || {})) {
    if (up && nodes[child] && nodes[up]) (kids[up] = kids[up] || []).push(child);
  }
  const hidden = new Set(data.hidden || []);
  const gone = new Set(["monitor"]);
  const hideBelow = k => { gone.add(k); (kids[k] || []).forEach(hideBelow); };
  hidden.forEach(k => { if (nodes[k]) hideBelow(k); });
  const cards = {}, children = {}, inside = {}, wifiOf = {};
  const netIndex = Object.fromEntries((data.networks || []).map((n, i) => [n.id, i]));
  const isLeaf = k => !(kids[k] || []).some(c => !gone.has(c));
  // A VM, container or service hangs inside its host's card; a Wi-Fi device with nothing below it goes into its
  // access point's Wi-Fi card.
  const placeIn = (k, host) => {
    (inside[host] = inside[host] || []).push(k);
    (kids[k] || []).filter(c => !gone.has(c)).forEach(c => placeIn(c, host));
  };
  const visit = (k, cardParent) => {
    const n = nodes[k];
    cards[k] = dgCard(n, netIndex);
    if (cardParent) (children[cardParent] = children[cardParent] || []).push(k);
    for (const c of (kids[k] || []).slice().sort((a, b) => dgPortOrder(link(k, a), k) - dgPortOrder(link(k, b), k))) {
      if (gone.has(c)) continue;
      const l = link(k, c);
      if (l && (l.kind === "virtual" || l.kind === "service")) placeIn(c, k);
      else if (l && l.kind === "wifi" && isLeaf(c)) (wifiOf[k] = wifiOf[k] || []).push(c);
      else visit(c, k);
    }
    if (wifiOf[k] || (n.wifi && n.wifi.count)) {
      const wk = `wifi:${k}`;
      cards[wk] = dgWifiCard(n, (wifiOf[k] || []).map(c => nodes[c]));
      (children[k] = children[k] || []).unshift(wk);
    }
  };
  let top = null;
  if (data.root && nodes[data.root] && !gone.has(data.root)) {
    top = "internet";
    cards.internet = dgInternetCard(data.internet);
    visit(data.root, "internet");
  }
  const loose = [];
  for (const n of data.nodes) {
    if (cards[n.key] || gone.has(n.key) || Object.values(inside).some(list => list.includes(n.key))) continue;
    if (data.parent && data.parent[n.key] && nodes[data.parent[n.key]] && !gone.has(data.parent[n.key])) continue;
    loose.push(n.key);
    visit(n.key, null);
  }
  for (const [host, list] of Object.entries(inside)) {
    if (cards[host]) cards[host].inside = list.map(k => nodes[k]);
  }
  for (const c of Object.values(cards)) dgSize(c);
  return { cards, children, top, loose, nodes, link, hidden: (data.hidden || []).filter(k => nodes[k]) };
}

function dgPortOrder(l, from) {
  const port = l ? (l.a === from ? l.a_port : l.b_port) : null;
  const n = parseInt(String(port || "").replace(/\D+/g, ""), 10);
  return Number.isFinite(n) ? n : 9999;
}

function dgState(n) {
  if (!n) return "object";
  return nodeState(n);
}

function dgCard(n, netIndex) {
  if (n.kind === "seen") return dgSeenCard(n, netIndex);
  const f = n.facts || {};
  const tiles = [];
  if (isNum(f.cpu)) tiles.push({ label: "CPU", value: `${Math.round(f.cpu)}%`, pct: f.cpu });
  if (isNum(f.mem)) tiles.push({ label: "Memory", value: `${Math.round(f.mem)}%`, pct: f.mem });
  if (isNum(f.disk)) tiles.push({ label: "Disk", value: `${Math.round(f.disk)}%`, pct: f.disk });
  if (isNum(f.temp) && tiles.length < 3) tiles.push({ label: "Temp", value: `${Math.round(f.temp)} °C`, pct: Math.min(100, f.temp) });
  const facts = [];
  if (n.problems) facts.push({ text: n.problems === 1 ? "1 problem" : `${n.problems} problems`, color: DG_C.warn });
  if (isNum(f.avail)) facts.push({ text: `${f.avail >= 99.95 ? 100 : f.avail.toFixed(1)}% up today` });
  if (isNum(f.uptime) && f.uptime > 0) facts.push({ text: `Running ${dgDuration(f.uptime)}` });
  if (isNum(f.clients)) facts.push({ text: `${f.clients} on Wi-Fi` });
  if (isNum(f.ch2) || isNum(f.ch5)) facts.push({ text: `Channel ${[f.ch2, f.ch5].filter(isNum).join(" / ")}` });
  if (isNum(f.queries)) facts.push({ text: `${Math.round(f.queries).toLocaleString()} DNS queries` });
  if (isNum(f.blocked_pct)) facts.push({ text: `${f.blocked_pct.toFixed(1)}% blocked` });
  if (f.blocking === false) facts.push({ text: "Blocking paused", color: DG_C.warn });
  if (isNum(f.dns_ms)) facts.push({ text: `DNS answers in ${Math.round(f.dns_ms)} ms` });
  if (isNum(f.http)) facts.push({ text: `HTTP ${f.http}`, color: f.http >= 400 ? DG_C.down : null });
  if (isNum(f.tcp_ms)) facts.push({ text: `Answers in ${Math.round(f.tcp_ms)} ms` });
  if (isNum(f.tls_days)) facts.push({ text: `Certificate: ${f.tls_days} days left`, color: f.tls_days < 14 ? DG_C.warn : null });
  return {
    key: n.key, node: n, kind: n.kind, title: n.label || "", role: MAP_KIND_LABEL[n.kind] || "",
    sub: [n.model, n.ip].filter(Boolean), state: dgState(n),
    color: n.network && netIndex[n.network] !== undefined ? DG_NET_COLORS[netIndex[n.network] % DG_NET_COLORS.length] : DG_C.line,
    tiles: tiles.slice(0, 3), facts, ports: n.ports || null, guests: n.guests || null, inside: [], w: DG_W,
  };
}

/** A device the monitor does not watch, seen in a switch's address table or UniFi: only what that tells. Several
 * on one port (a small switch behind it) share a card, each as a chip. A dashed outline, no status dot. */
function dgSeenCard(n, netIndex) {
  const s = n.seen || {};
  const ago = s.last ? Math.max(0, Date.now() / 1000 - s.last) : null;
  const facts = [{ text: s.members && s.members.length ? `On ${/^port/i.test(s.port) ? s.port : `port ${s.port}`}, not monitored` : "Not monitored" }];
  if (ago !== null) facts.push({ text: ago < 300 ? "Seen just now" : `Seen ${dgDuration(ago)} ago`, color: ago > DG_STALE_S ? DG_C.warn : null });
  return {
    key: n.key, node: n, kind: "seen", title: n.label || "", role: s.members && s.members.length || !s.port ? "" : /^port/i.test(s.port) ? s.port : `port ${s.port}`,
    sub: [s.vendor, n.ip, s.mac].filter(Boolean), state: null, seen: true, stale: ago !== null && ago > DG_STALE_S,
    color: n.network && netIndex[n.network] !== undefined ? DG_NET_COLORS[netIndex[n.network] % DG_NET_COLORS.length] : DG_C.line,
    tiles: [], facts, ports: null, guests: null, inside: [], members: s.members || [], w: (s.members || []).length > 2 ? 300 : DG_W,
  };
}

function dgWifiCard(ap, devices) {
  const known = new Set(devices.map(d => (d.label || "").toLowerCase()));
  const others = ((ap.wifi && ap.wifi.clients) || []).filter(c => !known.has(String(c.name || "").toLowerCase()));
  const total = Math.max(devices.length, (ap.wifi && ap.wifi.count) || 0);
  return { key: `wifi:${ap.key}`, kind: "wifi", title: "Wi-Fi devices", role: String(total), sub: [ap.wifi && ap.wifi.weak ? `${ap.wifi.weak} with a weak signal` : "On this access point"],
    state: null, color: DG_C.line, tiles: [], facts: [], ports: null, guests: null, inside: devices, wifiOthers: others, wifiTotal: total, w: 300 };
}

function dgInternetCard(net) {
  const sub = [], facts = [];
  if (net && (net.plan_down || net.plan_up)) sub.push(`Your plan: ${net.plan_down || "?"} / ${net.plan_up || "?"} Mbit/s`);
  else if (net && net.links && net.links.length) sub.push(`Through ${net.links.join(", ")}`);
  else sub.push("Through the gateway");
  if (net && (isNum(net.down) || isNum(net.up))) {
    const pct = (v, plan) => isNum(v) && plan ? ` (${Math.round(v / (plan * 1e6) * 100)}%)` : "";
    facts.push({ text: `↓ ${dgRate(net.down)}${pct(net.down, net.plan_down)}`, live: true });
    facts.push({ text: `↑ ${dgRate(net.up)}${pct(net.up, net.plan_up)}`, live: true });
  }
  return { key: "internet", kind: "internet", title: "Internet", role: "", sub, state: null, color: "#f97316", tiles: [], facts,
    ports: null, guests: null, inside: [], w: 270 };
}

function dgRate(bps) {
  if (!isNum(bps)) return "-";
  return bps >= 1e9 ? `${(bps / 1e9).toFixed(1)} Gbit/s` : bps >= 1e6 ? `${(bps / 1e6).toFixed(bps >= 1e7 ? 0 : 1)} Mbit/s`
    : bps >= 1e3 ? `${Math.round(bps / 1e3)} kbit/s` : `${Math.round(bps)} bit/s`;
}

function dgDuration(s) {
  if (s >= 2 * 86400) return `${Math.floor(s / 86400)} days`;
  if (s >= 7200) return `${Math.floor(s / 3600)} hours`;
  return `${Math.max(1, Math.floor(s / 60))} min`;
}

// --- Measuring text, sizing cards ----------------------------------------------------------------------

let dgCanvas = null;
function dgTextW(text, size = 12, weight = 400) {
  dgCanvas = dgCanvas || document.createElement("canvas");
  const ctx = dgCanvas.getContext("2d");
  ctx.font = `${weight} ${size}px ${DG_FONT}`;
  return ctx.measureText(String(text)).width;
}

function dgFit1(text, max, size = 12, weight = 400) {
  text = String(text);
  if (dgTextW(text, size, weight) <= max) return text;
  while (text.length > 1 && dgTextW(`${text}…`, size, weight) > max) text = text.slice(0, -1);
  return `${text}…`;
}

/** Lays out chips in rows inside width w: [{x, y, w, chip}], and the height used. */
function dgFlow(chips, w) {
  const out = [];
  let x = 0, y = 0;
  for (const chip of chips) {
    const cw = Math.min(w, dgTextW(chip.text, 11.5, chip.bold ? 600 : 400) + (chip.dot ? 22 : 14));
    if (x > 0 && x + cw > w) { x = 0; y += 24; }
    out.push({ x, y, w: cw, chip });
    x += cw + 5;
  }
  return { items: out, h: chips.length ? y + 20 : 0 };
}

function dgChips(c, priv) {
  const chips = [];
  for (const g of c.guests || []) {
    const n = g.key && dg.model ? dg.model.nodes[g.key] : null;
    const name = priv ? "" : ` ${g.name}`;
    chips.push({ text: `${g.type} ${g.vmid}${name}`, dot: n ? DG_C[dgState(n)] : g.running ? DG_C.up : DG_C.faint, key: g.key || null });
  }
  const guestKeys = new Set((c.guests || []).map(g => g.key).filter(Boolean));
  c.inside.forEach((n, i) => {
    if (guestKeys.has(n.key)) return;
    chips.push({ text: priv ? `${MAP_KIND_LABEL[n.kind] || "Device"} ${i + 1}` : n.label, dot: DG_C[dgState(n)], key: n.key });
  });
  (c.members || []).forEach((m, i) => chips.push({ text: priv ? `Device ${i + 1}` : m.name, dot: DG_C.faint }));
  if (c.kind === "wifi") {
    const room = Math.max(0, 8 - chips.length);
    if (!priv) (c.wifiOthers || []).slice(0, room).forEach(o => chips.push({ text: o.name, dot: isNum(o.signal) && o.signal < -75 ? DG_C.warn : "#4ade80" }));
    const shown = priv ? c.inside.length : Math.min(c.inside.length + Math.min(room, (c.wifiOthers || []).length), c.wifiTotal);
    if (c.wifiTotal > shown) chips.push({ text: `+ ${c.wifiTotal - shown} more`, bold: true });
  }
  return chips;
}

function dgSize(c) {
  if (c.ports && c.ports.length) {
    const cols = Math.min(c.ports.length, DG_PORTS_PER_ROW);
    c.w = Math.max(c.w, 28 + cols * (DG_PORT_W + DG_PORT_GAP));
  }
  if ((c.guests && c.guests.length) || c.inside.length > 2) c.w = Math.max(c.w, 320);
}

/** The card's sections and its height, given private mode (names change width). */
function dgLayoutCard(c, priv) {
  const inner = c.w - 24;
  let y = 54;
  const parts = {};
  if (c.kind === "internet") y = 50;
  const facts = (c.linkFact ? [c.linkFact] : []).concat(c.facts);
  if (facts.length) {
    parts.facts = { y, ...dgFlow(facts.map(f => ({ text: f.text, color: f.color, live: f.live, fact: true })), inner) };
    y += parts.facts.h + 8;
  }
  if (c.tiles.length) { parts.tiles = { y }; y += 46; }
  if (c.ports && c.ports.length) {
    parts.ports = { y, rows: Math.ceil(c.ports.length / DG_PORTS_PER_ROW) };
    y += parts.ports.rows * (DG_PORT_W + 16) + 2;
  }
  const chips = dgChips(c, priv);
  if (chips.length) { parts.chips = { y, ...dgFlow(chips, inner) }; y += parts.chips.h + 8; }
  c.parts = parts;
  c.h = Math.max(c.kind === "internet" ? 70 : 62, y + 4);
}

// --- Layout: a tree in columns, many plain devices stacked under their switch ---------------------------

function dgArrangeAll(model) {
  const { cards, children } = model;
  const pos = {}, stacked = {}, depth = {}, info = {};
  const kidsOf = k => (children[k] || []).filter(c => cards[c]);
  const isLeaf = k => !kidsOf(k).length;
  const setDepth = (k, d) => { depth[k] = d; kidsOf(k).forEach(c => setDepth(c, d + 1)); };
  const roots = [model.top, ...model.loose].filter(Boolean);
  roots.forEach(r => setDepth(r, 0));
  const levelH = [];
  for (const [k, d] of Object.entries(depth)) levelH[d] = Math.max(levelH[d] || 0, cards[k].h);
  const levelTop = [0];
  for (let d = 1; d <= levelH.length; d++) levelTop[d] = levelTop[d - 1] + (levelH[d - 1] || 0) + DG_GAP_Y;
  const measure = k => {
    const kids = kidsOf(k);
    const leaves = kids.filter(isLeaf);
    const items = [];
    // In port order (dgBuild sorted them), so the lines leave their ports without crossing. Many plain devices
    // stack in columns, the stack standing where its first device would.
    const stack = leaves.length >= DG_STACK_AT;
    for (const c of kids) {
      if (!stack || !isLeaf(c)) { items.push({ key: c, w: measure(c) }); continue; }
      if (items.some(it => it.stack)) continue;
      const cols = [];
      for (let i = 0; i < leaves.length; i += DG_STACK_ROWS) cols.push(leaves.slice(i, i + DG_STACK_ROWS));
      const colW = Math.max(...leaves.map(l => cards[l].w));
      items.push({ stack: cols, colW, w: cols.length * (colW + DG_TRUNK) + (cols.length - 1) * DG_COL_GAP });
    }
    const total = items.reduce((s, it) => s + it.w, 0) + DG_GAP_X * Math.max(0, items.length - 1);
    info[k] = { items, total };
    return Math.max(cards[k].w, total);
  };
  const width = {};
  const place = (k, left) => {
    const W = width[k] ?? measure(k);
    const c = cards[k];
    pos[k] = [left + (W - c.w) / 2, levelTop[depth[k]]];
    let x = left + (W - info[k].total) / 2;
    for (const it of info[k].items) {
      if (it.key) {
        width[it.key] = it.w;
        place(it.key, x);
      } else {
        it.stack.forEach((col, ci) => {
          let y = levelTop[depth[k] + 1];
          const cx = x + ci * (it.colW + DG_TRUNK + DG_COL_GAP) + DG_TRUNK;
          col.forEach((leaf, ri) => {
            pos[leaf] = [cx, y];
            stacked[leaf] = { col: ci, row: ri, top: levelTop[depth[k] + 1] };
            y += cards[leaf].h + 14;
          });
        });
      }
      x += it.w + DG_GAP_X;
    }
  };
  let left = 0;
  let bottom = 0;
  if (model.top) {
    const W = measure(model.top);
    width[model.top] = W;
    place(model.top, 0);
    left = W + 80;
  }
  for (const k of Object.keys(pos)) bottom = Math.max(bottom, pos[k][1] + cards[k].h);
  // Devices the map could not link to anything: a row below the tree.
  let x = 0, y = bottom + 90, rowH = 0;
  const rowW = Math.max(1200, left - 80);
  for (const r of model.loose) {
    const W = measure(r);
    if (x > 0 && x + W > rowW) { x = 0; y += rowH + 40; rowH = 0; }
    const before = Object.keys(pos).length;
    const shift = y;
    place(r, x);
    for (const k of Object.keys(pos).slice(before)) pos[k] = [pos[k][0], pos[k][1] + shift];
    for (const k of Object.keys(pos).slice(before)) {
      if (stacked[k]) stacked[k].top += shift;
      rowH = Math.max(rowH, pos[k][1] + cards[k].h - y);
    }
    x += W + DG_GAP_X * 2;
  }
  return { pos, stacked, looseTop: model.loose.length ? bottom + 90 : null };
}

// --- Drawing ----------------------------------------------------------------------------------------------

function dgEl(tag, attrs, parent, text) {
  const el = document.createElementNS(DG_NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) if (v !== null && v !== undefined) el.setAttribute(k, String(v));
  if (text !== undefined) el.textContent = String(text);
  if (parent) parent.appendChild(el);
  return el;
}

/** Private details hidden: names become "Switch 2", addresses and Wi-Fi names go. */
function dgPrivateNames(model) {
  const count = {}, names = {};
  for (const c of Object.values(model.cards)) {
    if (!c.node) continue;
    const label = MAP_KIND_LABEL[c.kind] || "Device";
    count[label] = (count[label] || 0) + 1;
    names[c.key] = `${label} ${count[label]}`;
  }
  return names;
}

/** The diagram data with only what Monitored and Not monitored ask for. Without Monitored, the devices that lead to
 * an unmonitored one stay (the switch it is plugged into, the way up to the internet). */
function dgShown(data) {
  const seen = new Set(data.nodes.filter(n => n.kind === "seen").map(n => n.key));
  if (!seen.size) return data;
  let keep;
  if (!dg.showSeen) keep = new Set(data.nodes.filter(n => !seen.has(n.key)).map(n => n.key));
  else if (!dg.showMon) {
    keep = new Set();
    for (const k of seen) {
      for (let at = k, i = 0; at && !keep.has(at) && i < 64; at = (data.parent || {})[at], i++) keep.add(at);
    }
  } else return data;
  const parent = Object.fromEntries(Object.entries(data.parent || {}).filter(([c, p]) => keep.has(c) && keep.has(p)));
  return Object.assign({}, data, { nodes: data.nodes.filter(n => keep.has(n.key)), links: data.links.filter(l => keep.has(l.a) && keep.has(l.b)),
    parent, root: keep.has(data.root) ? data.root : null });
}

function dgDraw() {
  if (!dg.data) return;
  dg.model = dgBuild(dgShown(dg.data));
  const svg = document.getElementById("diagram-svg");
  dgRender(svg, dg.model, { priv: dg.priv, live: dg.live, edit: dgCanEdit() });
  dgZoom(dg.zoom);
  dgHiddenMenu();
  const empty = !Object.keys(dg.model.cards).length;
  document.getElementById("diagram-empty").classList.toggle("hidden", !empty);
}

/** Where a traffic label of width w goes on the line pts: the middle of its longest flat stretch when that is free,
 * otherwise the nearest free spot along the line, clear of the other labels and of every card. Only when the whole
 * line is taken does it step down out of the way. */
function dgPillSpot(pts, w, pills, model, pos) {
  const free = ([x, y]) => !pills.some(p => Math.abs(p[0] - x) < (p[2] + w) / 2 + 4 && Math.abs(p[1] - y) < 24) &&
    !Object.entries(pos).some(([k, p]) => model.cards[k] && x + w / 2 > p[0] - 4 && x - w / 2 < p[0] + model.cards[k].w + 4 &&
      y + 11 > p[1] - 4 && y - 11 < p[1] + model.cards[k].h + 4);
  const flat = pts.length >= 4 && Math.abs(pts[2][0] - pts[1][0]) > 80;
  const want = flat ? [(pts[1][0] + pts[2][0]) / 2, pts[1][1]] : [pts[pts.length - 2][0], (pts[pts.length - 2][1] + pts[pts.length - 1][1]) / 2];
  const spots = [];
  for (let i = 1; i < pts.length; i++) {
    const [a, b] = [pts[i - 1], pts[i]];
    const len = Math.hypot(b[0] - a[0], b[1] - a[1]);
    for (let t = 0; t <= len; t += 12) spots.push([a[0] + (b[0] - a[0]) * t / len, a[1] + (b[1] - a[1]) * t / len]);
  }
  spots.sort((p, q) => Math.hypot(p[0] - want[0], p[1] - want[1]) - Math.hypot(q[0] - want[0], q[1] - want[1]));
  const spot = [want, ...spots].find(free);
  if (spot) return [...spot];
  const mid = [...want];
  while (pills.some(p => Math.abs(p[0] - mid[0]) < (p[2] + w) / 2 && Math.abs(p[1] - mid[1]) < 22)) mid[1] += 22;
  return mid;
}

/** Draws the whole diagram into svg. opts: priv, live, edit (drag and hide buttons), exporting. */
function dgRender(svg, model, opts) {
  while (svg.firstChild) svg.removeChild(svg.firstChild);
  // A device stacked in a column has no room for a label on its line: its traffic goes in its card instead.
  const parentOf = {};
  for (const [up, list] of Object.entries(model.children)) list.forEach(k => { parentOf[k] = up; });
  const hasKids = k => (model.children[k] || []).some(x => model.cards[x]);
  for (const [k, up] of Object.entries(parentOf)) {
    const c = model.cards[k];
    c.linkFact = null;
    const leaves = (model.children[up] || []).filter(x => model.cards[x] && !hasKids(x));
    if (leaves.length < DG_STACK_AT || hasKids(k)) continue;
    const s = dgLinkStyle(model, up, k);
    if (s.rate) { const tr = dgTraffic(s.rate); c.linkFact = { text: tr.text, color: tr.tone, live: true }; }
  }
  for (const c of Object.values(model.cards)) dgLayoutCard(c, opts.priv);
  const auto = dgArrangeAll(model);
  const saved = dg.data.positions || {};
  const pos = {};
  for (const k of Object.keys(model.cards)) pos[k] = saved[k] ? [...saved[k]] : auto.pos[k];
  model.pos = pos;
  model.stacked = auto.stacked;
  const names = opts.priv ? dgPrivateNames(model) : {};
  svg.setAttribute("font-family", DG_FONT);
  const defs = dgEl("defs", {}, svg);
  // On the page the animation comes from style.css (the page allows no inline styles); a saved file carries its own.
  if (opts.exporting) {
    dgEl("style", {}, defs, `.dg-flow{animation:dg-flow 1.4s linear infinite} .dg-flow.up{animation-direction:reverse}
@keyframes dg-flow{to{stroke-dashoffset:-32}} @media (prefers-reduced-motion: reduce){.dg-flow{animation:none}}`);
  }
  const linksG = dgEl("g", { class: "dg-links" }, svg);
  const cardsG = dgEl("g", { class: "dg-cards" }, svg);
  const labelsG = dgEl("g", { class: "dg-labels" }, svg);
  const used = new Set();
  // Links: from each card's parent card, out of its port when the parent shows one.
  const spread = {};
  const pills = [];
  const wires = [];
  for (const [k, up] of Object.entries(parentOf)) {
    if (!pos[k] || !pos[up]) continue;
    const from = dgPortAnchor(model, up, k, pos) || dgBottomAnchor(model, up, k, pos, spread);
    const st = model.stacked[k];
    const movedOut = dg.data.positions && dg.data.positions[k];
    wires.push({ k, up, from, st: st && !movedOut ? st : null, to: [pos[k][0] + model.cards[k].w / 2, pos[k][1]] });
  }
  // Lines that leave one card side by side turn at their own heights, so none runs on top of another and none
  // crosses: going left, the one from further left turns higher; going right, the one from further right.
  const byParent = {};
  for (const w of wires) if (!w.st) (byParent[w.up] = byParent[w.up] || []).push(w);
  for (const list of Object.values(byParent)) {
    const left = list.filter(w => w.to[0] < w.from[0]).sort((a, b) => b.from[0] - a.from[0]);
    const right = list.filter(w => w.to[0] >= w.from[0]).sort((a, b) => a.from[0] - b.from[0]);
    for (const side of [left, right]) {
      side.forEach((w, i) => {
        w.turn = w.to[1] - 20 - i * 7;
        if (w.turn < w.from[1] + 10) w.turn = (w.from[1] + w.to[1]) / 2;
      });
    }
  }
  for (const w of wires) {
    const { k, up, from, st, to } = w;
    const style = dgLinkStyle(model, up, k);
    used.add(style.kind);
    let pts;
    if (st) {
      // Each line into a column has its own lane beside it and its own height above it.
      const x = pos[k][0], y = pos[k][1] + 22;
      const tx = x - 6 - st.row * 4;
      const turn = st.top - 34 - st.row * 6 - st.col * 3;
      pts = [from, [from[0], turn], [tx, turn], [tx, y], [x, y]];
    } else {
      pts = [from, [from[0], w.turn], [to[0], w.turn], to];
    }
    const d = roundedPath(pts.filter((p, i) => i === 0 || p[0] !== pts[i - 1][0] || p[1] !== pts[i - 1][1]), 8);
    const s = DG_SPEED[style.kind];
    dgEl("path", { d, fill: "none", stroke: DG_C.bg, "stroke-width": s.w + 4, "stroke-linejoin": "round" }, linksG);
    dgEl("path", { d, fill: "none", stroke: style.down ? DG_C.down : s.c, "stroke-width": s.w, "stroke-linejoin": "round", "stroke-linecap": "round",
      "stroke-dasharray": style.down ? "4 6" : s.dash || null, "data-link": `${up}|${k}` }, linksG);
    if (style.down) used.add("down");
    if (opts.live && style.rate) {
      const r = style.rate;
      if ((r.down || 0) > 2e4) dgEl("path", { d, class: "dg-flow", fill: "none", stroke: "#ffffff", "stroke-opacity": 0.6, "stroke-width": 2, "stroke-dasharray": "2 14" }, linksG);
      if ((r.up || 0) > 2e4) dgEl("path", { d, class: "dg-flow up", fill: "none", stroke: "#ffffff", "stroke-opacity": 0.3, "stroke-width": 2, "stroke-dasharray": "2 14" }, linksG);
      const tr = dgTraffic(r);
      if (tr.tone) used.add(tr.busy >= 90 ? "full" : "busy");
      if (!model.stacked[k]) {
        const w = dgTextW(tr.text, 11) + 14;
        const mid = dgPillSpot(pts, w, pills, model, pos);
        pills.push([mid[0], mid[1], w]);
        dgPill(labelsG, mid, tr.text, tr.tone);
      }
    }
  }
  for (const [k, c] of Object.entries(model.cards)) if (pos[k]) dgDrawCard(cardsG, c, pos[k], names, opts);
  if (auto.looseTop !== null && model.loose.some(k => !saved[k])) {
    const x = Math.min(...model.loose.map(k => auto.pos[k][0]));
    dgEl("text", { x, y: auto.looseTop - 16, "font-size": 12, fill: DG_C.faint }, labelsG,
      "Not linked to the rest of the network yet: choose Connected to (uplink) under Edit device, or draw a link on the live map");
  }
  dgPanels(svg, model, pos, used, opts);
  // The picture's extent, with room for the panels on the left.
  const xs = [], ys = [];
  for (const [k, p] of Object.entries(pos)) { xs.push(p[0], p[0] + model.cards[k].w); ys.push(p[1], p[1] + model.cards[k].h); }
  const minX = Math.min(...xs, 0) - 300, minY = Math.min(...ys, 0) - 30;
  const maxX = Math.max(...xs, 400) + 40, maxY = Math.max(...ys, minY + (model.panelBottom || 0), 300) + 40;
  model.box = [minX, minY, maxX - minX, maxY - minY];
  svg.setAttribute("viewBox", model.box.join(" "));
  svg.insertBefore(dgEl("rect", { x: minX, y: minY, width: maxX - minX, height: maxY - minY, fill: DG_C.bg, class: "dg-bg" }), defs.nextSibling);
  // The panels sit left of everything: moved once the extent is known.
  const panels = svg.querySelector(".dg-panels");
  if (panels) panels.setAttribute("transform", `translate(${minX + 20} ${minY + 20})`);
}

function dgLinkStyle(model, up, k) {
  const c = model.cards[k];
  if (up === "internet") {
    const net = dg.data.internet;
    // Measured against your plan (Settings, Internet) when it is set, otherwise the internet port's speed.
    return { kind: "internet", rate: net && (isNum(net.down) || isNum(net.up)) ? { down: net.down, up: net.up,
      downCap: net.plan_down || net.speed || null, upCap: net.plan_up || net.speed || null } : null };
  }
  if (c.kind === "wifi") return { kind: "wifi" };
  const l = model.link(up, k);
  const down = c.state === "down";
  if (l && l.kind === "wifi") return { kind: "wifi", down };
  let speed = l && l.rate && isNum(l.rate.speed) ? l.rate.speed : null;
  const port = dgPortOf(model, up, k);
  if (speed === null && port && port.speed) return { kind: port.speed, down, rate: dgLinkRate(l, up) };
  const tier = speed === null ? "unknown" : speed >= 9500 ? "10G" : speed >= 4750 ? "5G" : speed >= 2375 ? "2.5G" : speed >= 950 ? "1G" : speed >= 95 ? "100M" : "10M";
  return { kind: tier, down, rate: dgLinkRate(l, up) };
}

/** A link's traffic from the parent's side: down flows towards the child. */
function dgLinkRate(l, up) {
  if (!l || !l.rate) return null;
  const fromUp = l.rate.at === up;
  return { down: fromUp ? l.rate.out : l.rate.in, up: fromUp ? l.rate.in : l.rate.out,
    downCap: isNum(l.rate.speed) ? l.rate.speed : null, upCap: isNum(l.rate.speed) ? l.rate.speed : null };
}

/** A link's traffic in words, how full it is and the colour that warns when it is nearly full. */
function dgTraffic(r) {
  const busy = dgBusy(r);
  const text = `↓ ${dgRate(r.down)}  ↑ ${dgRate(r.up)}${busy === null ? "" : `  ·  ${busy < 1 && busy > 0 ? "<1" : Math.round(busy)}% full`}`;
  return { text, busy, tone: busy === null ? null : busy >= 90 ? DG_C.down : busy >= 70 ? DG_C.warn : null };
}

/** How full the busier direction is, 0 to 100, or null when the link's capacity is not known. */
function dgBusy(r) {
  const parts = [[r.down, r.downCap], [r.up, r.upCap]].filter(([v, cap]) => isNum(v) && cap);
  return parts.length ? Math.max(...parts.map(([v, cap]) => v / (cap * 1e6) * 100)) : null;
}

function dgPortOf(model, up, k) {
  const parent = model.cards[up];
  const l = model.link(up, k);
  if (!parent || !parent.ports || !l) return null;
  const label = l.a === up ? l.a_port : l.b_port;
  if (!label) return null;
  const i = parent.ports.findIndex(p => p.label === String(label) || String(label).endsWith(` ${p.label}`) || p.label.endsWith(`/${label}`));
  return i < 0 ? null : Object.assign({ index: i }, parent.ports[i]);
}

function dgPortAnchor(model, up, k, pos) {
  const port = dgPortOf(model, up, k);
  const c = model.cards[up];
  if (!port || !c.parts.ports) return null;
  const row = Math.floor(port.index / DG_PORTS_PER_ROW), col = port.index % DG_PORTS_PER_ROW;
  const x = pos[up][0] + 12 + col * (DG_PORT_W + DG_PORT_GAP) + DG_PORT_W / 2;
  return [x, pos[up][1] + c.h];
}

function dgBottomAnchor(model, up, k, pos, spread) {
  const list = (model.children[up] || []).filter(c => !dgPortOf(model, up, c));
  const i = list.indexOf(k);
  spread[k] = true;
  const c = model.cards[up];
  const x = pos[up][0] + c.w * (i + 1) / (list.length + 1);
  return [x, pos[up][1] + c.h];
}

function dgPill(g, at, text, tone) {
  const w = dgTextW(text, 11) + 14;
  dgEl("rect", { x: at[0] - w / 2, y: at[1] - 10, width: w, height: 20, rx: 10, fill: "#0b0f17", "fill-opacity": 0.9, stroke: tone || DG_C.line,
    "stroke-width": tone ? 1.5 : 1, class: tone ? "dg-rate busy" : "dg-rate" }, g);
  dgEl("text", { x: at[0], y: at[1] + 4, "text-anchor": "middle", "font-size": 11, fill: tone || DG_C.text }, g, text);
}

function dgDrawCard(parent, c, p, names, opts) {
  const g = dgEl("g", { class: "dg-card", transform: `translate(${p[0]} ${p[1]})`, "data-card": c.key, opacity: c.stale ? 0.6 : null }, parent);
  const internet = c.kind === "internet";
  // A device the monitor does not watch: a dashed outline, so it never looks like one it checks.
  dgEl("rect", { x: 0, y: 0, width: c.w, height: c.h, rx: internet ? 30 : 10, fill: DG_C.card, stroke: c.state === "down" ? "#7f1d1d" : c.seen ? DG_C.dim : DG_C.line,
    "stroke-dasharray": c.seen ? "5 4" : null }, g);
  if (!internet) dgEl("rect", { x: 0.5, y: 7, width: 4, height: c.h - 14, rx: 2, fill: c.color }, g);
  // Icon, title and role, status dot.
  const icon = dgEl("g", { transform: "translate(14 12)" }, g);
  dgEl("rect", { width: 26, height: 26, rx: 6, fill: DG_C.card2 }, icon);
  const ig = dgEl("g", { transform: "translate(4 4) scale(0.75)", fill: "none", stroke: c.color === DG_C.line ? DG_C.dim : c.color, "stroke-width": 2, "stroke-linecap": "round", "stroke-linejoin": "round" }, icon);
  dgIcon(ig, internet ? "gateway" : c.kind === "wifi" ? "ap" : c.kind);
  const title = names[c.key] || c.title;
  const roleText = c.role && !internet ? ` · ${c.role}` : "";
  const room = c.w - 70 - (opts.edit && !opts.exporting && !internet ? 18 : 0);
  const t = dgFit1(title, room - Math.min(dgTextW(roleText, 12), room / 2), 13, 600);
  const tt = dgEl("text", { x: 48, y: 25, "font-size": 13, "font-weight": 600, fill: DG_C.text }, g, t);
  if (roleText) dgEl("tspan", { fill: DG_C.faint, "font-weight": 400, "font-size": 12 }, tt, dgFit1(roleText, room - dgTextW(t, 13, 600), 12));
  const sub = opts.priv ? c.sub.filter(s => !c.node || (s !== c.node.ip && s !== (c.node.seen || {}).mac)) : c.sub;
  if (sub.length) dgEl("text", { x: 48, y: 42, "font-size": 11.5, fill: DG_C.dim }, g, dgFit1(sub.join(" · "), c.w - 60, 11.5));
  if (c.state) {
    const col = DG_C[c.state] || DG_C.object;
    dgEl("circle", { cx: c.w - 16, cy: 21, r: 8, fill: col, "fill-opacity": 0.18 }, g);
    dgEl("circle", { cx: c.w - 16, cy: 21, r: 4.5, fill: col }, g).appendChild(dgTitle({ up: "Up", warn: "Has a problem", down: "Down", object: "Not monitored" }[c.state] || ""));
  }
  const parts = c.parts;
  if (parts.facts) {
    for (const it of parts.facts.items) {
      if (it.chip.live && !opts.live) continue;
      dgEl("text", { x: 12 + it.x, y: parts.facts.y + it.y + 13, "font-size": 11.5, fill: it.chip.color || DG_C.dim }, g, it.chip.text);
    }
  }
  if (parts.tiles) {
    const tw = (c.w - 24 - (c.tiles.length - 1) * 6) / c.tiles.length;
    c.tiles.forEach((t, i) => {
      const x = 12 + i * (tw + 6), y = parts.tiles.y;
      dgEl("rect", { x, y, width: tw, height: 38, rx: 6, fill: DG_C.card2 }, g);
      dgEl("text", { x: x + 8, y: y + 13, "font-size": 9.5, "letter-spacing": 0.6, fill: DG_C.faint }, g, t.label.toUpperCase());
      dgEl("text", { x: x + 8, y: y + 27, "font-size": 12, fill: DG_C.text }, g, t.value);
      if (opts.live) {
        dgEl("rect", { x: x + 8, y: y + 31, width: tw - 16, height: 3, rx: 1.5, fill: DG_C.bg }, g);
        const pct = Math.max(0, Math.min(100, t.pct));
        dgEl("rect", { x: x + 8, y: y + 31, width: (tw - 16) * pct / 100, height: 3, rx: 1.5, fill: pct >= 90 ? DG_C.down : pct >= 75 ? DG_C.warn : "#38bdf8" }, g);
      }
    });
  }
  if (parts.ports) {
    c.ports.forEach((port, i) => {
      const row = Math.floor(i / DG_PORTS_PER_ROW), col = i % DG_PORTS_PER_ROW;
      const x = 12 + col * (DG_PORT_W + DG_PORT_GAP), y = parts.ports.y + row * (DG_PORT_W + 16);
      const sp = port.up && port.speed ? DG_SPEED[port.speed] : null;
      const r = dgEl("rect", { x, y, width: DG_PORT_W, height: 17, rx: 3, fill: DG_C.bg, stroke: port.off ? DG_C.faint : sp ? sp.c : port.up ? DG_C.dim : DG_C.line }, g);
      r.appendChild(dgTitle(`Port ${port.label}: ${port.off ? "switched off" : port.up ? (sp ? sp.label : "connected") : "nothing connected"}`));
      if (port.up) dgEl("rect", { x: x + 4, y: y + 11, width: DG_PORT_W - 8, height: 3, rx: 1, fill: sp ? sp.c : DG_C.dim }, g);
      dgEl("text", { x: x + DG_PORT_W / 2, y: y + 28, "text-anchor": "middle", "font-size": 8.5, fill: DG_C.faint }, g, dgFit1(port.label.replace(/^(port|ethernet|eth|ge-0\/0\/|gi\d\/0\/)/i, ""), DG_PORT_W + 2, 8.5));
    });
  }
  if (parts.chips) {
    for (const it of parts.chips.items) {
      const x = 12 + it.x, y = parts.chips.y + it.y;
      const cg = dgEl("g", it.chip.key && !opts.exporting ? { "data-open": it.chip.key, class: "dg-chip" } : {}, g);
      dgEl("rect", { x, y, width: it.w, height: 20, rx: 5, fill: DG_C.card2, stroke: DG_C.line }, cg);
      let tx = x + 7;
      if (it.chip.dot) { dgEl("circle", { cx: x + 9, cy: y + 10, r: 3, fill: it.chip.dot }, cg); tx = x + 17; }
      dgEl("text", { x: tx, y: y + 14, "font-size": 11.5, "font-weight": it.chip.bold ? 600 : 400, fill: DG_C.text }, cg, dgFit1(it.chip.text, it.w - (tx - x) - 5, 11.5));
    }
  }
  if (opts.edit && !opts.exporting && c.node) {
    const hb = dgEl("g", { class: "dg-hide", "data-hide": c.key, transform: `translate(${c.w - 38} 12)` }, g);
    dgEl("rect", { width: 16, height: 18, rx: 4, fill: DG_C.card2 }, hb);
    dgEl("path", { d: "M4.5 5.5l7 7M11.5 5.5l-7 7", stroke: DG_C.dim, "stroke-width": 1.6, "stroke-linecap": "round" }, hb);
    hb.appendChild(dgTitle("Hide from the diagram"));
  }
}

function dgTitle(text) {
  const t = document.createElementNS(DG_NS, "title");
  t.textContent = text;
  return t;
}

/** Draws one of the map's icons (fixed SVG strings in map.js) as elements, without parsing HTML. */
function dgIcon(g, kind) {
  const iconShapes = MAP_ICONS[kind] || MAP_ICONS.other;
  const doc = new DOMParser().parseFromString(`<svg xmlns="${DG_NS}">${iconShapes}</svg>`, "image/svg+xml");
  for (const el of Array.from(doc.documentElement.children)) g.appendChild(document.importNode(el, true));
}

function dgPanels(svg, model, pos, used, opts) {
  const g = dgEl("g", { class: "dg-panels" }, svg);
  let y = 0;
  const panel = (title, rows) => {
    const h = 34 + rows.length * 24 + 8;
    dgEl("rect", { x: 0, y, width: 250, height: h, rx: 10, fill: DG_C.panel, stroke: DG_C.line }, g);
    dgEl("text", { x: 14, y: y + 22, "font-size": 11, "letter-spacing": 0.8, "font-weight": 600, fill: DG_C.dim }, g, title.toUpperCase());
    rows.forEach((draw, i) => draw(y + 34 + i * 24));
    y += h + 14;
  };
  const nets = (dg.data.networks || []).slice(0, 8);
  if (nets.length) {
    panel("Networks", nets.map((n, i) => ry => {
      dgEl("rect", { x: 14, y: ry, width: 4, height: 18, rx: 2, fill: DG_NET_COLORS[i % DG_NET_COLORS.length] }, g);
      const name = opts.priv ? `Network ${i + 1}` : n.name;
      const extra = [n.vlan ? `VLAN ${n.vlan}` : "", opts.priv || n.name === n.subnet ? "" : n.subnet, `${n.count}`].filter(Boolean).join(" · ");
      dgEl("text", { x: 26, y: ry + 13, "font-size": 12, fill: DG_C.text }, g, dgFit1(name, 100, 12));
      dgEl("text", { x: 236, y: ry + 13, "font-size": 10.5, "text-anchor": "end", fill: DG_C.faint }, g, dgFit1(extra, 104, 10.5));
    }));
  }
  const order = ["internet", "10G", "5G", "2.5G", "1G", "100M", "10M", "wifi", "unknown", "down", "busy", "full"];
  const rows = order.filter(k => used.has(k)).map(k => ry => {
    const s = k === "down" ? { c: DG_C.down, w: 2, dash: "4 6", label: "Link down" }
      : k === "busy" ? { c: DG_C.warn, w: 2, label: "Link 70% full or more" }
      : k === "full" ? { c: DG_C.down, w: 2, label: "Link 90% full or more" } : DG_SPEED[k];
    dgEl("line", { x1: 16, y1: ry + 9, x2: 48, y2: ry + 9, stroke: s.c, "stroke-width": s.w, "stroke-linecap": "round", "stroke-dasharray": s.dash || null }, g);
    dgEl("text", { x: 60, y: ry + 13, "font-size": 12, fill: DG_C.dim }, g, s.label);
  });
  if (rows.length) panel("Legend", rows);
  panel("Status", [["up", "Up"], ["warn", "Has a problem"], ["down", "Down"], ["object", "Not monitored"]].map(([s, label]) => ry => {
    dgEl("circle", { cx: 22, cy: ry + 9, r: 4.5, fill: DG_C[s] }, g);
    dgEl("text", { x: 36, y: ry + 13, "font-size": 12, fill: DG_C.dim }, g, label);
  }));
  model.panelBottom = y;
}

// --- Interaction ------------------------------------------------------------------------------------------

/** Placing and hiding cards change the diagram everyone shares: Edit the map, on every device (rbac.UNSCOPED_ROUTES). */
function dgCanEdit() {
  return can("map.edit") && !(currentUser && currentUser.scoped);
}

function dgPoint(ev) {
  const svg = document.getElementById("diagram-svg");
  const pt = svg.createSVGPoint();
  pt.x = ev.clientX; pt.y = ev.clientY;
  return pt.matrixTransform(svg.getScreenCTM().inverse());
}

function dgPointerDown(ev) {
  const hide = ev.target.closest("[data-hide]");
  if (hide) { ev.stopPropagation(); dgSetHidden(hide.dataset.hide, true); return; }
  const card = ev.target.closest("[data-card]");
  if (!dg.model) return;
  if (!card) {
    const stage = document.getElementById("diagram-stage");
    dg.drag = { pan: true, sx: ev.clientX, sy: ev.clientY, left: stage.scrollLeft, top: stage.scrollTop };
    document.getElementById("diagram-svg").setPointerCapture(ev.pointerId);
    document.getElementById("diagram-svg").classList.add("panning");
    return;
  }
  const key = card.dataset.card;
  const p = dg.model.pos[key];
  const pt = dgPoint(ev);
  dg.drag = { key, dx: pt.x - p[0], dy: pt.y - p[1], start: [...p], moved: false, open: ev.target.closest("[data-open]") };
  document.getElementById("diagram-svg").setPointerCapture(ev.pointerId);
}

function dgPointerMove(ev) {
  const d = dg.drag;
  if (!d) return;
  if (d.pan) {
    const stage = document.getElementById("diagram-stage");
    stage.scrollLeft = d.left - (ev.clientX - d.sx);
    stage.scrollTop = d.top - (ev.clientY - d.sy);
    return;
  }
  const pt = dgPoint(ev);
  const x = Math.round(pt.x - d.dx), y = Math.round(pt.y - d.dy);
  if (!d.moved && Math.abs(x - d.start[0]) + Math.abs(y - d.start[1]) < 4) return;
  if (!dgCanEdit()) return;
  d.moved = true;
  dg.data.positions = dg.data.positions || {};
  dg.data.positions[d.key] = [x, y];
  const svg = document.getElementById("diagram-svg");
  const box = svg.getAttribute("viewBox");
  dgRender(svg, dg.model, { priv: dg.priv, live: dg.live, edit: true });
  svg.setAttribute("viewBox", box);
}

async function dgPointerUp() {
  const d = dg.drag;
  dg.drag = null;
  document.getElementById("diagram-svg").classList.remove("panning");
  if (!d || d.pan) return;
  if (d.moved) {
    dgDraw();
    try {
      await api("/api/diagram/positions", { method: "PUT", body: { positions: { [d.key]: dg.data.positions[d.key] } } });
    } catch (err) {
      showToast(`Could not save the position: ${err.message}`, "error");
    }
    return;
  }
  const key = d.open ? d.open.dataset.open : d.key;
  const n = dg.model.nodes[key];
  if (n && n.device_id) window.location.hash = `#/device/${n.device_id}`;
  else if (n && n.kind === "seen") window.location.hash = "#/inventory";
}

async function dgSetHidden(key, hidden) {
  try {
    const res = await api("/api/diagram/hidden", { method: "PUT", body: { key, hidden } });
    dg.data.hidden = res.hidden;
    dgDraw();
    const n = dg.model.nodes[key];
    if (hidden) showToast(`${n ? n.label : "The device"} is off the diagram. Hidden brings it back.`, "success");
  } catch (err) {
    showToast(`Could not change the diagram: ${err.message}`, "error");
  }
}

function dgHiddenMenu() {
  const list = dg.model ? dg.model.hidden : [];
  const btn = document.getElementById("diagram-hidden-btn");
  btn.textContent = list.length ? `Hidden (${list.length})` : "Hidden";
  const menu = document.getElementById("diagram-hidden-menu");
  menu.replaceChildren();
  if (!list.length) {
    const p = document.createElement("div");
    p.className = "dim";
    p.textContent = "Nothing is hidden. Hover a card and press ✕ to leave it off the diagram.";
    menu.appendChild(p);
    return;
  }
  for (const key of list) {
    const n = dg.model.nodes[key];
    const row = document.createElement("div");
    row.className = "diagram-hidden-row";
    const name = document.createElement("span");
    name.textContent = n ? n.label : key;
    const show = document.createElement("button");
    show.type = "button";
    show.className = "btn btn-small";
    show.textContent = "Show";
    show.dataset.perm = "map.edit";
    show.dataset.unscoped = "";
    show.addEventListener("click", () => dgSetHidden(key, false));
    row.append(name, show);
    menu.appendChild(row);
  }
}

async function dgArrange() {
  if (!dg.data) return;
  if (Object.keys(dg.data.positions || {}).length) {
    const ok = await confirmDialog({ title: "Arrange the diagram", message: "Put every card back in its place in the tree? Where you dragged cards to is forgotten.", confirmLabel: "Arrange" });
    if (!ok) return;
  }
  try {
    await api("/api/diagram/positions", { method: "PUT", body: { positions: {}, replace: true } });
    dg.data.positions = {};
    dgDraw();
    dgFit();
  } catch (err) {
    showToast(`Could not arrange: ${err.message}`, "error");
  }
}

/** The mouse wheel zooms around the pointer, as on the live map. */
function dgWheel(ev) {
  if (!dg.model || !dg.model.box) return;
  ev.preventDefault();
  const stage = document.getElementById("diagram-stage");
  const rect = stage.getBoundingClientRect();
  const mx = ev.clientX - rect.left, my = ev.clientY - rect.top;
  const cx = (stage.scrollLeft + mx) / dg.zoom, cy = (stage.scrollTop + my) / dg.zoom;
  dgZoom(dg.zoom * (ev.deltaY > 0 ? 1 / 1.15 : 1.15));
  stage.scrollLeft = cx * dg.zoom - mx;
  stage.scrollTop = cy * dg.zoom - my;
}

function dgZoom(z) {
  dg.zoom = Math.min(2.5, Math.max(0.2, z));
  const svg = document.getElementById("diagram-svg");
  if (!dg.model || !dg.model.box) return;
  // Set as style: the page gives every svg a fixed height otherwise (style.css).
  svg.style.width = `${Math.round(dg.model.box[2] * dg.zoom)}px`;
  svg.style.height = `${Math.round(dg.model.box[3] * dg.zoom)}px`;
}

function dgFit() {
  const stage = document.getElementById("diagram-stage");
  if (!dg.model || !dg.model.box || !stage.clientWidth) return;
  dgZoom(Math.min(1, (stage.clientWidth - 8) / dg.model.box[2]));
}

// --- Export -------------------------------------------------------------------------------------------------

/** The diagram as a standalone SVG document (text). priv hides names and addresses. */
function dgExportSvg(priv) {
  const svg = document.createElementNS(DG_NS, "svg");
  svg.setAttribute("xmlns", DG_NS);
  const model = dgBuild(dg.data);
  dgRender(svg, model, { priv, live: dg.live, edit: false, exporting: true });
  svg.setAttribute("width", Math.round(model.box[2]));
  svg.setAttribute("height", Math.round(model.box[3]));
  return new XMLSerializer().serializeToString(svg);
}

function dgDownload(blob, name) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = name;
  document.body.appendChild(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
}

function dgExport(format, priv) {
  if (!dg.data) return;
  const text = dgExportSvg(priv);
  const stamp = new Date().toISOString().slice(0, 10);
  const blob = new Blob([text], { type: "image/svg+xml" });
  if (format === "svg") { dgDownload(blob, `network-diagram-${stamp}.svg`); return; }
  // The page allows images from data: addresses only (not blob:), so the drawing goes in as one.
  const img = new Image();
  img.onload = () => {
    const scale = 2;
    const canvas = document.createElement("canvas");
    canvas.width = img.width * scale;
    canvas.height = img.height * scale;
    const ctx = canvas.getContext("2d");
    ctx.scale(scale, scale);
    ctx.drawImage(img, 0, 0);
    canvas.toBlob(png => png ? dgDownload(png, `network-diagram-${stamp}.png`) : showToast("Could not make the picture", "error"), "image/png");
  };
  img.onerror = () => showToast("Could not make the picture", "error");
  img.src = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(text)}`;
}

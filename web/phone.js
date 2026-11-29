/* On a phone (640 pixels wide or less), in both looks:
 * - A table of four or more columns is shown as cards: every cell gets its column's name (data-label) from the
 *   table's header, phone.css lays each row out as a card. A table marked data-phone="table" stays a table.
 * - Sections fold: tapping a panel's or dashboard tile's heading folds it away; the choice is remembered per page
 *   and heading in this browser only.
 * Nothing changes on a wider screen. phone.css holds the looks. */
(function () {
  const PHONE = window.matchMedia("(max-width: 640px)");
  const FOLD_KEY = "monitor.phone.folded.v1";
  let queued = false;

  function folded() {
    try { return JSON.parse(localStorage.getItem(FOLD_KEY) || "{}") || {}; } catch (e) { return {}; }
  }
  function saveFolded(map) {
    try { localStorage.setItem(FOLD_KEY, JSON.stringify(map)); } catch (e) { /* private window: not remembered */ }
  }
  function page() { return (location.hash || "#/").split("?")[0].replace(/\/\d+$/, "/n"); }

  function visible(el) { return el && getComputedStyle(el).display !== "none"; }

  /** Header names, by column position (colspan counted). */
  function headerNames(table) {
    const row = table.tHead && table.tHead.rows[table.tHead.rows.length - 1];
    if (!row) {
      // No header (the Dashboard's problems): cards without names once a row has four or more cells.
      const first = table.tBodies[0] && table.tBodies[0].rows[0];
      return first ? { names: [], shown: first.cells.length } : null;
    }
    const names = [];
    let shown = 0;
    for (const th of row.cells) {
      const span = th.colSpan || 1;
      const text = (th.getAttribute("data-label") || th.textContent || "").replace(/\s+/g, " ").trim();
      for (let i = 0; i < span; i++) names.push(text);
      if (visible(th)) shown += span;
    }
    return { names, shown };
  }

  function label(table) {
    if (table.closest("[data-phone='table']") || table.dataset.phone === "table") return;
    if (!table.dataset.phoneCards) {
      const head = headerNames(table);
      if (!head) return;
      table.dataset.phoneCards = head.shown >= 4 ? "yes" : "no";
      table._phoneNames = head.names;
    }
    if (table.dataset.phoneCards !== "yes") return;
    if (!table._phoneNames) table._phoneNames = (headerNames(table) || { names: [] }).names;   // the same table drawn again
    table.classList.add("phone-cards");
    const names = table._phoneNames;
    for (const body of table.tBodies) {
      for (const tr of body.rows) {
        if (tr.dataset.phoneDone === String(tr.cells.length)) continue;
        let col = 0;
        const single = tr.cells.length === 1;
        tr.classList.toggle("phone-whole", single);
        for (const td of tr.cells) {
          if (!single && !td.hasAttribute("data-label")) td.setAttribute("data-label", names[col] || "");
          // Long text (a message, a description) takes the card's whole width.
          if (!single && (td.textContent || "").trim().length > 28) td.classList.add("phone-long");
          col += td.colSpan || 1;
        }
        tr.dataset.phoneDone = String(tr.cells.length);
      }
    }
  }

  const FOLD_HEADS = ".app-content .panel > .panel-header-bar, .app-content .widget > .widget-head";

  function foldKey(head) {
    const title = head.querySelector("[data-title]") || head;
    return page() + "|" + (title.textContent || "").replace(/\s+/g, " ").trim().slice(0, 60);
  }

  function applyFolds() {
    const map = folded();
    document.querySelectorAll(FOLD_HEADS).forEach(head => {
      head.classList.add("phone-fold-head");
      head.setAttribute("role", "button");
      head.setAttribute("tabindex", "0");
      const shut = !!map[foldKey(head)];
      head.parentElement.classList.toggle("phone-folded", shut);
      head.setAttribute("aria-expanded", shut ? "false" : "true");
    });
  }

  function onFoldTap(ev) {
    if (!PHONE.matches) return;
    if (ev.type === "keydown" && ev.key !== "Enter" && ev.key !== " ") return;
    const head = ev.target.closest(".phone-fold-head");
    if (!head || ev.target.closest("button, a, input, select, textarea, label, .seg")) return;
    if (head.closest(".dash-grid.editing")) return;          // editing the dashboard: the heading moves the tile
    ev.preventDefault();
    const map = folded();
    const key = foldKey(head);
    const shut = !head.parentElement.classList.contains("phone-folded");
    if (shut) map[key] = 1; else delete map[key];
    saveFolded(map);
    head.parentElement.classList.toggle("phone-folded", shut);
    head.setAttribute("aria-expanded", shut ? "false" : "true");
  }

  function run() {
    queued = false;
    document.documentElement.classList.toggle("is-phone", PHONE.matches);
    if (!PHONE.matches) return;
    document.querySelectorAll(".app-content table, .modal table").forEach(label);
    applyFolds();
  }
  function queue() {
    if (queued) return;
    queued = true;
    requestAnimationFrame(run);
  }

  function start() {
    new MutationObserver(queue).observe(document.body, { childList: true, subtree: true });
    document.addEventListener("click", onFoldTap);
    document.addEventListener("keydown", onFoldTap);
    window.addEventListener("hashchange", queue);
    if (PHONE.addEventListener) PHONE.addEventListener("change", queue);
    queue();
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
  else start();
  window.phoneLayout = { run, foldKey };
})();

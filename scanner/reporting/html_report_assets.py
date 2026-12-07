"""Stylesheet and script for the HTML report. Plain strings (no f-strings), so CSS and JS braces need no escaping.

The palette is the web UI's (ui/src/styles/tokens.css): Day by default, Night under
prefers-color-scheme or when the reader picks it. System fonts only: the report makes no network calls.
"""
from __future__ import annotations

CSS = """
:root {
  color-scheme: light;
  --paper: oklch(97.5% 0.003 260); --card: oklch(100% 0 0); --sunk: oklch(94.5% 0.005 260);
  --ink: oklch(22% 0.025 260); --ink-2: oklch(34% 0.025 260); --muted: oklch(47% 0.022 260);
  --line: oklch(86% 0.008 260); --line-2: oklch(92% 0.006 260);
  --accent: oklch(44% 0.10 170); --accent-ink: oklch(98% 0.01 170); --focus: oklch(55% 0.14 170);
  --sev-critical: oklch(53% 0.21 25); --sev-high: oklch(52% 0.16 52); --sev-medium: oklch(50% 0.12 85);
  --sev-low: oklch(52% 0.12 235); --sev-info: oklch(51% 0.015 260);
  --good: oklch(52% 0.14 150); --warning: oklch(58% 0.13 85); --serious: oklch(56% 0.16 50); --critical: oklch(53% 0.21 25);
  --code-bg: oklch(96% 0.004 260);
  --mono: ui-monospace, "Cascadia Code", "SF Mono", Consolas, monospace;
  --sans: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
}
@media (prefers-color-scheme: dark) {
  :root:not([data-theme="day"]) {
    color-scheme: dark;
    --paper: oklch(18% 0.03 175); --card: oklch(22% 0.032 175); --sunk: oklch(14.5% 0.028 175);
    --ink: oklch(94% 0.02 165); --ink-2: oklch(84% 0.025 165); --muted: oklch(70% 0.03 170);
    --line: oklch(33% 0.04 175); --line-2: oklch(26% 0.035 175);
    --accent: oklch(78% 0.13 165); --accent-ink: oklch(16% 0.03 175); --focus: oklch(84% 0.13 165);
    --sev-critical: oklch(70% 0.19 25); --sev-high: oklch(76% 0.15 58); --sev-medium: oklch(84% 0.14 95);
    --sev-low: oklch(76% 0.11 235); --sev-info: oklch(70% 0.02 170);
    --good: oklch(74% 0.15 150); --warning: oklch(84% 0.14 90); --serious: oklch(74% 0.15 55); --critical: oklch(70% 0.19 25);
    --code-bg: oklch(15.5% 0.028 175);
  }
}
:root[data-theme="night"] {
  color-scheme: dark;
  --paper: oklch(18% 0.03 175); --card: oklch(22% 0.032 175); --sunk: oklch(14.5% 0.028 175);
  --ink: oklch(94% 0.02 165); --ink-2: oklch(84% 0.025 165); --muted: oklch(70% 0.03 170);
  --line: oklch(33% 0.04 175); --line-2: oklch(26% 0.035 175);
  --accent: oklch(78% 0.13 165); --accent-ink: oklch(16% 0.03 175); --focus: oklch(84% 0.13 165);
  --sev-critical: oklch(70% 0.19 25); --sev-high: oklch(76% 0.15 58); --sev-medium: oklch(84% 0.14 95);
  --sev-low: oklch(76% 0.11 235); --sev-info: oklch(70% 0.02 170);
  --good: oklch(74% 0.15 150); --warning: oklch(84% 0.14 90); --serious: oklch(74% 0.15 55); --critical: oklch(70% 0.19 25);
  --code-bg: oklch(15.5% 0.028 175);
}
*, *::before, *::after { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; }
body { margin: 0; background: var(--paper); color: var(--ink); font: 15px/1.55 var(--sans); }
a { color: var(--accent); }
:focus-visible { outline: 2px solid var(--focus); outline-offset: 2px; }
.wrap { max-width: 1120px; margin: 0 auto; padding: 24px 20px 56px; }
h1, h2, h3 { margin: 0; line-height: 1.25; }
h2 { font-size: 1.05rem; letter-spacing: .01em; margin-bottom: 12px; }
.muted { color: var(--muted); }
.mono { font-family: var(--mono); }

/* header */
.top { display: flex; flex-wrap: wrap; gap: 12px 24px; align-items: flex-start; justify-content: space-between;
       padding-bottom: 16px; border-bottom: 1px solid var(--line); }
.brand { font-size: .8rem; letter-spacing: .12em; text-transform: uppercase; color: var(--accent); font-weight: 700; }
.top h1 { font-size: 1.6rem; margin-top: 4px; overflow-wrap: anywhere; }
.meta { font-size: .85rem; color: var(--muted); display: grid; gap: 2px; }
.meta b { color: var(--ink-2); font-weight: 600; }
.theme { font: inherit; font-size: .8rem; color: var(--ink-2); background: var(--card); border: 1px solid var(--line);
         padding: 4px 10px; cursor: pointer; }

/* verdict */
.verdict { margin: 20px 0; padding: 14px 16px; background: var(--card); border: 1px solid var(--line);
           border-left: 6px solid var(--good); font-size: 1.05rem; font-weight: 600; }
.verdict.warn { border-left-color: var(--warning); }
.verdict.bad { border-left-color: var(--critical); }
.verdict small { display: block; margin-top: 4px; font-weight: 400; font-size: .88rem; color: var(--muted); }

/* scores and counts */
.row { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 14px; margin-bottom: 24px; }
.card { background: var(--card); border: 1px solid var(--line); padding: 16px; }
.score { display: flex; align-items: center; gap: 14px; }
.score .num { font-size: 2.6rem; font-weight: 700; line-height: 1; font-variant-numeric: tabular-nums; }
.score .lab { font-weight: 600; }
.score .sub { font-size: .82rem; color: var(--muted); }
.bar { height: 6px; background: var(--line-2); margin-top: 12px; }
.bar > i { display: block; height: 100%; }
.counts { display: grid; grid-template-columns: repeat(5, 1fr); gap: 8px; text-align: center; }
.counts b { display: block; font-size: 1.5rem; font-variant-numeric: tabular-nums; }
.counts span { font-size: .72rem; text-transform: uppercase; letter-spacing: .06em; }
.cnt-critical b, .cnt-critical span { color: var(--sev-critical); }
.cnt-high b, .cnt-high span { color: var(--sev-high); }
.cnt-medium b, .cnt-medium span { color: var(--sev-medium); }
.cnt-low b, .cnt-low span { color: var(--sev-low); }
.cnt-info b, .cnt-info span { color: var(--sev-info); }

/* fix first */
.first { margin: 0 0 28px; padding: 0; list-style: none; counter-reset: n; display: grid; gap: 8px; }
.first li { counter-increment: n; background: var(--card); border: 1px solid var(--line); padding: 10px 14px 10px 44px;
            position: relative; }
.first li::before { content: counter(n); position: absolute; left: 14px; top: 10px; font-weight: 700; color: var(--accent); }
.first a { color: var(--ink); font-weight: 600; text-decoration: none; }
.first a:hover { text-decoration: underline; }
.first .where { font-size: .82rem; color: var(--muted); font-family: var(--mono); overflow-wrap: anywhere; }

/* breakdown */
.two { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 14px; margin-bottom: 28px; }
.dist { display: grid; gap: 6px; font-size: .88rem; }
.dist div { display: grid; grid-template-columns: minmax(0, 1fr) 40px; gap: 8px; align-items: center; }
.dist .t { position: relative; padding: 2px 6px; background: var(--sunk); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.dist .t i { position: absolute; inset: 0 auto 0 0; background: var(--line); opacity: .7; }
.dist .t span { position: relative; }
.dist .n { text-align: right; font-variant-numeric: tabular-nums; color: var(--muted); }

/* findings */
.tools { margin: 0 0 12px; display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
.chip { font: inherit; font-size: .82rem; background: var(--card); color: var(--ink-2); border: 1px solid var(--line);
        padding: 4px 10px; cursor: pointer; }
.chip[aria-pressed="true"] { background: var(--accent); color: var(--accent-ink); border-color: var(--accent); }
.tools input[type=search], .tools select { font: inherit; font-size: .88rem; padding: 5px 8px; color: var(--ink);
        background: var(--card); border: 1px solid var(--line); }
.tools input[type=search] { min-width: 220px; flex: 1 1 220px; }
.count { font-size: .85rem; color: var(--muted); margin: 0 0 10px; }
.finding { background: var(--card); border: 1px solid var(--line); border-left: 5px solid var(--sev-info); margin-bottom: 8px; }
.finding[data-sev="critical"] { border-left-color: var(--sev-critical); }
.finding[data-sev="high"] { border-left-color: var(--sev-high); }
.finding[data-sev="medium"] { border-left-color: var(--sev-medium); }
.finding[data-sev="low"] { border-left-color: var(--sev-low); }
.finding > summary { list-style: none; cursor: pointer; padding: 10px 14px; display: grid; gap: 4px; }
.finding > summary::-webkit-details-marker { display: none; }
.finding > summary:hover { background: var(--sunk); }
.s1 { display: flex; flex-wrap: wrap; gap: 8px; align-items: baseline; }
.sev { font-size: .72rem; font-weight: 700; letter-spacing: .06em; padding: 1px 7px; border: 1px solid currentColor; }
.sev-critical { color: var(--sev-critical); } .sev-high { color: var(--sev-high); } .sev-medium { color: var(--sev-medium); }
.sev-low { color: var(--sev-low); } .sev-info { color: var(--sev-info); }
.title { font-weight: 600; overflow-wrap: anywhere; flex: 1 1 320px; }
.s2 { font-size: .82rem; color: var(--muted); display: flex; flex-wrap: wrap; gap: 4px 14px; }
.s2 .mono { color: var(--ink-2); overflow-wrap: anywhere; }
.tag { font-size: .72rem; border: 1px solid var(--line); padding: 0 6px; color: var(--muted); }
.body { padding: 4px 14px 14px; border-top: 1px solid var(--line-2); display: grid; gap: 12px; }
.lbl { font-size: .72rem; text-transform: uppercase; letter-spacing: .08em; color: var(--muted); margin-bottom: 4px; }
pre { margin: 0; padding: 10px 12px; background: var(--code-bg); border: 1px solid var(--line-2); font: .82rem/1.5 var(--mono);
      overflow-x: auto; white-space: pre; }
.patch-head { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.copy { font: inherit; font-size: .75rem; padding: 2px 8px; border: 1px solid var(--line); background: var(--card);
        color: var(--ink-2); cursor: pointer; }
.prompt > summary { cursor: pointer; font-weight: 600; font-size: .85rem; }
.prompt .patch-head { margin: 6px 0; font-size: .82rem; }
.prompt pre { white-space: pre-wrap; overflow-wrap: anywhere; max-height: 360px; overflow-y: auto; }
.empty { padding: 28px; text-align: center; color: var(--muted); background: var(--card); border: 1px dashed var(--line); }
details.info > summary { cursor: pointer; font-weight: 600; padding: 4px 0; }
.kv { display: grid; grid-template-columns: max-content 1fr; gap: 4px 16px; font-size: .88rem; margin-top: 8px; }
.kv dt { color: var(--muted); } .kv dd { margin: 0; overflow-wrap: anywhere; }
.warnbox { border-left: 4px solid var(--serious); padding: 6px 10px; background: var(--sunk); margin-top: 8px; font-size: .88rem; }
.foot { margin-top: 32px; padding-top: 12px; border-top: 1px solid var(--line); font-size: .8rem; color: var(--muted); }
[hidden] { display: none !important; }

@media (max-width: 640px) {
  .wrap { padding: 16px 14px 40px; }
  .row .card:last-child { grid-column: 1 / -1; }
  .counts { gap: 4px; }
  .counts b { font-size: 1.25rem; }
  .counts span { font-size: .62rem; letter-spacing: 0; }
}
@media print {
  :root, :root[data-theme] { color-scheme: light; }
  body { background: #fff; color: #000; font-size: 11pt; }
  .tools, .theme, .copy, .prompt { display: none !important; }
  .finding, .card, .verdict { break-inside: avoid; }
  pre { white-space: pre-wrap; }
}
"""

JS = """
(function () {
  var root = document.documentElement;
  try { var saved = localStorage.getItem('aegis-report-theme'); if (saved) root.setAttribute('data-theme', saved); } catch (e) {}
  var themeBtn = document.getElementById('theme');
  if (themeBtn) themeBtn.addEventListener('click', function () {
    var dark = root.getAttribute('data-theme') === 'night' ||
      (!root.getAttribute('data-theme') && window.matchMedia('(prefers-color-scheme: dark)').matches);
    var next = dark ? 'day' : 'night';
    root.setAttribute('data-theme', next);
    try { localStorage.setItem('aegis-report-theme', next); } catch (e) {}
  });

  var items = Array.prototype.slice.call(document.querySelectorAll('.finding'));
  var sevChips = Array.prototype.slice.call(document.querySelectorAll('[data-sevchip]'));
  var search = document.getElementById('q');
  var kind = document.getElementById('kind');
  var source = document.getElementById('source');
  var count = document.getElementById('count');
  var none = document.getElementById('none');
  function apply() {
    var on = sevChips.filter(function (c) { return c.getAttribute('aria-pressed') === 'true'; })
                     .map(function (c) { return c.getAttribute('data-sevchip'); });
    var q = search ? search.value.trim().toLowerCase() : '';
    var shown = 0;
    items.forEach(function (el) {
      var ok = on.indexOf(el.getAttribute('data-sev')) !== -1 &&
        (!kind || kind.value === 'all' || el.getAttribute('data-kind') === kind.value) &&
        (!source || source.value === 'all' || el.getAttribute('data-source') === source.value) &&
        (!q || el.getAttribute('data-text').indexOf(q) !== -1);
      el.hidden = !ok;
      if (ok) shown += 1;
    });
    if (count) count.textContent = shown + ' of ' + items.length + ' findings shown';
    if (none) none.hidden = shown !== 0 || items.length === 0;
  }
  sevChips.forEach(function (c) {
    c.addEventListener('click', function () {
      c.setAttribute('aria-pressed', c.getAttribute('aria-pressed') === 'true' ? 'false' : 'true');
      apply();
    });
  });
  [search, kind, source].forEach(function (el) { if (el) el.addEventListener('input', apply); });
  var allBtn = document.getElementById('expand');
  if (allBtn) allBtn.addEventListener('click', function () {
    var open = allBtn.getAttribute('data-open') !== '1';
    items.forEach(function (el) { if (!el.hidden) el.open = open; });
    allBtn.setAttribute('data-open', open ? '1' : '0');
    allBtn.textContent = open ? 'Collapse all' : 'Expand all';
  });

  function openFromHash() {
    var id = location.hash.slice(1);
    var el = id ? document.getElementById(id) : null;
    if (el && el.tagName === 'DETAILS') { el.hidden = false; el.open = true; el.scrollIntoView({ block: 'center' }); }
  }
  window.addEventListener('hashchange', openFromHash);
  openFromHash();

  Array.prototype.forEach.call(document.querySelectorAll('[data-copy]'), function (b) {
    b.addEventListener('click', function () {
      var src = document.getElementById(b.getAttribute('data-copy'));
      if (!src) return;
      var text = src.textContent;
      function done() { b.textContent = 'Copied'; setTimeout(function () { b.textContent = 'Copy'; }, 1500); }
      function select() {
        var r = document.createRange(); r.selectNodeContents(src);
        var s = window.getSelection(); s.removeAllRanges(); s.addRange(r); b.textContent = 'Selected: Ctrl+C';
      }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(done, select);
      } else {
        select();
      }
    });
  });

  window.addEventListener('beforeprint', function () { items.forEach(function (el) { el.open = true; }); });
  apply();
})();
"""

"""
HTML report: one self-contained file made from a ScanResult. No network calls, no external fonts or scripts.

Layout, top to bottom:
  - a plain-language verdict and what to fix first
  - the two scores, the severity counts and a breakdown by category and by OWASP group
  - the findings as expandable cards with a search box and filters (severity, type, tool), each with a
    collapsed fix prompt for the reader's own coding agent (scanner/fix_prompts.py)
  - how the scan ran (tools, files, anything that did not finish) and earlier scans of the same folder

It follows the system light or dark setting (with a switch), and prints cleanly. All text from the
scan is HTML-escaped. The look is the web UI's (see html_report_assets.py).
"""
from __future__ import annotations

import html
import re
from collections import Counter
from datetime import timezone
from pathlib import Path

from scanner.config import ScanConfig, load_config
from scanner.fix_prompts import build_fix_prompt
from scanner.llm.patcher import patch_label
from scanner.llm.redactor import PrivacyMode
from scanner.models.finding import Finding, Severity
from scanner.models.scan import ScanResult
from scanner.reporting.html_report_assets import CSS, JS
from scanner.scoring.calculator import score_label

_SEV_ORDER = list(Severity)
_SEV_NAME = {s: s.value.lower() for s in Severity}

_TRIAGE_LABELS: dict[str, str] = {
    "likely_real": "Likely real",
    "likely_false_positive": "Likely false positive",
    "unsure": "Unsure",
}

_FIX_FIRST = 5
_GENERIC_TITLES = frozenset({"blacklist", "hashlib"})   # Bandit's own names for whole families of checks


def _e(text: object) -> str:
    return html.escape(str(text), quote=True)


def _status_var(score: float) -> str:
    """CSS colour variable for a score; the band is always printed beside it, never colour alone."""
    if score >= 75:
        return "var(--good)"
    if score >= 55:
        return "var(--warning)"
    if score >= 30:
        return "var(--serious)"
    return "var(--critical)"


def _is_performance(f: Finding) -> bool:
    return f.category == "performance"


def _rel_path(f: Finding, root: Path | None) -> str:
    """The path to show: relative to the scanned folder when it is inside it, with forward slashes."""
    path = Path(f.file_path)
    if root is not None:
        try:
            return path.resolve().relative_to(Path(root).resolve()).as_posix()
        except (ValueError, OSError):
            pass
    return path.as_posix()


def _display_title(f: Finding) -> str:
    """The issue title; a tool's generic family name is replaced by the first sentence of its message."""
    title = f.issue_type.strip()
    if title.lower() in _GENERIC_TITLES and f.explanation:
        first = re.split(r"(?<=[.!?])\s", f.explanation.strip(), maxsplit=1)[0]
        return first[:140] or title
    return title


_BARE_URL = re.compile(r"https?://[^\s<>\"']+")


def _is_reference(text: str) -> bool:
    """A suggested fix that is only a web address (Bandit's documentation link) is a reference, not a fix."""
    return bool(_BARE_URL.fullmatch(text.strip()))


def _link_or_text(text: str) -> str:
    """A bare http(s) address becomes a link; anything else is shown as text."""
    value = text.strip()
    if _is_reference(value):
        return f'<a href="{_e(value)}" target="_blank" rel="noopener noreferrer">{_e(value)}</a>'
    return _e(value)


def _cwe_links(f: Finding) -> str:
    parts = [
        f'<a href="https://cwe.mitre.org/data/definitions/{_e(c.split("-")[-1])}.html"'
        f' target="_blank" rel="noopener noreferrer">{_e(c)}</a>'
        for c in f.cwe
    ]
    if f.owasp:
        parts.append(_e("; ".join(f.owasp)))
    return ", ".join(parts)


def _section(label: str, content: str) -> str:
    return f'<div><div class="lbl">{_e(label)}</div>{content}</div>'


def _fix_prompt(f: Finding, root: Path | None, code_root: Path | None, privacy_mode: PrivacyMode | str,
                config: ScanConfig | None) -> str:
    """The finding's fix prompt. Without *code_root* no file is read (the result may come from a client),
    and the path is made relative here so the prompt still says which folder the file is in."""
    if code_root is not None:
        return build_fix_prompt(f, code_root, privacy_mode, config=config)
    relative = f.model_copy(update={"file_path": Path(_rel_path(f, root))})
    return build_fix_prompt(relative, None, privacy_mode)


def _finding_row(f: Finding, idx: int, root: Path | None = None, prompt: str | None = None) -> str:
    """One finding as an expandable card (name kept from the old table layout)."""
    sev = _SEV_NAME[f.severity]
    title = _display_title(f)
    where = f"{_rel_path(f, root)}:{f.line_start}"
    kind = "performance" if _is_performance(f) else "security"
    haystack = " ".join([title, where, f.category, f.rule_source, f.explanation or "", " ".join(f.cwe)]).lower()

    tags = [f'<span class="tag">{_e(f.rule_source)}</span>', f'<span class="tag">{_e(f.category)}</span>']
    tags += [f'<span class="tag">{_e(c)}</span>' for c in f.cwe[:2]]
    if f.triage_verdict:
        tags.append(f'<span class="tag">{_e(_TRIAGE_LABELS.get(f.triage_verdict, f.triage_verdict))}</span>')

    body: list[str] = []
    if f.evidence:
        body.append(_section("Code", f"<pre>{_e(f.evidence)}</pre>"))
    if f.explanation and f.explanation.strip() != title.strip():
        body.append(_section("Why it matters", f"<div>{_e(f.explanation)}</div>"))
    if f.cwe or f.owasp:
        body.append(_section("Weakness", f"<div>{_cwe_links(f)}</div>"))
    if f.triage_verdict:
        label = _TRIAGE_LABELS.get(f.triage_verdict, f.triage_verdict)
        reason = f" {_e(f.triage_reason)}" if f.triage_reason else ""
        body.append(_section("AI triage (advisory)", f"<div><b>{_e(label)}.</b>{reason}</div>"))
    if f.suggested_fix:
        heading = "Reference (documentation, not a fix)" if _is_reference(f.suggested_fix) else "Suggested fix"
        body.append(_section(heading, f"<div>{_link_or_text(f.suggested_fix)}</div>"))
    links = [r for r in f.references if _is_reference(r) and r.strip() != (f.suggested_fix or "").strip()]
    if links:
        body.append(_section("References", "<div>" + "<br>".join(_link_or_text(r) for r in links) + "</div>"))
    if f.fix_patch:
        patch_id = f"patch-{idx}"
        body.append(
            '<div><div class="patch-head"><span class="lbl" style="margin:0">Patch</span>'
            f'<span class="muted">{_e(patch_label(f.patch_source, f.patch_applies))}</span>'
            f'<button type="button" class="copy" data-copy="{patch_id}">Copy</button></div>'
            f'<pre id="{patch_id}">{_e(f.fix_patch)}</pre></div>'
        )
    if prompt:
        prompt_id = f"prompt-{idx}"
        body.append(
            '<details class="prompt"><summary>Fix prompt</summary>'
            '<div class="patch-head"><span class="muted">Paste it into your own coding agent.</span>'
            f'<button type="button" class="copy" data-copy="{prompt_id}">Copy</button></div>'
            f'<pre id="{prompt_id}">{_e(prompt)}</pre></details>'
        )

    if f.fingerprint:
        entry_id = f"suppress-{idx}"
        # Reason left empty on purpose: an entry with no reason is skipped, so pasting it unedited hides nothing.
        entry = f'[[suppress]]\nfingerprint = "{f.fingerprint}"\nreason = ""   # required\n'
        body.append(
            '<details class="prompt"><summary>Fingerprint and suppress entry</summary>'
            f'<div class="patch-head"><span class="muted">Stable across scans: <span class="mono">{_e(f.fingerprint)}</span>. '
            'Paste the entry into .aegisscan.toml and fill in the reason.</span>'
            f'<button type="button" class="copy" data-copy="{entry_id}">Copy</button></div>'
            f'<pre id="{entry_id}">{_e(entry)}</pre></details>'
        )

    return f"""
<details class="finding" id="f-{idx}" data-sev="{sev}" data-kind="{kind}" data-source="{_e(f.rule_source)}" data-text="{_e(haystack)}">
  <summary>
    <div class="s1"><span class="sev sev-{sev}">{_e(sev.upper())}</span><span class="title">{_e(title)}</span></div>
    <div class="s2"><span class="mono">{_e(where)}</span><span>{f.confidence * 100:.0f}% confidence</span>{"".join(tags)}</div>
  </summary>
  <div class="body">{"".join(body) if body else '<div class="muted">No further detail was reported.</div>'}</div>
</details>"""


def _score_card(score: float, label: str, caption: str) -> str:
    colour = _status_var(score)
    return (
        '<div class="card"><div class="score">'
        f'<div class="num" style="color:{colour}">{score:.0f}</div>'
        f'<div><div class="lab">{_e(label)}</div><div class="sub">{_e(score_label(score))}. {_e(caption)}</div></div>'
        f'</div><div class="bar"><i style="width:{max(0.0, min(score, 100.0)):.0f}%;background:{colour}"></i></div></div>'
    )


def _dist(title: str, counts: Counter[str]) -> str:
    if not counts:
        return ""
    top = counts.most_common(8)
    peak = top[0][1] or 1
    rows = "".join(
        f'<div><span class="t" title="{_e(name)}"><i style="width:{n / peak * 100:.0f}%"></i><span>{_e(name)}</span></span>'
        f'<span class="n">{n}</span></div>'
        for name, n in top
    )
    return f'<div class="card"><h2>{_e(title)}</h2><div class="dist">{rows}</div></div>'


def _verdict(result: ScanResult, counts: dict[Severity, int]) -> tuple[str, str, str]:
    """(css class, headline, detail) in plain words."""
    crit, high, med = counts[Severity.CRITICAL], counts[Severity.HIGH], counts[Severity.MEDIUM]
    total = len(result.findings)
    if crit + high:
        n = crit + high
        head, cls = f"{n} Critical or High finding{'s need' if n != 1 else ' needs'} attention first.", "bad"
    elif med:
        head, cls = f"No Critical or High findings. {med} Medium finding{'s' if med != 1 else ''} to review.", "warn"
    elif total:
        head, cls = "No Critical, High or Medium findings. Only Low or Info notes remain.", ""
    else:
        head, cls = "No findings.", ""
    detail = ""
    if result.static_tool_issues:
        names = ", ".join(sorted(result.static_tool_issues))
        detail = f"Not everything ran ({names}), so a clean result does not prove the code is clean."
        cls = cls or "warn"
    return cls, head, detail


def _history_html(result: ScanResult) -> str:
    """Earlier scans of this same folder (not other projects), newest first."""
    try:
        from scanner.storage.history import ScanHistoryDB, default_db_path
        db_file = default_db_path()
        if not db_file.exists():
            return ""
        rows = [
            h for h in ScanHistoryDB(db_path=db_file).get_history(target_path=result.target_path, limit=8)
            if h.get("scan_id") != result.scan_id
        ][:5]
        if not rows:
            return ""
        items = "".join(
            f'<tr><td>{_e(str(h["timestamp"])[:16].replace("T", " "))}</td>'
            f'<td>{h["security_score"]:.0f}</td><td>{h["total_findings"]}</td></tr>'
            for h in rows
            if h.get("security_score") is not None
        )
    except Exception:
        return ""
    if not items:
        return ""
    return (
        '<div class="card" style="margin-top:14px"><h2>Earlier scans of this folder</h2>'
        '<table style="border-collapse:collapse;width:100%;font-size:.88rem">'
        '<tr class="muted" style="text-align:left"><th>Scanned</th><th>Security score</th><th>Findings</th></tr>'
        f'{items}</table>'
        '<div class="muted" style="font-size:.8rem;margin-top:6px">Scores from before the scoring formula changed '
        'are not comparable.</div></div>'
    )


def generate_html(result: ScanResult, output_path: Path, *, code_root: Path | None = None,
                  privacy_mode: PrivacyMode | str = PrivacyMode.STANDARD) -> None:
    """Render *result* to a self-contained HTML file at *output_path*.

    *code_root* is the scanned folder, given only by a caller that ran the scan itself: fix prompts may
    then read the code, the manifests and .aegisscan.toml. *privacy_mode* redacts the prompts."""
    root = result.target_path
    findings = sorted(
        result.findings,
        key=lambda f: (_SEV_ORDER.index(f.severity), _is_performance(f), -f.confidence, _rel_path(f, root), f.line_start),
    )
    by_sev = {s: sum(1 for f in findings if f.severity == s) for s in Severity}
    sec_score = result.security_score if result.security_score is not None else 0.0
    opt_score = result.optimization_score if result.optimization_score is not None else 0.0
    n_sec = sum(1 for f in findings if not _is_performance(f))
    n_perf = len(findings) - n_sec

    cls, head, detail = _verdict(result, by_sev)
    verdict = f'<div class="verdict {cls}" role="status">{_e(head)}' + (f"<small>{_e(detail)}</small>" if detail else "") + "</div>"
    issues = "".join(
        f'<div class="warnbox"><b>Incomplete:</b> {_e(tool)} {_e(reason)}. Findings from it are missing.</div>'
        for tool, reason in result.static_tool_issues.items()
    )

    first = [(i, f) for i, f in enumerate(findings) if not _is_performance(f)][:_FIX_FIRST]
    first_html = ""
    if first:
        items = "".join(
            f'<li><a href="#f-{i}">{_e(_display_title(f))}</a>'
            f'<div class="where">{_e(_SEV_NAME[f.severity].upper())} &middot; {_e(_rel_path(f, root))}:{f.line_start}</div></li>'
            for i, f in first
        )
        first_html = f'<h2>Fix these first</h2><ol class="first">{items}</ol>'

    cats = Counter(f.category for f in findings)
    owasp = Counter(o for f in findings for o in f.owasp)
    breakdown = _dist("By category", cats) + _dist("By OWASP Top 10 group", owasp)

    chips = "".join(
        f'<button type="button" class="chip" data-sevchip="{_SEV_NAME[s]}" aria-pressed="true">'
        f'{_e(_SEV_NAME[s].capitalize())} {by_sev[s]}</button>'
        for s in Severity if by_sev[s]
    )
    sources = sorted({f.rule_source for f in findings})
    source_opts = '<option value="all">All tools</option>' + "".join(f'<option value="{_e(s)}">{_e(s)}</option>' for s in sources)
    config = load_config(code_root) if code_root is not None else None
    cards = "".join(
        _finding_row(f, i, root, _fix_prompt(f, root, code_root, privacy_mode, config))
        for i, f in enumerate(findings)
    )
    tools = f"""
<div class="tools">
  {chips}
  <input type="search" id="q" placeholder="Search file, issue, CWE" aria-label="Search findings">
  <select id="kind" aria-label="Type"><option value="all">Security and performance</option><option value="security">Security</option><option value="performance">Performance</option></select>
  <select id="source" aria-label="Tool">{source_opts}</select>
  <button type="button" class="chip" id="expand" data-open="0">Expand all</button>
</div>
<p class="count" id="count" aria-live="polite"></p>""" if findings else ""
    listing = (
        f'{tools}<div id="list">{cards}</div><div class="empty" id="none" hidden>No finding matches these filters.</div>'
        if findings else '<div class="empty">No findings.</div>'
    )

    llm = f"{result.llm_model or 'n/a'} via {result.llm_provider}" if result.llm_provider else "not used"
    stamp = result.scan_timestamp
    when = (stamp if stamp.tzinfo else stamp.replace(tzinfo=timezone.utc)).astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    sev_counts = "".join(
        f'<div class="cnt-{_SEV_NAME[s]}"><b>{by_sev[s]}</b><span>{_e(_SEV_NAME[s])}</span></div>' for s in Severity
    )
    info = f"""
<details class="info" style="margin-top:28px">
  <summary>How this scan ran</summary>
  <dl class="kv">
    <dt>Tools that finished</dt><dd>{_e(", ".join(result.static_tools_run) or "none")}</dd>
    <dt>AI review</dt><dd>{_e(llm)}</dd>
    <dt>Files analysed</dt><dd>{result.files_analyzed} of {result.files_discovered} found</dd>
    <dt>Duplicates merged</dt><dd>{result.findings_deduplicated}</dd>
    <dt>Confirmed by two or more tools</dt><dd>{result.findings_corroborated}</dd>
    <dt>Hidden by the baseline</dt><dd>{result.findings_suppressed}</dd>
    <dt>Duration</dt><dd>{result.scan_duration_seconds:.1f} s</dd>
    <dt>Scan ID</dt><dd class="mono">{_e(result.scan_id)}</dd>
  </dl>
</details>"""

    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>AegisScan Report &mdash; {_e(Path(root).name or str(root))}</title>
<style>{CSS}</style>
</head>
<body>
<div class="wrap">
  <header class="top">
    <div><div class="brand">AegisScan Report</div><h1>{_e(Path(root).name or str(root))}</h1></div>
    <div class="meta"><span><b>Scanned</b> {_e(when)}</span><span><b>Files</b> {result.files_analyzed} analysed</span>
      <span><b>Took</b> {result.scan_duration_seconds:.1f} s</span>
      <button type="button" class="theme" id="theme">Light / dark</button></div>
  </header>

  {verdict}
  {issues}

  <div class="row">
    {_score_card(sec_score, "Security Score", f"{n_sec} security finding{'s' if n_sec != 1 else ''}")}
    {_score_card(opt_score, "Optimization Score", f"{n_perf} performance finding{'s' if n_perf != 1 else ''}")}
    <div class="card"><div class="counts">{sev_counts}</div>
      <div class="muted" style="font-size:.8rem;margin-top:10px;text-align:center">{len(findings)} findings in total. Scores are heuristic, not a guarantee.</div></div>
  </div>

  {first_html}
  <div class="two">{breakdown}</div>

  <h2>All findings</h2>
  {listing}
  {info}
  {_history_html(result)}
  <div class="foot">AegisScan &middot; scan {_e(result.scan_id[:8])} &middot; {_e(when)}</div>
</div>
<script>{JS}</script>
</body>
</html>"""
    output_path.write_text(page, encoding="utf-8")

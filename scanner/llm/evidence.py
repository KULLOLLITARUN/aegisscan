"""
Check an LLM finding's evidence against the code the model was shown (docs/LLM_EVIDENCE_DESIGN.md).

Nothing here calls a model or runs scanned code. A finding survives only when every line it quotes (source,
each step, sink) is found in code that was actually sent; it is then placed at the real sink line and carries
the path as ``flow`` steps. The CWE comes from AegisScan, not the model: it is assigned from the finding's
kind only when the real sink line contains a call of that kind (``SINK_HINTS``), and left empty otherwise,
because a wrong tag is worse than none.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from scanner.llm.schemas import FLOW_KINDS, LLMFindingDraft
from scanner.models.finding import FlowStep

MIN_QUOTE_CHARS = 8        # shorter quotes ("x = y", "if") match too many lines to prove anything

KIND_CWE: dict[str, str] = {
    "sql": "CWE-89", "command": "CWE-78", "code": "CWE-94", "path": "CWE-22", "ssrf": "CWE-918",
    "xss": "CWE-79", "redirect": "CWE-601", "deserialization": "CWE-502", "xxe": "CWE-611",
    "ldap": "CWE-90", "xpath": "CWE-643", "nosql": "CWE-943", "template": "CWE-1336",
    "access_control": "CWE-862",
}
# The same category names the static tools use, so the deduplicator and the UI treat them alike.
KIND_CATEGORY: dict[str, str] = {
    **dict.fromkeys(("sql", "command", "code", "ssrf", "xxe", "ldap", "xpath", "nosql", "template"), "injection"),
    "path": "path_traversal", "xss": "xss", "redirect": "redirect", "deserialization": "deserialization",
    "access_control": "access_control", "performance": "performance", "prompt_injection": "other",
}
# Words a sink line of each kind contains in some common language or library. They gate the CWE tag only: a
# finding whose sink matches none of them is kept, without a CWE.
SINK_HINTS: dict[str, re.Pattern] = {k: re.compile(p, re.IGNORECASE) for k, p in {
    "sql": r"execute|query|raw|cursor|prepare|\bselect\b|\binsert\b|\bupdate\b|\bdelete\b|\.exec\b|sql",
    "command": r"system|popen|subprocess|spawn|exec|shell|child_process|Process|Runtime|Command|passthru|proc_open",
    "code": r"\beval\b|\bexec\b|Function\s*\(|compile|\bvm\.|runIn|create_function|ScriptEngine|setTimeout|setInterval",
    "path": r"open|read|write|file|path|unlink|remove|rmdir|mkdir|copy|move|rename|\bfs\.|include|require|ServeFile|send_?file|stream|extract",
    "ssrf": r"request|fetch|urlopen|http|curl|axios|get\(|post\(|NewRequest|\.Do\(|Client|socket|connect",
    "xss": r"innerHTML|outerHTML|document\.write|\.html\(|dangerouslySetInnerHTML|render|echo|print|write|send|response|HtmlString|Html\.Raw|Markup|\|\s*safe|template",
    "redirect": r"redirect|Location",
    "deserialization": r"pickle|loads?\(|unserialize|ObjectInputStream|readObject|BinaryFormatter|yaml|Deserializ|XMLDecoder|Marshal|unmarshal",
    "xxe": r"xml|parse|DocumentBuilder|SAX|etree|lxml|XmlReader|XmlDocument",
    "ldap": r"ldap|search|DirContext",
    "xpath": r"xpath|evaluate|selectNodes|select_?single",
    "nosql": r"find|where|aggregate|mongo|collection",
    "template": r"render|Template|from_string|compile|Environment",
    "access_control": r".",
}.items()}


@dataclass(frozen=True)
class Shown:
    """Code that was sent to the model: a file, the first line number of the text, and the text as sent."""
    file_path: Path
    line_start: int
    text: str
    original: str = ""          # the same code before redaction, when it differs


@dataclass(frozen=True)
class Located:
    file_path: Path
    line: int
    text: str                   # the real line, from the original (unredacted) code


@dataclass(frozen=True)
class Verdict:
    ok: bool
    reason: str = ""
    sink: Located | None = None
    flow: tuple[FlowStep, ...] = ()
    cwe: tuple[str, ...] = ()
    category: str = ""


def _norm(s: str) -> str:
    return " ".join(s.split())


def locate(quote: str | None, shown: list[Shown]) -> Located | None:
    """Where the first meaningful line of *quote* appears in the shown code, or None.

    Whitespace is normalised on both sides. A quote whose first line is shorter than MIN_QUOTE_CHARS never
    matches. With several matches the first (in the order the code was shown) wins.
    """
    if not quote:
        return None
    first = next((_norm(ln) for ln in quote.splitlines() if _norm(ln)), "")
    if len(first) < MIN_QUOTE_CHARS:
        return None
    for s in shown:
        orig = (s.original or s.text).splitlines()
        for i, ln in enumerate(orig):
            if first in _norm(ln):
                return Located(s.file_path, s.line_start + i, ln.strip())
        if s.original and s.original != s.text:
            sent = s.text.splitlines()
            # A quote of redacted text ("[REDACTED]") is only placed when redaction kept the line count; a
            # private key block collapses to one line, after which the numbers would be wrong.
            if len(sent) == len(orig):
                for i, ln in enumerate(sent):
                    if first in _norm(ln):
                        return Located(s.file_path, s.line_start + i, orig[i].strip())
    return None


def _rel(path: Path, root: Path | None) -> str:
    if root is not None:
        try:
            return Path(path).resolve().relative_to(Path(root).resolve()).as_posix()
        except (ValueError, OSError):
            pass
    return Path(path).name


def verify(draft: LLMFindingDraft, shown: list[Shown], root: Path | None = None) -> Verdict:
    """Accept or reject a security finding on its quoted evidence. Performance and prompt-injection findings
    are not handled here (the auditor keeps its older evidence rule for them)."""
    kind = draft.kind
    if kind is None:
        return Verdict(False, "no recognised kind")
    if kind in ("performance", "prompt_injection"):
        return Verdict(False, f"{kind} is not checked here")
    sink = locate(draft.sink_code, shown)
    if sink is None:
        return Verdict(False, "sink not found in the code shown")
    source = locate(draft.source_code, shown) if draft.source_code else None
    if kind in FLOW_KINDS and source is None:
        return Verdict(False, "source not found in the code shown" if draft.source_code else "no source quoted")
    if kind == "access_control":
        if draft.source_code and source is None:
            return Verdict(False, "source not found in the code shown")
        if not draft.why_unsafe.strip():
            return Verdict(False, "no missing check named")
    steps: list[Located] = []
    for q in draft.path_code:
        loc = locate(q, shown)
        if loc is None:
            return Verdict(False, "a path step was not found in the code shown")
        steps.append(loc)
    flow: list[FlowStep] = []
    if source is not None:
        flow.append(FlowStep(file=_rel(source.file_path, root), line=source.line, role="source"))
    flow += [FlowStep(file=_rel(s.file_path, root), line=s.line, role="call") for s in steps]
    flow.append(FlowStep(file=_rel(sink.file_path, root), line=sink.line, role="sink"))
    cwe = (KIND_CWE[kind],) if SINK_HINTS[kind].search(sink.text) else ()
    return Verdict(True, sink=sink, flow=tuple(flow), cwe=cwe, category=KIND_CATEGORY[kind])

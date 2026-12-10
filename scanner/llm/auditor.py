"""
LLMAuditor — the V2 AI reasoning layer.

Pipeline per chunk:
  1. TriggerEngine decides if LLM should analyze this chunk
  2. Secret redactor scrubs sensitive values (plan §2 rule 8)
  3. Prompt is built with code + existing static findings as context
  4. ProviderManager sends to Groq
  5. JSON response is validated with Pydantic (LLMResponseSchema); Groq is asked for strict JSON
  6. On invalid JSON → one repair retry
  7. If the model asks for functions it was not shown (need_context), they are looked up in the
     repository's chunks and sent once, redacted and fenced like the chunk
  8. Each security finding's quoted source, path and sink are checked against the code that was sent
     (scanner/llm/evidence.py); a finding whose trace does not match is dropped
  9. Confidence bucketing applied (≥0.90 confirmed, etc.)
 10. Findings below SUPPRESSION_THRESHOLD are dropped (not in output by default)
 11. Surviving findings are returned as typed Finding objects

The auditor NEVER imports a provider directly — only ProviderManager.
"""
from __future__ import annotations

import json
import logging
import os
import re
import threading
from collections import Counter, defaultdict
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from pydantic import ValidationError

from scanner.llm.evidence import KIND_CWE, Shown, verify
from scanner.llm.prompts import MAX_CONTEXT_CHARS, REPAIR_PROMPT, SYSTEM_PROMPT, build_context_prompt, build_user_prompt
from scanner.llm.redactor import redact
from scanner.llm.schemas import RESPONSE_FORMAT, LLMFindingDraft, LLMResponseSchema
from scanner.llm.trigger import MAX_CHUNK_CHARS, TriggerEngine
from scanner.models.chunk import CodeChunk
from scanner.models.finding import Finding, Severity
from scanner.providers.manager import ProviderManager

log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Confidence bucketing thresholds (plan §4 V2)
# ---------------------------------------------------------------------------

#: Findings below this threshold are suppressed from output by default.
SUPPRESSION_THRESHOLD: float = 0.60

_CONFIDENCE_LABELS: list[tuple[float, str]] = [
    (0.90, "confirmed"),
    (0.75, "strong"),
    (0.60, "needs review"),
    (0.00, "suppressed"),
]

# Severity string → Severity enum  (LLM may return any casing)
_SEVERITY_MAP: dict[str, Severity] = {
    "critical": Severity.CRITICAL,
    "high":     Severity.HIGH,
    "medium":   Severity.MEDIUM,
    "low":      Severity.LOW,
    "info":     Severity.INFO,
}


def _confidence_label(confidence: float) -> str:
    for threshold, label in _CONFIDENCE_LABELS:
        if confidence >= threshold:
            return label
    return "suppressed"


_MIN_EVIDENCE_CHARS = 4     # shorter snippets ("x", "if") match too many lines to locate anything


def _locate_lines(draft: LLMFindingDraft, chunk: CodeChunk, texts: list[str]) -> tuple[int, int]:
    """File-absolute (line_start, line_end) for a finding the model reported.

    Models cannot count lines reliably (the prompt carries no line numbers), and they may answer
    relative to the chunk or to the file. A live benchmark run showed every finding in a file
    reported at line 2, which also let a wrongly placed LLM finding displace the correct static
    one in the deduplicator. So the evidence snippet is the source of truth: find its first line
    in the code, nearest the model's own hint if it appears more than once. Only when the snippet
    cannot be found do we fall back to the model's numbers, read as absolute if they fall inside
    the chunk's line range and as chunk-relative otherwise. The result is clamped to the chunk.
    """
    lo, hi = chunk.line_start, max(chunk.line_end, chunk.line_start)

    def clamp(n: int) -> int:
        return max(lo, min(n, hi))

    def as_absolute(n: int | None) -> int:
        if not n or n < 1:
            return lo
        if lo <= n <= hi:
            return n
        if n <= hi - lo + 1:
            return lo + n - 1          # chunk-relative
        return clamp(n)

    hint = as_absolute(draft.line_start)
    evidence = [ln.strip() for ln in (draft.evidence or "").splitlines() if ln.strip()]
    if evidence and len(evidence[0]) >= _MIN_EVIDENCE_CHARS:
        for text in texts:
            hits = [i for i, ln in enumerate(text.splitlines()) if evidence[0] in ln]
            if hits:
                start = clamp(lo + min(hits, key=lambda i: abs(lo + i - hint)))
                return start, clamp(start + len(evidence) - 1)

    start = hint
    end = as_absolute(draft.line_end) if draft.line_end and draft.line_end != draft.line_start else start
    return start, max(start, end)


# Room for gpt-oss's reasoning tokens as well as the JSON answer (they share the completion budget).
MAX_TOKENS = 4096
_CONTEXT_PER_NAME = 4            # definitions plus callers sent for one requested name


class ContextIndex:
    """Functions of the scanned repository, for answering ``need_context``. Built from the chunks the scan
    already made: nothing is read or run beyond them."""

    def __init__(self, chunks: list[CodeChunk]) -> None:
        self._chunks = [c for c in chunks if c.code.strip() and len(c.code) <= MAX_CHUNK_CHARS]
        self._by_name: dict[str, list[CodeChunk]] = defaultdict(list)
        for c in self._chunks:
            if c.symbol_name and c.symbol_type in ("function", "method"):
                self._by_name[c.symbol_name].append(c)

    def lookup(self, name: str, asking: CodeChunk) -> list[CodeChunk]:
        """Up to two definitions of *name*, then up to two functions that call it (never the asking chunk)."""
        defs = [c for c in self._by_name.get(name, []) if c is not asking][:2]
        call = re.compile(rf"(?<![\w$]){re.escape(name)}\s*\(")
        callers = [c for c in self._chunks
                   if c is not asking and c not in defs and c.symbol_type in ("function", "method") and call.search(c.code)]
        return (defs + callers[:2])[:_CONTEXT_PER_NAME]


def _max_workers() -> int:
    """Worker threads for the LLM pass (env AEGISSCAN_LLM_WORKERS, default 4)."""
    try:
        return max(1, int(os.environ.get("AEGISSCAN_LLM_WORKERS", "4")))
    except ValueError:
        return 4


class LLMAuditor:
    """
    Orchestrates the LLM reasoning pass for a set of code chunks.

    Usage::

        auditor = LLMAuditor()
        llm_findings = auditor.analyze_chunks(chunks, static_findings, deep=False)
    """

    def __init__(
        self,
        provider_manager: ProviderManager | None = None,
        privacy_mode: str = "standard",
        generate_patches: bool = False,
        root: Path | None = None,
    ) -> None:
        self._manager = provider_manager or ProviderManager()
        self._trigger = TriggerEngine()
        self._privacy_mode = privacy_mode
        self._generate_patches = generate_patches
        self._root = root                       # scanned folder: flow steps are written relative to it
        self._index: ContextIndex | None = None
        # Evidence telemetry: findings dropped because their trace did not match, by reason, and context rounds
        self.dropped: Counter[str] = Counter()
        self.context_rounds = 0
        # JSON-contract telemetry (plan section 7): responses valid first try / after repair / never
        self._json_lock = threading.Lock()
        self.json_valid_count = 0
        self.json_repaired_count = 0
        self.json_failed_count = 0

    def _record_json(self, attr: str) -> None:
        with self._json_lock:
            setattr(self, attr, getattr(self, attr) + 1)

    @property
    def is_available(self) -> bool:
        return self._manager.is_available

    def analyze_chunks(
        self,
        chunks: list[CodeChunk],
        static_findings: list[Finding],
        deep: bool = False,
        progress: Callable[[int, int], None] | None = None,
    ) -> list[Finding]:
        """
        Run the LLM over triggered chunks and return new/enriched findings.

        Returns [] immediately if no provider is configured (graceful degradation).
        """
        if not self.is_available:
            log.info("LLMAuditor: no provider available — skipping LLM pass")
            return []

        all_llm_findings: list[Finding] = []
        suppressed = 0
        self._index = ContextIndex(chunks)

        work: list[tuple[CodeChunk, list[Finding]]] = []
        for chunk in chunks:
            if self._trigger.should_analyze(chunk, static_findings, deep=deep):
                work.append((chunk, self._trigger.get_chunk_findings(chunk, static_findings)))
        triggered = len(work)
        skipped = len(chunks) - triggered

        done = 0
        done_lock = threading.Lock()

        def _tick() -> None:
            nonlocal done
            if progress is None:
                return
            with done_lock:
                done += 1
                current = done
            try:
                progress(current, triggered)
            except Exception:  # a UI callback must never break the scan
                log.debug("progress callback failed", exc_info=True)

        def _process(item: tuple[CodeChunk, list[Finding]]) -> tuple[list[Finding], int]:
            chunk, chunk_static = item
            findings = self._analyze_one(chunk, chunk_static)
            kept = [f for f in findings if f.confidence >= SUPPRESSION_THRESHOLD]
            if self._generate_patches:
                from scanner.llm.patcher import generate_patch_for_finding
                for f in kept:
                    if f.severity in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM):
                        f.fix_patch = generate_patch_for_finding(f, self._manager, self._privacy_mode)
            _tick()
            return kept, len(findings) - len(kept)

        # Chunks are independent, so overlap the network waits. Pacing is still
        # enforced globally by the ProviderManager's (thread-safe) rate limiter.
        workers = max(1, min(_max_workers(), len(work)))
        if workers == 1:
            results = [_process(item) for item in work]
        else:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                results = list(pool.map(_process, work))   # map preserves chunk order
        for kept, n_suppressed in results:
            all_llm_findings.extend(kept)
            suppressed += n_suppressed

        log.info(
            "LLMAuditor: %d chunks triggered, %d skipped, %d LLM findings kept, %d suppressed, "
            "%d dropped for evidence that did not match, %d context round(s)",
            triggered, skipped, len(all_llm_findings), suppressed, sum(self.dropped.values()), self.context_rounds,
        )
        return all_llm_findings

    # ------------------------------------------------------------------
    # Internal: analyze a single chunk
    # ------------------------------------------------------------------

    def _analyze_one(
        self,
        chunk: CodeChunk,
        static_findings: list[Finding],
    ) -> list[Finding]:
        """Analyze one chunk — returns validated Finding objects."""

        # Step 1: redact before transmission (plan §2 rule 8)
        redacted_code = redact(chunk.code, mode=self._privacy_mode)
        shown = [Shown(chunk.file_path, chunk.line_start, redacted_code, chunk.code)]

        # Step 2: build messages
        user_msg = build_user_prompt(chunk, static_findings, redacted_code, self._privacy_mode)
        messages = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user",   "content": user_msg},
        ]

        # Step 3: call provider, then parse + validate JSON (with one repair retry)
        response = self._manager.complete(messages, max_tokens=MAX_TOKENS, temperature=0.0,
                                          response_format=RESPONSE_FORMAT)
        if not response.content:
            return []
        parsed = self._parse_response(response.content, messages)
        if parsed is None:
            return []

        # Step 4: one round of requested context (functions the model was not shown)
        if parsed.need_context and self._index is not None:
            pieces, missing, extra = self._context_for(parsed.need_context, chunk)
            follow = messages + [{"role": "assistant", "content": response.content},
                                 {"role": "user", "content": build_context_prompt(pieces, missing, self._privacy_mode)}]
            with self._json_lock:
                self.context_rounds += 1
            second = self._manager.complete(follow, max_tokens=MAX_TOKENS, temperature=0.0,
                                            response_format=RESPONSE_FORMAT)
            reparsed = self._parse_response(second.content, follow) if second.content else None
            if reparsed is not None:
                parsed, response = reparsed, second
                shown += extra

        # Step 5: convert drafts → Finding (security findings only when their evidence matches)
        findings: list[Finding] = []
        for draft in parsed.findings:
            finding = self._draft_to_finding(
                draft=draft,
                chunk=chunk,
                provider=response.provider,
                model=response.model,
                sent_code=redacted_code,
                shown=shown,
                root=self._root,
                dropped=self._note_drop,
            )
            if finding is not None:
                findings.append(finding)

        return findings

    def _note_drop(self, reason: str) -> None:
        with self._json_lock:
            self.dropped[reason] += 1

    def _context_for(self, names: list[str], chunk: CodeChunk) -> tuple[list[tuple[str, int, int, str]], list[str], list[Shown]]:
        """Look up the requested functions; redact each piece; stay within MAX_CONTEXT_CHARS."""
        assert self._index is not None
        pieces: list[tuple[str, int, int, str]] = []
        shown: list[Shown] = []
        missing: list[str] = []
        used = 0
        seen: set[int] = set()
        for name in names:
            found = self._index.lookup(name, chunk)
            if not found:
                missing.append(name)
            for c in found:
                if id(c) in seen:
                    continue
                text = redact(c.code, mode=self._privacy_mode)
                if used + len(text) > MAX_CONTEXT_CHARS:
                    break
                seen.add(id(c))
                used += len(text)
                label = f"{c.file_path.name}: {c.symbol_type or 'code'} {c.symbol_name or ''}".strip()
                pieces.append((label, c.line_start, c.line_end, text))
                shown.append(Shown(c.file_path, c.line_start, text, c.code))
        return pieces, missing, shown

    def _parse_response(
        self,
        content: str,
        messages: list[dict],
    ) -> LLMResponseSchema | None:
        """Parse JSON response with one repair retry on failure."""

        def _try_parse(text: str) -> LLMResponseSchema | None:
            text = text.strip()
            # Strip markdown code fences if present
            if text.startswith("```"):
                lines = text.splitlines()
                text = "\n".join(
                    ln for ln in lines
                    if not ln.strip().startswith("```")
                )
            try:
                data = json.loads(text)
                return LLMResponseSchema.model_validate(data)
            except (json.JSONDecodeError, ValidationError) as exc:
                log.debug("JSON parse failed: %s", exc)
                return None

        result = _try_parse(content)
        if result is not None:
            self._record_json("json_valid_count")
            return result

        # One repair attempt
        log.debug("LLM returned invalid JSON — sending repair prompt")
        repair_messages = messages + [
            {"role": "assistant", "content": content},
            {"role": "user",      "content": REPAIR_PROMPT},
        ]
        repair_response = self._manager.complete(repair_messages, max_tokens=1024, temperature=0.0)
        if not repair_response.content:
            self._record_json("json_failed_count")
            return None

        result = _try_parse(repair_response.content)
        if result is None:
            self._record_json("json_failed_count")
            log.warning("LLM repair attempt failed — skipping chunk")
        else:
            self._record_json("json_repaired_count")
        return result

    @staticmethod
    def _draft_to_finding(
        draft: LLMFindingDraft,
        chunk: CodeChunk,
        provider: str,
        model: str,
        sent_code: str | None = None,
        shown: list[Shown] | None = None,
        root: Path | None = None,
        dropped: Callable[[str], None] | None = None,
    ) -> Finding | None:
        """Convert a validated LLMFindingDraft into a Finding.

        A security finding (a ``kind`` with a CWE, see scanner/llm/evidence.py) is kept only when its quoted
        source, path and sink are found in *shown*, the code that was sent; it is placed at the real sink line
        and carries the path as ``flow``. A finding with no recognised kind is dropped, except a performance
        remark or a prompt-injection attempt, which keep the older rule: *sent_code* is the (redacted) text
        the model saw, and the evidence it quotes is matched against that first, then the original chunk.
        """
        def drop(reason: str) -> None:
            log.debug("LLM finding dropped (%s): %s", reason, draft.issue_type)
            if dropped is not None:
                dropped(reason)

        severity = _SEVERITY_MAP.get(draft.severity, Severity.LOW)
        if draft.kind in KIND_CWE:
            verdict = verify(draft, shown or [Shown(chunk.file_path, chunk.line_start, sent_code or chunk.code, chunk.code)], root)
            if not verdict.ok or verdict.sink is None:
                drop(verdict.reason)
                return None
            why = f" Why it is not safe: {draft.why_unsafe.strip()}" if draft.why_unsafe.strip() else ""
            try:
                return Finding(
                    file_path=verdict.sink.file_path, issue_type=draft.issue_type, category=verdict.category,
                    severity=severity, confidence=draft.confidence, line_start=verdict.sink.line,
                    line_end=verdict.sink.line, evidence=verdict.sink.text, explanation=(draft.explanation + why).strip(),
                    suggested_fix=draft.suggested_fix, rule_source="llm", provider=provider, model=model,
                    cwe=list(verdict.cwe), flow=list(verdict.flow),
                )
            except Exception as exc:
                log.debug("Failed to build Finding from draft: %s", exc)
                return None
        prompt_injection = draft.kind == "prompt_injection" or (
            draft.kind is None and draft.category == "other" and "prompt injection" in draft.issue_type.lower())
        if not (prompt_injection or draft.kind == "performance" or (draft.kind is None and draft.category == "performance")):
            drop("no recognised kind" if draft.kind is None else f"{draft.kind} is not reported by the LLM")
            return None
        if not draft.evidence and draft.sink_code:
            draft = draft.model_copy(update={"evidence": draft.sink_code})
        category = "other" if prompt_injection else "performance"
        line_start, line_end = _locate_lines(
            draft, chunk, [sent_code, chunk.code] if sent_code else [chunk.code],
        )
        label = _confidence_label(draft.confidence)
        log.debug(
            "LLM finding: %s | %s | confidence %.0f%% (%s)",
            draft.issue_type, severity.value, draft.confidence * 100, label,
        )

        try:
            return Finding(
                file_path=chunk.file_path,
                issue_type=draft.issue_type,
                category=category,
                severity=severity,
                confidence=draft.confidence,
                line_start=line_start,
                line_end=line_end,
                evidence=draft.evidence or chunk.code[:300],
                explanation=draft.explanation,
                suggested_fix=draft.suggested_fix,
                rule_source="llm",
                provider=provider,
                model=model,
            )
        except Exception as exc:
            log.debug("Failed to build Finding from draft: %s", exc)
            return None

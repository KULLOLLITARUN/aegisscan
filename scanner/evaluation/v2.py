"""
Benchmark v2 evaluator (see docs/BENCHMARK_SPEC.md).

Pure scoring of scanner findings against human labels. No scanning and no I/O beyond reading the
label files, so it is cheap to test.

Outcomes are counted per *location* (a labelled region), not per line or per finding:

  * vulnerable label matched by a finding           -> TP
  * vulnerable label with no matching finding       -> FN
  * not_vulnerable label matched by a finding       -> FP location
  * not_vulnerable label with no matching finding   -> TN

  TPR = TP / (TP + FN)        FPR = FP locations / (FP locations + TN)
  OWASP score = TPR - FPR     precision = TP / (TP + FP findings)

Only ``certain`` labels with a ``vulnerable`` / ``not_vulnerable`` verdict count (``unsure`` and,
unless asked, ``probable`` are reported separately). Extra findings on an already matched label are
duplicates, counted separately, not as false positives. Findings landing in a ``full``-scope file
but on no label are unlabelled findings: they lower precision but have no clean location, so they
do not enter FPR.

Single results carry Wilson intervals. Whether one scanner version beat another is judged with a
paired bootstrap over locations (``paired_bootstrap``), never by comparing two Wilson intervals.
"""
from __future__ import annotations

import hashlib
import json
import math
import random
from collections import defaultdict
from collections.abc import Callable, Iterable, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path

VERDICTS = ("vulnerable", "not_vulnerable", "unsure")
CONFIDENCES = ("certain", "probable")
WORKFLOWS = ("two-reviewer", "single-labeller")
MIN_SAMPLES = 30   # a language or CWE with fewer labelled locations than this is "too few to judge"

_LANGUAGES = {
    ".py": "python", ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".java": "java", ".go": "go",
    ".php": "php", ".cs": "csharp", ".rb": "ruby", ".kt": "kotlin", ".c": "c", ".cpp": "cpp",
}


def language_of(path: str) -> str:
    return _LANGUAGES.get(Path(path).suffix.lower(), "other")


# --------------------------------------------------------------------------- labels
@dataclass(frozen=True)
class V2Label:
    id: str
    file: str                 # "<source>/<path inside the source>"
    line_start: int
    line_end: int
    verdict: str
    confidence: str
    cwe: str | None = None
    category: str = ""
    reachable: bool = True
    note: str = ""

    @property
    def language(self) -> str:
        return language_of(self.file)

    @property
    def primary(self) -> bool:
        """Counts towards the primary metrics (certain, decided)."""
        return self.verdict in ("vulnerable", "not_vulnerable") and self.confidence == "certain"


@dataclass
class LabelSet:
    files: dict[str, tuple[str, list[V2Label]]] = field(default_factory=dict)   # key -> (scope, labels)
    line_tolerance: int = 1
    workflows: set[str] = field(default_factory=set)
    authored_scanner: set[bool | None] = field(default_factory=set)
    unresolved_disputes: int = 0
    excluded_ai_draft: int = 0
    sources: list[str] = field(default_factory=list)
    freezes: list[dict] = field(default_factory=list)   # frozen bundles read (hash-checked)

    @property
    def labels(self) -> list[V2Label]:
        return [lab for _, labs in self.files.values() for lab in labs]

    def disclosures(self) -> list[str]:
        """Statements every report built on this label set must carry."""
        out: list[str] = []
        if "single-labeller" in self.workflows or not self.workflows:
            out.append("single-labeller: labels not independently verified")
        if True in self.authored_scanner:
            out.append("labeller also authored the scanner")
        elif None in self.authored_scanner:
            out.append("labeller authorship of the scanner not recorded")
        if self.unresolved_disputes:
            out.append(f"{self.unresolved_disputes} unresolved reviewer disputes frozen as unsure and excluded")
        if self.excluded_ai_draft:
            out.append(f"{self.excluded_ai_draft} AI-drafted labels excluded")
        return out


def _label_files(paths: Iterable[Path]) -> list[Path]:
    out: list[Path] = []
    for p in paths:
        out.extend(sorted(p.glob("*.json")) if p.is_dir() else [p])
    return out


def _verified(path: Path) -> dict:
    """Read a label file. A frozen bundle (it has a ``freeze`` header) must match its ``.sha256`` sidecar."""
    raw = path.read_bytes()
    data = json.loads(raw.decode("utf-8"))
    if "freeze" in data:
        sidecar = path.with_suffix(".sha256")
        if not sidecar.exists():
            raise ValueError(f"{path.name}: frozen label file has no .sha256 record; refusing to score it")
        expected = sidecar.read_text(encoding="utf-8").split()[0]
        if hashlib.sha256(raw).hexdigest() != expected:
            raise ValueError(f"{path.name}: frozen label file was modified after it was frozen; refusing to score it")
    return data


def load_labels(paths: Iterable[Path]) -> LabelSet:
    """Read one or more v2 label files (or directories of them) into a LabelSet.

    A file is either one source's labels or a frozen bundle holding several (see
    ``scanner.annotation.freeze``). Frozen bundles are hash-checked. Files whose labeller is
    ``ai-draft`` are skipped and counted: a person decides every label.
    """
    ls = LabelSet()
    for path in _label_files(paths):
        data = _verified(path)
        if "freeze" in data:
            ls.freezes.append(data["freeze"] | {"file": path.name})
        for src in (data["sources"] if "sources" in data else [data]):
            _add_source(ls, path, src)
    ids = [lab.id for lab in ls.labels]
    if len(ids) != len(set(ids)):
        dup = sorted({i for i in ids if ids.count(i) > 1})
        raise ValueError(f"duplicate label ids: {dup[:5]}")
    return ls


def _add_source(ls: LabelSet, path: Path, data: dict) -> None:
    source = data["source"]
    if str(data.get("labeller", "")).strip().lower() == "ai-draft":
        ls.excluded_ai_draft += sum(len(f.get("labels", [])) for f in data.get("files", []))
        return
    ls.sources.append(source)
    ls.line_tolerance = int(data.get("line_tolerance", ls.line_tolerance))
    ls.workflows.add(data.get("workflow", "single-labeller"))
    ls.authored_scanner.add(data.get("labeller_authored_scanner"))
    ls.unresolved_disputes += data.get("unresolved_disputes", 0)
    for entry in data.get("files", []):
        key = f"{source}/{entry['path']}"
        if key in ls.files:
            raise ValueError(f"{path}: {key} is labelled in more than one file")
        scope = entry.get("scope", "full")
        if scope not in ("full", "partial"):
            raise ValueError(f"{path}: bad scope {scope!r} for {key}")
        labels: list[V2Label] = []
        for lab in entry.get("labels", []):
            if lab["verdict"] not in VERDICTS:
                raise ValueError(f"{path}: bad verdict {lab['verdict']!r} for {lab.get('id')}")
            if lab.get("confidence", "certain") not in CONFIDENCES:
                raise ValueError(f"{path}: bad confidence for {lab.get('id')}")
            labels.append(V2Label(
                id=lab["id"], file=key,
                line_start=int(lab["lines"][0]), line_end=int(lab["lines"][1]),
                verdict=lab["verdict"], confidence=lab.get("confidence", "certain"),
                cwe=lab.get("cwe"), category=lab.get("category", ""),
                reachable=bool(lab.get("reachable", True)), note=lab.get("note", ""),
            ))
        ls.files[key] = (scope, labels)


# --------------------------------------------------------------------------- findings
@dataclass(frozen=True)
class Hit:
    """A scanner finding reduced to what scoring needs. ``file`` is "<source>/<relative path>"."""
    file: str
    line_start: int
    line_end: int
    cwe: tuple[str, ...] = ()
    category: str = ""
    confidence: float = 0.5
    rule_source: str = ""


def _norm_cwe(value: str) -> str:
    v = value.strip().upper()
    return v if v.startswith("CWE-") else f"CWE-{v}"


def compatible(hit: Hit, label: V2Label) -> bool:
    """CWE overlap when both sides name a CWE, otherwise equal category (or no category on the label)."""
    if label.cwe and hit.cwe:
        return _norm_cwe(label.cwe) in {_norm_cwe(c) for c in hit.cwe}
    if not label.category:
        return True
    return hit.category.strip().lower() == label.category.strip().lower()


def _overlaps(hit: Hit, label: V2Label, tol: int) -> bool:
    return hit.line_start <= label.line_end + tol and hit.line_end >= label.line_start - tol


# --------------------------------------------------------------------------- statistics
def wilson(successes: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """Wilson score interval for a proportion. (0, 1) when n == 0 (nothing is known)."""
    if n <= 0:
        return (0.0, 1.0)
    p = successes / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def _rate(num: int, den: int) -> float | None:
    return num / den if den else None


@dataclass(frozen=True)
class Outcome:
    """What happened at one primary location. ``positive`` = labelled vulnerable."""
    label_id: str
    source: str
    language: str
    cwe: str
    category: str
    positive: bool
    flagged: bool


@dataclass
class Rate:
    value: float | None
    low: float
    high: float
    num: int
    den: int

    @classmethod
    def of(cls, num: int, den: int) -> Rate:
        lo, hi = wilson(num, den)
        return cls(_rate(num, den), round(lo, 4), round(hi, 4), num, den)


def _counts(outcomes: Sequence[Outcome]) -> tuple[int, int, int, int]:
    tp = sum(o.positive and o.flagged for o in outcomes)
    fn = sum(o.positive and not o.flagged for o in outcomes)
    fp = sum((not o.positive) and o.flagged for o in outcomes)
    tn = sum((not o.positive) and not o.flagged for o in outcomes)
    return tp, fn, fp, tn


def _score(outcomes: Sequence[Outcome]) -> tuple[float | None, float | None, float | None]:
    tp, fn, fp, tn = _counts(outcomes)
    tpr, fpr = _rate(tp, tp + fn), _rate(fp, fp + tn)
    return tpr, fpr, (tpr - fpr if tpr is not None and fpr is not None else None)


@dataclass
class Breakdown:
    locations: int
    tp: int
    fn: int
    fp: int
    tn: int
    tpr: Rate
    fpr: Rate
    owasp_score: float | None
    too_few: bool


def _breakdown(outcomes: Sequence[Outcome]) -> Breakdown:
    tp, fn, fp, tn = _counts(outcomes)
    _, _, score = _score(outcomes)
    return Breakdown(
        locations=len(outcomes), tp=tp, fn=fn, fp=fp, tn=tn,
        tpr=Rate.of(tp, tp + fn), fpr=Rate.of(fp, fp + tn),
        owasp_score=None if score is None else round(score, 4),
        too_few=len(outcomes) < MIN_SAMPLES,
    )


# --------------------------------------------------------------------------- evaluation
@dataclass
class V2Metrics:
    tp: int
    fn: int
    fp_locations: int
    tn: int
    fp_findings: int            # findings on not_vulnerable labels plus unlabelled findings
    unlabelled_findings: int
    duplicate_findings: int
    excluded_findings: int      # findings on unsure / probable-only labels
    excluded_unsure: int        # labels
    excluded_probable: int      # labels
    not_reachable: int          # primary labels marked not reachable (reported, still counted)
    tpr: Rate
    fpr: Rate
    precision: Rate
    owasp_score: float | None
    by_cwe: dict[str, Breakdown]
    by_language: dict[str, Breakdown]
    by_source: dict[str, Breakdown]
    outcomes: list[Outcome]
    missed: list[str]
    false_positive_items: list[str]
    disclosures: list[str]
    include_probable: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


def evaluate_v2(
    hits: Iterable[Hit],
    labels: LabelSet,
    *,
    include_probable: bool = False,
    scanned_sources: set[str] | None = None,
    file_filter: Callable[[str], bool] | None = None,
) -> V2Metrics:
    """Score *hits* against *labels*. ``scanned_sources`` limits scoring to sources that were scanned
    (a source with labels that was never scanned would otherwise count as all misses). ``file_filter`` takes a
    "<source>/<path>" key and drops files it rejects (for example, files a tool cannot read): their labels leave
    the denominators and their findings are ignored, so an unsupported file is never a miss."""
    tol = labels.line_tolerance

    def in_play(lab: V2Label) -> bool:
        if scanned_sources is not None and lab.file.split("/", 1)[0] not in scanned_sources:
            return False
        return lab.verdict in ("vulnerable", "not_vulnerable") and (include_probable or lab.confidence == "certain")

    primary: dict[str, list[V2Label]] = {}
    other: dict[str, list[V2Label]] = {}
    scopes: dict[str, str] = {}
    for key, (scope, labs) in labels.files.items():
        if scanned_sources is not None and key.split("/", 1)[0] not in scanned_sources:
            continue
        if file_filter is not None and not file_filter(key):
            continue
        scopes[key] = scope
        primary[key] = [lab for lab in labs if in_play(lab)]
        other[key] = [lab for lab in labs if not in_play(lab)]

    matched: dict[str, Hit] = {}          # vulnerable label id -> the finding that took it
    flagged_clean: set[str] = set()
    fp_findings = unlabelled = duplicates = excluded_findings = 0
    fp_items: list[str] = []

    for h in sorted(hits, key=lambda x: (-x.confidence, x.file, x.line_start)):
        if h.file not in scopes:
            continue
        near = [lab for lab in primary[h.file] if _overlaps(h, lab, tol) and compatible(h, lab)]
        vuln = [lab for lab in near if lab.verdict == "vulnerable"]
        if vuln:
            fresh = [lab for lab in vuln if lab.id not in matched]
            if fresh:
                for lab in fresh:
                    matched[lab.id] = h
            else:
                duplicates += 1
            continue
        clean = [lab for lab in near if lab.verdict == "not_vulnerable"]
        if clean:
            fp_findings += 1
            flagged_clean.update(lab.id for lab in clean)
            fp_items.append(f"{h.file}:{h.line_start} [{h.rule_source}] on clean location {clean[0].id}")
            continue
        if any(_overlaps(h, lab, tol) for lab in other[h.file]):
            excluded_findings += 1
            continue
        if scopes[h.file] == "full":
            fp_findings += 1
            unlabelled += 1
            fp_items.append(f"{h.file}:{h.line_start} [{h.rule_source}] unlabelled")

    outcomes: list[Outcome] = []
    missed: list[str] = []
    for key, labs in primary.items():
        for lab in labs:
            positive = lab.verdict == "vulnerable"
            flagged = lab.id in matched if positive else lab.id in flagged_clean
            outcomes.append(Outcome(lab.id, key.split("/", 1)[0], lab.language, lab.cwe or "unknown",
                                    lab.category or "unknown", positive, flagged))
            if positive and not flagged:
                missed.append(f"{key}:{lab.line_start} {lab.cwe or lab.category}: {lab.note}")

    tp, fn, fp_loc, tn = _counts(outcomes)
    tpr_rate, fpr_rate = Rate.of(tp, tp + fn), Rate.of(fp_loc, fp_loc + tn)
    _, _, score = _score(outcomes)

    def group(attr: str) -> dict[str, Breakdown]:
        buckets: dict[str, list[Outcome]] = defaultdict(list)
        for o in outcomes:
            buckets[getattr(o, attr)].append(o)
        return {k: _breakdown(v) for k, v in sorted(buckets.items())}

    all_labels = [lab for key in scopes for lab in labels.files[key][1]]
    played = {lab.id for key in primary for lab in primary[key]}
    return V2Metrics(
        tp=tp, fn=fn, fp_locations=fp_loc, tn=tn,
        fp_findings=fp_findings, unlabelled_findings=unlabelled,
        duplicate_findings=duplicates, excluded_findings=excluded_findings,
        excluded_unsure=sum(lab.verdict == "unsure" for lab in all_labels),
        excluded_probable=sum(
            lab.verdict != "unsure" and lab.confidence == "probable" and lab.id not in played for lab in all_labels
        ),
        not_reachable=sum(not lab.reachable for key in primary for lab in primary[key]),
        tpr=tpr_rate, fpr=fpr_rate, precision=Rate.of(tp, tp + fp_findings),
        owasp_score=None if score is None else round(score, 4),
        by_cwe=group("cwe"), by_language=group("language"), by_source=group("source"),
        outcomes=outcomes, missed=missed, false_positive_items=fp_items,
        disclosures=labels.disclosures(), include_probable=include_probable,
    )


# --------------------------------------------------------------------------- comparing versions
def _pct(sorted_values: list[float], q: float) -> float:
    idx = min(len(sorted_values) - 1, max(0, int(round(q * (len(sorted_values) - 1)))))
    return sorted_values[idx]


def _delta(new: float | None, old: float | None) -> float | None:
    return None if new is None or old is None else new - old


@dataclass
class DiffInterval:
    metric: str
    difference: float | None       # new - old, on the original sample
    low: float | None
    high: float | None
    significant: bool              # the interval excludes zero
    resamples_used: int


def paired_bootstrap(
    old: Sequence[Outcome],
    new: Sequence[Outcome],
    *,
    resamples: int = 10_000,
    seed: int = 0,
) -> dict[str, DiffInterval]:
    """95% interval for the change (new - old) in TPR, FPR and TPR - FPR.

    The same locations are scored under both versions and resampled together (with replacement),
    so the interval reflects the paired change, not two independent proportions. Only locations
    present in both runs are used. A resample where a rate is undefined (no positives, or no clean
    locations) is skipped for that metric.
    """
    old_by = {o.label_id: o for o in old}
    pairs = [(old_by[o.label_id], o) for o in new if o.label_id in old_by]
    if not pairs:
        raise ValueError("no locations in common between the two runs")
    rng = random.Random(seed)
    n = len(pairs)
    base_old, base_new = _score([a for a, _ in pairs]), _score([b for _, b in pairs])
    diffs: dict[str, list[float]] = {"tpr": [], "fpr": [], "owasp_score": []}
    for _ in range(resamples):
        sample = [pairs[rng.randrange(n)] for _ in range(n)]
        s_old, s_new = _score([a for a, _ in sample]), _score([b for _, b in sample])
        for i, name in enumerate(("tpr", "fpr", "owasp_score")):
            delta = _delta(s_new[i], s_old[i])
            if delta is not None:
                diffs[name].append(delta)
    out: dict[str, DiffInterval] = {}
    for i, name in enumerate(("tpr", "fpr", "owasp_score")):
        vals = sorted(diffs[name])
        point = _delta(base_new[i], base_old[i])
        if not vals:
            out[name] = DiffInterval(name, point, None, None, False, 0)
            continue
        lo, hi = _pct(vals, 0.025), _pct(vals, 0.975)
        out[name] = DiffInterval(name, None if point is None else round(point, 4),
                                 round(lo, 4), round(hi, 4), lo > 0 or hi < 0, len(vals))
    return out


def outcomes_from_dict(rows: Iterable[dict]) -> list[Outcome]:
    return [Outcome(**r) for r in rows]


# --------------------------------------------------------------------------- report
def _fmt(rate: Rate) -> str:
    if rate.value is None:
        return "n/a"
    return f"{rate.value:.1%} ({rate.low:.1%}-{rate.high:.1%}, {rate.num}/{rate.den})"


def render_markdown(
    m: V2Metrics,
    *,
    title: str = "Benchmark v2 report",
    meta: dict[str, str] | None = None,
    comparison: dict[str, DiffInterval] | None = None,
) -> str:
    """Markdown report. Disclosures come first and are never omitted."""
    lines = [f"# {title}", ""]
    if m.disclosures:
        lines += ["> **Read with these limits:**"] + [f"> - {d}" for d in m.disclosures] + [""]
    if meta:
        lines += [f"- {k}: {v}" for k, v in meta.items()] + [""]
    score = "n/a" if m.owasp_score is None else f"{m.owasp_score:+.3f}"
    lines += [
        "## Headline (each figure shown separately, 95% Wilson interval)",
        "",
        "| Metric | Value |", "|---|---|",
        f"| TPR (recall) | {_fmt(m.tpr)} |",
        f"| FPR (clean locations flagged) | {_fmt(m.fpr)} |",
        f"| Precision | {_fmt(m.precision)} |",
        f"| TPR - FPR (OWASP score) | {score} |",
        "",
        f"Locations: {m.tp} TP, {m.fn} FN, {m.fp_locations} FP, {m.tn} TN. "
        f"Findings: {m.fp_findings} false positive ({m.unlabelled_findings} on unlabelled code), "
        f"{m.duplicate_findings} duplicates, {m.excluded_findings} on excluded labels.",
        f"Excluded from the primary metrics: {m.excluded_unsure} unsure, {m.excluded_probable} probable"
        f"{' (probable included in this run)' if m.include_probable else ''}. "
        f"{m.not_reachable} counted locations are marked not reachable.",
        "",
    ]
    if comparison:
        lines += ["## Change since the previous run (paired bootstrap, 95%)", "",
                  "| Metric | Change | Interval | Excludes zero |", "|---|---|---|---|"]
        for d in comparison.values():
            if d.difference is None or d.low is None:
                lines.append(f"| {d.metric} | n/a | n/a | n/a |")
            else:
                lines.append(f"| {d.metric} | {d.difference:+.4f} | {d.low:+.4f} to {d.high:+.4f} | "
                             f"{'yes' if d.significant else 'no'} |")
        lines.append("")
    for heading, groups in (("By CWE", m.by_cwe), ("By language", m.by_language), ("By source", m.by_source)):
        lines += [f"## {heading}", "", "| Group | Locations | TPR | FPR | TPR - FPR | Note |", "|---|---|---|---|---|---|"]
        for name, b in groups.items():
            s = "n/a" if b.owasp_score is None else f"{b.owasp_score:+.3f}"
            note = "too few to judge" if b.too_few else ""
            lines.append(f"| {name} | {b.locations} | {_fmt(b.tpr)} | {_fmt(b.fpr)} | {s} | {note} |")
        lines.append("")
    if m.missed:
        lines += ["## Missed (false negatives)", ""] + [f"- {x}" for x in m.missed[:50]] + [""]
    if m.false_positive_items:
        lines += ["## False positives", ""] + [f"- {x}" for x in m.false_positive_items[:50]] + [""]
    return "\n".join(lines)

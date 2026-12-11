"""
Finding — the universal contract for a single security or optimization finding.

Design rules (plan §2):
- Confidence and severity are independent axes (rule 5): Critical + confidence 0.6
  means "potentially severe, not yet trustworthy" — not "ignore" and not "alarm".
- Confidence is stored as a raw float 0.0–1.0. Percentage display is deferred to
  the reporting layer (V4+) — there is nothing to display in V0.
- provider and model fields exist for V2+ (Groq integration); they are Optional
  and unused in V0.
"""
import uuid
from enum import Enum
from pathlib import Path
from typing import Optional

from pydantic import BaseModel, Field, computed_field

from scanner.models.owasp import owasp_for


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Category(str, Enum):
    """Maps to the donut-chart slices in the UI plan §3.1."""
    INJECTION = "injection"
    SECRETS = "secrets"
    ACCESS_CONTROL = "access_control"
    CRYPTO = "crypto"
    PERFORMANCE = "performance"
    BEST_PRACTICES = "best_practices"
    OTHER = "other"


class FlowStep(BaseModel):
    """One step of a data flow: where outside input enters (source), a call it passes through, or the
    dangerous call it reaches (sink). ``file`` is relative to the scanned folder."""

    file: str
    line: int
    role: str   # "source" | "call" | "sink"


class Finding(BaseModel):
    """
    A single security or optimization finding, normalized from any source.

    rule_source values:
      "semgrep"    — Semgrep SAST rule (V1)
      "bandit"     — Bandit Python analyser (V1)
      "gitleaks"   — Gitleaks secrets scanner (V1)
      "llm"        — LLM-only finding (V2)
      "correlated" — merged static + LLM finding on same location/category (V3)
    """

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    file_path: Path
    issue_type: str          # human-readable label e.g. "SQL Injection"
    category: str            # Category enum value or free-form string
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)   # raw float; display % in V4+
    line_start: int
    line_end: int
    evidence: str            # raw code snippet that triggered this finding
    explanation: str         # rule description or LLM-authored reasoning
    suggested_fix: Optional[str] = None          # corrected code / guidance (V2+)
    fix_patch: Optional[str] = None              # unified git diff patch snippet (V8+)

    # Documentation links (http/https only) taken from the tool's own rule metadata, e.g. Semgrep's
    # ``references``. Never written by the LLM and never taken from the scanned code.
    references: list[str] = Field(default_factory=list)

    # The path from outside input to the flagged call, when a tool traced one (aegis-taint, or an LLM finding
    # whose quoted source, steps and sink were all found in the code it was sent: scanner/llm/evidence.py).
    # Empty when no tool traced a path: never inferred.
    flow: list[FlowStep] = Field(default_factory=list)

    # Source tracking
    rule_source: str         # "semgrep" | "bandit" | "gosec" | "aegis-taint" | "gitleaks" | "llm" | "correlated"
    provider: Optional[str] = None   # "groq" (V2+; Groq only per project constraint)
    model: Optional[str] = None      # e.g. "llama-3.3-70b" (V2+)

    # Other sources that independently flagged this same spot. The deduplicator keeps one finding per
    # cluster and records here who else agreed, so the correlator can tell real agreement apart from
    # two unrelated findings that merely sit near each other.
    corroborated_by: list[str] = Field(default_factory=list)

    # Where fix_patch came from ("llm" = written by the model for this code, "template" = a generic
    # canned fix) and whether `git apply --check` accepts it against the real file (None = unchecked).
    patch_source: Optional[str] = None
    patch_applies: Optional[bool] = None

    # Weakness ids ("CWE-89") as reported by the tool or its rule; empty when the tool names none.
    # Never guessed from the category and never written by the LLM: a wrong tag is worse than none. For an
    # LLM finding AegisScan sets it from the finding's kind only when the verified sink line contains a call
    # of that kind (scanner/llm/evidence.py, SINK_HINTS).
    cwe: list[str] = Field(default_factory=list)

    # Advisory LLM triage ("likely_real" | "likely_false_positive" | "unsure"). A label only: it
    # never hides a finding or changes severity or score.
    triage_verdict: Optional[str] = None
    triage_reason: Optional[str] = None

    # An audit note: a rule that flags a dangerous API by its presence (eval, pickle, shell=True, an
    # XML parser, an import) without evidence that attacker input reaches it. Reported at the tool's
    # severity and confidence; the OWASP benchmark does not count it as "vulnerability found".
    # Which rules are audit rules is fixed in scanner/static_analysis/audit.py.
    audit: bool = False

    @computed_field  # type: ignore[prop-decorator]
    @property
    def owasp(self) -> list[str]:
        """OWASP Top 10:2021 categories, derived from ``cwe`` (and the dependency category)."""
        return owasp_for(self.cwe, self.category)

    # Stable ID across scans (same one the baseline uses); set by the scan, used by [[suppress]] in .aegisscan.toml
    fingerprint: Optional[str] = None

    # History tracking (V10+)
    first_seen_scan_id: Optional[str] = None  # scan_id of the first run that surfaced this finding

"""
Pydantic schemas for validating LLM JSON responses.

The LLM is instructed to return a JSON object matching LLMResponseSchema.
Pydantic validates the structure; invalid or missing fields get sensible defaults
rather than crashing — the auditor applies retry/repair only on total JSON failure.

Evidence-backed findings (docs/LLM_EVIDENCE_DESIGN.md): a security finding names its ``kind`` from a fixed
list and quotes the code where untrusted input enters (``source_code``), the dangerous operation
(``sink_code``) and any calls in between (``path_code``). The auditor checks every quote against the code the
model was shown and drops a finding whose trace does not match. The model never writes a CWE id: AegisScan
assigns one from the kind, and only when the verified sink line looks like that kind of call.
"""
from __future__ import annotations

import re
from typing import Optional

from pydantic import BaseModel, Field, field_validator

# Weakness kinds the model may report. Flow kinds need a source and a sink; access_control needs the sensitive
# operation (sink) and what check is missing; performance and prompt_injection keep the older evidence rule.
FLOW_KINDS = ("sql", "command", "code", "path", "ssrf", "xss", "redirect", "deserialization", "xxe",
              "ldap", "xpath", "nosql", "template")
KINDS = (*FLOW_KINDS, "access_control", "performance", "prompt_injection")
MAX_CONTEXT_NAMES = 3
_IDENT = re.compile(r"^[A-Za-z_$][\w$]{0,79}$")


class LLMFindingDraft(BaseModel):
    """A single finding as returned by the LLM — pre-normalization."""

    issue_type: str = "Unknown Issue"
    category: str = "best_practices"
    severity: str = "low"                       # will be mapped to Severity enum
    confidence: float = Field(default=0.70, ge=0.0, le=1.0)
    # None = the model gave no usable line; the auditor then locates the finding by its evidence
    # snippet, and failing that anchors it at the chunk start (never a silent "line 1" of the file).
    line_start: Optional[int] = None
    line_end: Optional[int] = None
    evidence: str = ""
    explanation: str = ""
    suggested_fix: Optional[str] = None
    # Evidence-backed fields. ``kind`` None = not one of KINDS (such a security finding is dropped).
    kind: Optional[str] = None
    source_code: Optional[str] = None           # the line where untrusted input enters, quoted exactly
    sink_code: Optional[str] = None             # the dangerous operation, quoted exactly
    path_code: list[str] = Field(default_factory=list)   # calls or assignments in between, each quoted exactly
    why_unsafe: str = ""                        # why nothing on the path makes the input safe

    @field_validator("line_start", "line_end", mode="before")
    @classmethod
    def lenient_line(cls, v: object) -> Optional[int]:
        """Accept ints and numeric strings; anything else (missing, null, 'n/a', <1) means unlocated."""
        if isinstance(v, bool):
            return None
        try:
            n = int(v)  # type: ignore[call-overload]
        except (TypeError, ValueError):
            return None
        return n if n >= 1 else None

    @field_validator("severity", mode="before")
    @classmethod
    def normalise_severity(cls, v: str) -> str:
        return str(v).lower().strip()

    @field_validator("category", mode="before")
    @classmethod
    def normalise_category(cls, v: str) -> str:
        valid = {"injection", "secrets", "access_control", "crypto", "performance", "best_practices", "other"}
        v = str(v).lower().strip().replace(" ", "_").replace("-", "_")
        return v if v in valid else "best_practices"

    @field_validator("kind", mode="before")
    @classmethod
    def normalise_kind(cls, v: object) -> Optional[str]:
        if v is None:
            return None
        k = str(v).lower().strip().replace(" ", "_").replace("-", "_")
        return k if k in KINDS else None

    @field_validator("source_code", "sink_code", mode="before")
    @classmethod
    def blank_is_none(cls, v: object) -> Optional[str]:
        s = "" if v is None else str(v)
        return s if s.strip() else None

    @field_validator("path_code", mode="before")
    @classmethod
    def path_list(cls, v: object) -> list[str]:
        if not isinstance(v, list):
            return []
        return [str(x) for x in v if x is not None and str(x).strip()][:8]

    @field_validator("why_unsafe", mode="before")
    @classmethod
    def why_text(cls, v: object) -> str:
        return "" if v is None else str(v)


class LLMResponseSchema(BaseModel):
    """Top-level schema for LLM JSON output."""
    findings: list[LLMFindingDraft] = Field(default_factory=list)
    # Functions the model wants to see before it can trace a flow (answered once; see the auditor).
    need_context: list[str] = Field(default_factory=list)

    @field_validator("findings", mode="before")
    @classmethod
    def null_findings(cls, v: object) -> object:
        return [] if v is None else v

    @field_validator("need_context", mode="before")
    @classmethod
    def names(cls, v: object) -> list[str]:
        """Plain identifiers only (they are looked up, never executed or interpolated), at most 3."""
        if not isinstance(v, list):
            return []
        out: list[str] = []
        for x in v:
            name = str(x).strip().split(".")[-1] if x is not None else ""
            if _IDENT.match(name) and name not in out:
                out.append(name)
        return out[:MAX_CONTEXT_NAMES]


def _nullable(kind: str) -> dict:
    return {"type": [kind, "null"]}


# Groq strict structured output (json_schema, strict: true): every property required, optional ones nullable,
# no extra properties. Supported on openai/gpt-oss-20b, openai/gpt-oss-120b and qwen/qwen3.8-27b.
RESPONSE_JSON_SCHEMA: dict = {
    "type": "object",
    "properties": {
        "findings": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "kind": {"type": "string", "enum": list(KINDS)},
                    "issue_type": {"type": "string"},
                    "severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"]},
                    "confidence": {"type": "number"},
                    "source_code": _nullable("string"),
                    "sink_code": {"type": "string"},
                    "path_code": {"type": "array", "items": {"type": "string"}},
                    "why_unsafe": {"type": "string"},
                    "explanation": {"type": "string"},
                    "suggested_fix": _nullable("string"),
                },
                "required": ["kind", "issue_type", "severity", "confidence", "source_code", "sink_code",
                             "path_code", "why_unsafe", "explanation", "suggested_fix"],
                "additionalProperties": False,
            },
        },
        "need_context": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["findings", "need_context"],
    "additionalProperties": False,
}

RESPONSE_FORMAT: dict = {
    "type": "json_schema",
    "json_schema": {"name": "aegisscan_findings", "strict": True, "schema": RESPONSE_JSON_SCHEMA},
}

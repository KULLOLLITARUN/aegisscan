"""Agreement statistics for the two-reviewer workflow."""
from __future__ import annotations

from collections import Counter
from collections.abc import Sequence

MIN_PAIRS_FOR_KAPPA = 30


def cohen_kappa(pairs: Sequence[tuple[str, str]]) -> dict:
    """Cohen's kappa for two raters over nominal categories.

    *pairs* holds (rater A's verdict, rater B's verdict) per location both rated. Returns the number
    of paired locations and the raw agreement alongside kappa, as the spec requires. Kappa is None
    (with a reason) when it is undefined: no pairs, or chance agreement is already 1.
    """
    n = len(pairs)
    if n == 0:
        return {"paired": 0, "raw_agreement": None, "kappa": None, "note": "no locations reviewed by both"}
    agree = sum(a == b for a, b in pairs)
    po = agree / n
    ca, cb = Counter(a for a, _ in pairs), Counter(b for _, b in pairs)
    pe = sum((ca[k] / n) * (cb[k] / n) for k in set(ca) | set(cb))
    out: dict = {"paired": n, "raw_agreement": round(po, 4), "kappa": None, "note": ""}
    if pe >= 1.0:
        out["note"] = "kappa undefined: both reviewers used a single category throughout"
    else:
        out["kappa"] = round((po - pe) / (1 - pe), 4)
    if n < MIN_PAIRS_FOR_KAPPA:
        out["warning"] = f"only {n} paired locations; kappa is unreliable below {MIN_PAIRS_FOR_KAPPA}"
    return out

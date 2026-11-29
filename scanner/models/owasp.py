"""OWASP Top 10:2021 category for a finding, derived from its CWE ids (never guessed).

The table lists the CWEs that OWASP's own 2021 category pages map to each risk, limited to ids that
belong to exactly one category. A CWE that is not listed gets no OWASP tag. The one non-CWE rule is
a dependency finding, which is by definition A06 (vulnerable and outdated components).
"""
from __future__ import annotations

OWASP_VERSION = "2021"

_NAMES: dict[str, str] = {
    "A01": "Broken Access Control",
    "A02": "Cryptographic Failures",
    "A03": "Injection",
    "A04": "Insecure Design",
    "A05": "Security Misconfiguration",
    "A06": "Vulnerable and Outdated Components",
    "A07": "Identification and Authentication Failures",
    "A08": "Software and Data Integrity Failures",
    "A09": "Security Logging and Monitoring Failures",
    "A10": "Server-Side Request Forgery",
}

_CWES: dict[str, tuple[int, ...]] = {
    "A01": (22, 23, 35, 59, 200, 201, 219, 264, 275, 276, 284, 285, 352, 359, 377, 402, 425, 441, 497,
            538, 540, 548, 552, 566, 601, 639, 651, 668, 706, 862, 863, 913, 922, 1275),
    "A02": (261, 296, 310, 319, 321, 322, 323, 324, 325, 326, 327, 328, 329, 330, 331, 335, 336, 337,
            338, 340, 347, 523, 720, 757, 759, 760, 780, 818, 916),
    "A03": (20, 74, 75, 77, 78, 79, 80, 83, 87, 88, 89, 90, 91, 93, 94, 95, 96, 97, 98, 99, 100, 113,
            116, 138, 184, 470, 471, 564, 610, 643, 644, 652, 917),
    "A04": (73, 183, 209, 213, 235, 256, 257, 266, 269, 280, 311, 312, 313, 316, 419, 430, 434, 444,
            451, 472, 501, 522, 525, 539, 579, 598, 602, 642, 646, 650, 653, 656, 657, 799, 807, 840,
            841, 927, 1021, 1173),
    "A05": (2, 11, 13, 15, 16, 260, 315, 520, 526, 537, 541, 547, 611, 614, 756, 776, 942, 1004, 1032,
            1174),
    "A06": (937, 1035, 1104),
    "A07": (255, 287, 288, 290, 294, 295, 297, 300, 302, 304, 306, 307, 346, 384, 521, 613, 620, 640,
            798, 940, 1216),
    "A08": (345, 353, 426, 494, 502, 565, 784, 829, 830, 915),
    "A09": (117, 223, 532, 778),
    "A10": (918,),
}

_BY_CWE: dict[int, str] = {}
for _code, _ids in _CWES.items():
    for _n in _ids:
        _BY_CWE.setdefault(_n, _code)     # first listing wins; ids are meant to be unique anyway


def _label(code: str) -> str:
    return f"{code}:{OWASP_VERSION} {_NAMES[code]}"


def owasp_for(cwes: list[str], category: str = "") -> list[str]:
    """Labels such as "A03:2021 Injection", in CWE order, without repeats."""
    codes: list[str] = []
    if category == "dependencies":
        codes.append("A06")
    for tag in cwes:
        try:
            code = _BY_CWE.get(int(tag.rsplit("-", 1)[-1]))
        except ValueError:
            continue
        if code and code not in codes:
            codes.append(code)
    return [_label(c) for c in codes]

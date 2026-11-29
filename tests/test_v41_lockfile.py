"""The pinned requirements files and the accepted-risk list stay consistent with pyproject.toml."""
from __future__ import annotations

import re
import tomllib
from datetime import date
from pathlib import Path

from packaging.requirements import Requirement

ROOT = Path(__file__).resolve().parent.parent


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _pins(path: Path) -> dict[str, str]:
    out = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.startswith("#"):
            name, _, version = line.partition("==")
            assert version, f"{path.name}: {line!r} is not pinned with =="
            out[_norm(name)] = version.strip()
    return out


def test_every_direct_runtime_dependency_is_pinned():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    wanted = {_norm(Requirement(r).name) for r in project["dependencies"] + project["optional-dependencies"]["static"]}
    assert wanted <= set(_pins(ROOT / "requirements.txt"))


def test_dev_tools_are_pinned_separately_and_not_in_the_runtime_file():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    dev = {_norm(Requirement(r).name) for r in project["optional-dependencies"]["dev"]}
    runtime, dev_pins = _pins(ROOT / "requirements.txt"), _pins(ROOT / "requirements-dev.txt")
    assert dev <= set(dev_pins) and not dev & set(runtime)


def test_every_accepted_vulnerability_has_a_reason_and_a_future_expiry():
    config = tomllib.loads((ROOT / "osv-scanner.toml").read_text(encoding="utf-8"))
    entries = config["IgnoredVulns"]
    assert entries
    for e in entries:
        assert e["id"].startswith(("GHSA-", "CVE-", "PYSEC-")) and len(e["reason"]) > 20, e
        assert isinstance(e["effectiveUntil"], date), e
        assert e["effectiveUntil"] > date.today(), f"{e['id']} has expired: fix the dependency or renew it on purpose"


def test_the_lockfiles_name_the_platform_they_were_made_on():
    for name in ("requirements.txt", "requirements-dev.txt"):
        head = (ROOT / name).read_text(encoding="utf-8").splitlines()[:5]
        assert any("Windows, Python 3.12" in line for line in head)

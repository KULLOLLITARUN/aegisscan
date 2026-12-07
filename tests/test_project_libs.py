"""Libraries a flagged file imports, with the versions the project declares (fix prompts, item 5)."""
from __future__ import annotations

import json
from pathlib import Path

from scanner import fix_prompts as fp
from scanner.models.finding import Finding, Severity
from scanner.project_libs import libraries_for

MARK = "DATA-0000000000000000"


def _w(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


# ---- Python ------------------------------------------------------------------------------------

def test_requirements_and_only_imported_libraries(tmp_path: Path) -> None:
    _w(tmp_path / "requirements.txt", "Flask==2.3.3\nrequests>=2.31\nPyYAML==6.0.1\nunused==1.0\n"
                                      "-r dev.txt\ngit+https://example.com/x.git#egg=x\npsycopg2-binary==2.9.9\n")
    src = _w(tmp_path / "app" / "views.py",
             "import os\nimport yaml\nfrom flask import Flask\nimport psycopg2\nfrom . import local\nimport requests.adapters\n")
    libs = libraries_for(src, tmp_path)
    assert libs is not None and libs.manifest == "requirements.txt"
    assert dict(libs.items) == {"pyyaml": "==6.0.1", "flask": "==2.3.3", "psycopg2-binary": "==2.9.9", "requests": ">=2.31"}


def test_pyproject_and_lockfile_versions(tmp_path: Path) -> None:
    _w(tmp_path / "pyproject.toml", '[project]\ndependencies = ["sqlalchemy>=2.0", "jinja2"]\n'
                                    '[tool.poetry.dependencies]\npython = "^3.11"\nfastapi = "^0.110"\n')
    _w(tmp_path / "poetry.lock", '[[package]]\nname = "SQLAlchemy"\nversion = "2.0.25"\n')
    src = _w(tmp_path / "db.py", "import sqlalchemy\nimport jinja2\nimport fastapi\n")
    libs = libraries_for(src, tmp_path)
    assert libs is not None and libs.manifest == "pyproject.toml + poetry.lock"
    assert dict(libs.items) == {"sqlalchemy": "2.0.25", "jinja2": "", "fastapi": "^0.110"}


def test_nearest_manifest_wins_in_a_monorepo(tmp_path: Path) -> None:
    _w(tmp_path / "requirements.txt", "flask==1.0\n")
    _w(tmp_path / "svc" / "requirements.txt", "flask==3.0.0\n")
    libs = libraries_for(_w(tmp_path / "svc" / "app" / "a.py", "import flask\n"), tmp_path)
    assert libs is not None and libs.manifest == "svc/requirements.txt" and libs.items == (("flask", "==3.0.0"),)


def test_nothing_known_gives_none(tmp_path: Path) -> None:
    assert libraries_for(_w(tmp_path / "a.py", "import flask\n"), tmp_path) is None          # no manifest
    _w(tmp_path / "requirements.txt", "flask==1\n")
    assert libraries_for(_w(tmp_path / "b.py", "import os\n"), tmp_path) is None             # no match
    assert libraries_for(_w(tmp_path / "c.py", "def (:\n"), tmp_path) is None                # unparsable
    assert libraries_for(_w(tmp_path / "d.txt", "flask\n"), tmp_path) is None                # not code


def test_manifest_outside_the_scanned_folder_is_not_read(tmp_path: Path) -> None:
    _w(tmp_path / "requirements.txt", "flask==1.0\n")
    root = tmp_path / "project"
    assert libraries_for(_w(root / "a.py", "import flask\n"), root) is None
    assert libraries_for(_w(tmp_path / "outside.py", "import flask\n"), root) is None


# ---- JavaScript and Go -------------------------------------------------------------------------

def test_package_json_with_lock_and_scoped_names(tmp_path: Path) -> None:
    _w(tmp_path / "package.json", json.dumps({"dependencies": {"express": "^4.18.0", "@aws-sdk/client-s3": "^3.0.0"},
                                              "devDependencies": {"jest": "^29"}}))
    _w(tmp_path / "package-lock.json", json.dumps({"packages": {"node_modules/express": {"version": "4.18.2"}}}))
    src = _w(tmp_path / "src" / "server.ts",
             "import express from 'express'\nconst s3 = require(\"@aws-sdk/client-s3/dist\")\n"
             "import x from './local'\nimport fs from 'node:fs'\n")
    libs = libraries_for(src, tmp_path)
    assert libs is not None and libs.manifest == "package.json + package-lock.json"
    assert dict(libs.items) == {"express": "4.18.2", "@aws-sdk/client-s3": "^3.0.0"}


def test_go_mod(tmp_path: Path) -> None:
    _w(tmp_path / "go.mod", "module example.com/app\n\ngo 1.22\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.1\n"
                            "\tgolang.org/x/crypto v0.21.0 // indirect\n)\nrequire github.com/lib/pq v1.10.9\n")
    src = _w(tmp_path / "main.go", 'package main\n\nimport (\n\t"fmt"\n\t"github.com/gin-gonic/gin"\n'
                                   '\t"golang.org/x/crypto/bcrypt"\n)\nimport "github.com/lib/pq"\n')
    libs = libraries_for(src, tmp_path)
    assert libs is not None
    assert dict(libs.items) == {"github.com/gin-gonic/gin": "v1.9.1", "golang.org/x/crypto": "v0.21.0",
                                "github.com/lib/pq": "v1.10.9"}


# ---- in the prompt -----------------------------------------------------------------------------

def _finding(path: Path, **kw) -> Finding:
    base = dict(file_path=path, issue_type="Issue", category="injection", severity=Severity.HIGH, confidence=0.8,
                line_start=1, line_end=1, evidence="x", explanation="why", rule_source="semgrep", cwe=["CWE-89"])
    base.update(kw)
    return Finding(**base)


def test_prompt_lists_libraries_as_data_with_a_step(tmp_path: Path) -> None:
    _w(tmp_path / "requirements.txt", "Flask==2.3.3\n")
    f = _finding(_w(tmp_path / "app.py", "from flask import request\n"))
    prompt = fp.build_fix_prompt(f, tmp_path, marker=MARK)
    start, end = prompt.index(f"<<<{MARK}"), prompt.index(f"{MARK}>>>")
    assert "[libraries this file imports, versions from requirements.txt]\n- flask ==2.3.3" in prompt[start:end]
    assert "library versions listed in the DATA block" in prompt[end:]


def test_no_libraries_without_the_folder_or_for_dependency_findings(tmp_path: Path) -> None:
    _w(tmp_path / "requirements.txt", "Flask==2.3.3\n")
    src = _w(tmp_path / "app.py", "import flask\n")
    assert "libraries this file imports" not in fp.build_fix_prompt(_finding(src), None, marker=MARK)
    dep = _finding(tmp_path / "requirements.txt", category="dependencies", cwe=[], rule_source="osv")
    assert "libraries this file imports" not in fp.build_fix_prompt(dep, tmp_path, marker=MARK)
    secret = _finding(src, category="secrets", cwe=["CWE-798"])
    assert "libraries this file imports" not in fp.build_fix_prompt(secret, tmp_path, marker=MARK)

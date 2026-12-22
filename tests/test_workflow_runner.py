"""GitHub Actions workflow checks (scanner/static_analysis/workflow_runner.py)."""
from __future__ import annotations

from pathlib import Path

from scanner.static_analysis.workflow_runner import run_workflows

SHA = "3d3c42e5aac5ba805825da76410c181273ba90b1"


def _scan(tmp_path: Path, yml: str, name: str = "ci.yml"):
    d = tmp_path / ".github" / "workflows"
    d.mkdir(parents=True, exist_ok=True)
    (d / name).write_text(yml, encoding="utf-8")
    return run_workflows(tmp_path)


def _rules(findings) -> list[str]:
    return sorted(f.explanation.split("]")[0].lstrip("[") for f in findings)


def test_script_injection_in_run_block_is_found_on_its_line(tmp_path):
    found = _scan(tmp_path, f"""name: t
on: issues
permissions: {{}}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{SHA}
      - run: |
          echo start
          echo "${{{{ github.event.issue.title }}}}"
""")
    assert _rules(found) == ["WF001"]
    f = found[0]
    assert f.line_start == 11 and "issue.title" in f.evidence
    assert f.severity.value == "high" and f.cwe == ["CWE-78"]


def test_value_passed_through_env_is_not_injection(tmp_path):
    found = _scan(tmp_path, """on: issues
permissions: {}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - env:
          TITLE: ${{ github.event.issue.title }}
        run: echo "$TITLE"
""")
    assert found == []


def test_github_script_injection_found(tmp_path):
    found = _scan(tmp_path, f"""on: pull_request
permissions: {{}}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/github-script@{SHA}
        with:
          script: |
            console.log("${{{{ github.head_ref }}}}")
""")
    assert _rules(found) == ["WF001"]


def test_pwn_request_checkout_of_pr_head(tmp_path):
    found = _scan(tmp_path, f"""on:
  pull_request_target:
permissions: {{}}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{SHA}
        with:
          ref: ${{{{ github.event.pull_request.head.sha }}}}
""")
    assert _rules(found) == ["WF002"]
    assert found[0].severity.value == "critical" and found[0].line_start == 10


def test_checkout_of_pr_head_under_plain_pull_request_is_fine(tmp_path):
    found = _scan(tmp_path, f"""on: pull_request
permissions: {{}}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{SHA}
        with:
          ref: ${{{{ github.event.pull_request.head.sha }}}}
""")
    assert found == []


def test_unpinned_actions_make_one_finding_per_file(tmp_path):
    found = _scan(tmp_path, f"""on: push
permissions: {{}}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: some-org/tool@main
      - uses: other-org/tool@v2
      - uses: ./local-action
      - uses: docker://alpine:3
      - uses: some-org/pinned@{SHA}
""")
    assert _rules(found) == ["WF003"]
    f = found[0]
    assert f.severity.value == "medium" and f.line_start == 8
    assert "some-org/tool@main" in f.explanation and "other-org/tool@v2" in f.explanation
    assert "actions/checkout" not in f.explanation          # GitHub's own action on a release tag


def test_github_actions_on_a_branch_are_low_and_on_a_tag_are_silent(tmp_path):
    tag = _scan(tmp_path, "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: actions/checkout@v4.2.1\n")
    assert tag == []
    branch = _scan(tmp_path, "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: actions/checkout@main\n",
                   name="b.yml")
    assert _rules(branch) == ["WF003"] and branch[0].severity.value == "low"


def test_missing_permissions_is_one_finding_for_many_jobs(tmp_path):
    found = _scan(tmp_path, f"""on: push
jobs:
  a:
    runs-on: x
    steps:
      - uses: actions/checkout@{SHA}
  b:
    runs-on: x
    steps:
      - uses: actions/checkout@{SHA}
""")
    assert _rules(found) == ["WF004"] and found[0].line_start == 3 and "2 jobs" in found[0].explanation


def test_permissions_missing_and_write_all(tmp_path):
    missing = _scan(tmp_path, f"""on: push
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{SHA}
""")
    assert _rules(missing) == ["WF004"] and missing[0].severity.value == "low"
    wide = _scan(tmp_path, f"""on: push
permissions: write-all
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{SHA}
""", name="wide.yml")
    assert "WF004" in _rules(wide) and any(f.severity.value == "high" for f in wide)


def test_job_level_permissions_satisfy_the_missing_check(tmp_path):
    found = _scan(tmp_path, f"""on: push
jobs:
  a:
    permissions:
      contents: read
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{SHA}
""")
    assert found == []


def test_unsecure_commands_flag(tmp_path):
    found = _scan(tmp_path, """on: push
permissions: {}
env:
  ACTIONS_ALLOW_UNSECURE_COMMANDS: true
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
""")
    assert _rules(found) == ["WF005"]


def test_invalid_yaml_and_no_workflows_are_quiet(tmp_path):
    assert run_workflows(tmp_path) == []
    assert _scan(tmp_path, "on: [unclosed\n  - : :\n") == []


def test_changed_only_limits_to_listed_files(tmp_path):
    _scan(tmp_path, "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: a/b@v1\n", name="one.yml")
    _scan(tmp_path, "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: a/b@v1\n", name="two.yml")
    only = run_workflows(tmp_path, files=[tmp_path / ".github" / "workflows" / "two.yml"])
    assert {f.file_path.name for f in only} == {"two.yml"}


def test_this_repos_own_workflows_are_clean_of_high_findings():
    root = Path(__file__).resolve().parents[1]
    found = run_workflows(root)
    assert not [f for f in found if f.severity.value in ("high", "critical")], found

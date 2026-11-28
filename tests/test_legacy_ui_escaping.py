"""The fallback page (served when the React build is missing) must escape finding text.

Finding fields (evidence, file path, explanation, fix patch) come from the code being scanned, so
a hostile repository controls them. The page's real script is run in Node against a fake DOM.
"""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

TEMPLATE = Path(__file__).resolve().parent.parent / "scanner" / "server" / "templates" / "index.html"

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")

HARNESS = r"""
const fs = require('fs');
const vm = require('vm');
// `node -e` has no script slot in argv: the arguments start at index 1.
const html = fs.readFileSync(process.argv[1], 'utf8');
const blocks = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map(m => m[1]);
const source = blocks[blocks.length - 1];
const findings = JSON.parse(process.argv[2]);

const elements = {};
const el = id => (elements[id] = elements[id] || {
  innerHTML: '', innerText: '', value: '', checked: false, style: {},
  classList: { add() {}, remove() {} },
});
const context = vm.createContext({
  document: { getElementById: el, querySelectorAll: () => [] },
  fetch: () => Promise.reject(new Error('no network in tests')),
  navigator: { clipboard: { writeText: t => { context.__copied = t; } } },
  console,
});
vm.runInContext(source + `
globalThis.__t = {
  show(f, filter) { currentFindings = f; activeFilter = filter || 'ALL'; renderFindings(); },
  open(i) { openDrawer(i); },
  copy(i) { copyPatch(i); },
};`, context);

const t = context.__t;
const out = {};
t.show(findings, 'ALL');
out.list = el('findingsContainer').innerHTML;
t.open(0);
out.drawer = el('drawerContent').innerHTML;
t.copy(0);
out.copied = context.__copied || null;
t.show(findings, 'HIGH');
out.high = el('findingsContainer').innerHTML;
console.log(JSON.stringify(out));
"""


def _run(findings: list[dict]) -> dict:
    proc = subprocess.run(
        ["node", "-e", HARNESS, str(TEMPLATE), json.dumps(findings)],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)


HOSTILE = {
    "severity": "high",
    "file_path": "<img src=x onerror=alert(1)>.py",
    "line_start": 3,
    "issue_type": "<script>alert(2)</script>",
    "evidence": '"><svg onload=alert(3)>',
    "explanation": "<b onmouseover=alert(4)>x</b>",
    "fix_patch": "`);alert(5);//<iframe srcdoc=x>",
}


def test_finding_text_is_escaped_in_list_and_drawer():
    out = _run([HOSTILE])
    for html in (out["list"], out["drawer"]):
        assert "<img" not in html
        assert "<script" not in html
        assert "<svg" not in html
        assert "<iframe" not in html
        assert "<b " not in html
    assert "&lt;img" in out["list"]
    assert "&lt;script&gt;" in out["drawer"]


def test_copy_button_does_not_embed_the_patch_in_a_handler():
    out = _run([HOSTILE])
    assert "alert(5)" not in out["drawer"].replace("&#39;", "'").split("onclick")[-1].split(">")[0]
    assert out["copied"] == HOSTILE["fix_patch"]


def test_severity_filter_matches_lowercase_severities():
    low = {**HOSTILE, "severity": "low", "issue_type": "lowone"}
    out = _run([low, HOSTILE])
    assert "lowone" not in out["high"]
    assert "&lt;script&gt;" in out["high"]


def test_drawer_opens_the_clicked_finding_when_the_list_is_filtered():
    low = {**HOSTILE, "severity": "low", "issue_type": "lowone"}
    out = _run([low, HOSTILE])
    # In the HIGH view the only card is finding #1 of the full list, so it must open index 1.
    assert "openDrawer(1)" in out["high"]

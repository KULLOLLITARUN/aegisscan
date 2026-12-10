"""Bundled Go taint rules: a request value reaches a file path or an outgoing URL (needs semgrep).

All cases live in one generated file that is scanned once. A case passes when the rules report
exactly the expected category inside its function, or nothing for the standard safe forms.
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from scanner.static_analysis import semgrep_runner

_RULES = Path(semgrep_runner.__file__).parent / "rules" / "go_security.yml"
_SEMGREP = semgrep_runner._find_tool("semgrep")

_HTTP = "w http.ResponseWriter, r *http.Request"
_GIN = "c *gin.Context"
PATH, SSRF = "path_traversal", "injection"

# (marker, parameters, body, expected category or None)
CASES = [
    # ---- file paths
    ("path_var", _HTTP, 'name := r.URL.Query().Get("f")\nfull := filepath.Join("/srv", name)\nos.ReadFile(full)', PATH),
    ("path_header", _HTTP, 'n := r.Header.Get("X-File")\nos.Open("/srv/" + n)', PATH),
    ("path_pathvalue", _HTTP, 'n := r.PathValue("name")\nos.Remove("/srv/" + n)', PATH),
    ("path_muxvars", _HTTP, 'v := mux.Vars(r)\nos.RemoveAll("/srv/" + v["id"])', PATH),
    ("path_cookie", _HTTP, 'ck, _ := r.Cookie("t")\nos.WriteFile("/srv/"+ck.Value, nil, 0600)', PATH),
    ("path_gin_query", _GIN, 'n := c.Query("f")\nos.OpenFile("/srv/"+n, os.O_RDONLY, 0)', PATH),
    ("path_gin_file", _GIN, 'n := c.Param("name")\nc.File("/srv/" + n)', PATH),
    ("path_gin_bind", _GIN, "var p Params\nc.ShouldBindJSON(&p)\nos.MkdirAll(p.Dir, 0700)", PATH),
    ("path_base", _HTTP, 'n := filepath.Base(r.FormValue("f"))\nos.Open(filepath.Join("/srv", n))', None),
    ("path_rooted_clean", _HTTP, 'n := filepath.Clean("/" + r.FormValue("f"))\nos.Open(filepath.Join("/srv", n))', None),
    ("path_islocal", _HTTP, 'n := r.FormValue("f")\nif !filepath.IsLocal(n) {\nreturn\n}\nos.Open(filepath.Join("/srv", n))', None),
    ("path_number", _HTTP, 'id, _ := strconv.Atoi(r.FormValue("id"))\nos.Open(fmt.Sprintf("/srv/%d", id))', None),
    ("path_content_only", _HTTP, 'os.WriteFile("/srv/log", []byte(r.FormValue("m")), 0600)', None),
    ("path_local", _HTTP, "n := config.Name\nos.Open(n)", None),
    # ---- outgoing URLs
    ("url_get", _HTTP, 'u := r.URL.Query().Get("u")\nhttp.Get(u)', SSRF),
    ("url_newrequest", _HTTP, 'u := r.Header.Get("X-Target")\nhttp.NewRequest("GET", u, nil)', SSRF),
    ("url_context", _HTTP, 'u := r.FormValue("u")\nhttp.NewRequestWithContext(r.Context(), "GET", u, nil)', SSRF),
    ("url_client", _GIN, 'u := c.PostForm("u")\nclient := &http.Client{}\nclient.Get(u)', SSRF),
    ("url_host_concat", _HTTP, 'h := r.FormValue("h")\nhttp.Get("http://" + h + "/status")', SSRF),
    ("url_proxy", _HTTP, 'u, _ := url.Parse(r.Header.Get("X-Backend"))\nhttputil.NewSingleHostReverseProxy(u).ServeHTTP(w, r)', SSRF),
    ("url_dial", _HTTP, 'a := r.FormValue("addr")\nnet.Dial("tcp", a)', SSRF),
    ("url_set_host", _HTTP, 'r.URL.Host = r.Header.Get("X-Host")', SSRF),
    ("url_fixed_host", _HTTP, 'id := r.FormValue("id")\nhttp.Get("https://api.example.com/users/" + id)', None),
    ("url_fixed_host_sprintf", _HTTP, 'id := r.FormValue("id")\nhttp.Get(fmt.Sprintf("https://api.example.com/u?id=%s", id))', None),
    ("url_literal", _HTTP, 'http.Get("https://api.example.com/health")', None),
    ("url_body_only", _HTTP, 'b := r.FormValue("b")\nhttp.Post("https://api.example.com/x", "text/plain", strings.NewReader(b))', None),
    ("url_configured", _HTTP, "http.Get(config.Endpoint)", None),
]


@pytest.fixture(scope="module")
def scan(tmp_path_factory) -> dict[str, list[str]]:
    """{case marker: categories of the findings inside that function}."""
    if _SEMGREP is None:
        pytest.skip("semgrep not installed")
    root = tmp_path_factory.mktemp("gotaint")
    lines = ["package main"]
    spans = {}
    for marker, params, body, _ in CASES:
        start = len(lines) + 1
        lines += f"func {marker}({params}) {{\n{body}\n}}".split("\n") + [""]
        spans[marker] = (start, len(lines) - 1)
    (root / "cases.go").write_text("\n".join(lines) + "\n", encoding="utf-8")
    proc = subprocess.run(
        [_SEMGREP, "scan", "--config", str(_RULES), "--metrics=off", "--json", "--quiet", "--no-git-ignore",
         "--project-root", str(root), str(root)],
        capture_output=True, text=True, timeout=600,
    )
    data = json.loads(proc.stdout)
    assert not data["errors"], data["errors"][:1]
    found = [semgrep_runner._normalize(r) for r in data["results"]]
    return {m: [f.category for f in found if lo <= f.line_start <= hi] for m, (lo, hi) in spans.items()}


@pytest.mark.parametrize("marker, category", [(m, c) for m, _p, _b, c in CASES if c])
def test_request_value_reaching_a_sink_is_reported_once(scan, marker, category):
    assert scan[marker] == [category]


@pytest.mark.parametrize("marker", [m for m, _p, _b, c in CASES if c is None])
def test_safe_forms_are_not_reported(scan, marker):
    assert scan[marker] == []

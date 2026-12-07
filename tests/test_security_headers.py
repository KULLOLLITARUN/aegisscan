"""Every response carries the security headers; pages carry a Content-Security-Policy.

A real server runs on an ephemeral port, so these tests cover the whole response path
(including the headers added in end_headers), not just the handler's helpers.
"""
from __future__ import annotations

import base64
import hashlib
import threading
import urllib.error
import urllib.request
from collections.abc import Iterator
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

import scanner.server.app as app
from scanner.server.app import AegisScanRequestHandler, _csp_for_html

EXPECTED = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}


@pytest.fixture
def base_url(monkeypatch) -> Iterator[str]:
    monkeypatch.delenv("AEGISSCAN_MODE", raising=False)
    server = ThreadingHTTPServer(("127.0.0.1", 0), AegisScanRequestHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _get(url: str | urllib.request.Request):
    try:
        return urllib.request.urlopen(url, timeout=10)  # noqa: S310 - local test server
    except urllib.error.HTTPError as exc:  # error responses must carry the headers too
        return exc


def _use_dist(monkeypatch, dist: Path) -> None:
    monkeypatch.setattr(app, "_DIST_DIR", dist)
    monkeypatch.setattr(app, "_INDEX_HTML", dist / "index.html")


def _sha(code: bytes) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(code).digest()).decode() + "'"


def test_json_response_has_security_headers_and_is_not_cached(base_url) -> None:
    resp = _get(base_url + "/api/health")
    for name, value in EXPECTED.items():
        assert resp.headers[name] == value
    assert resp.headers["Cache-Control"] == "no-store"
    assert resp.headers.get("Strict-Transport-Security") is None  # local mode is plain http


def test_error_response_has_security_headers(base_url) -> None:
    # A request for a foreign Host is refused with 403; that refusal needs the headers too.
    request = urllib.request.Request(base_url + "/api/config", headers={"Host": "evil.example"})
    resp = _get(request)
    assert resp.status == 403
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"


def test_no_header_is_sent_twice(base_url) -> None:
    resp = _get(base_url + "/api/health")
    for name in EXPECTED:
        assert len(resp.headers.get_all(name)) == 1


def test_page_gets_a_csp_that_allows_only_its_own_inline_script(tmp_path: Path, monkeypatch, base_url) -> None:
    inline = b"\n  (function () { document.title = 'x'; })();\n"
    (tmp_path / "index.html").write_bytes(
        b"<!doctype html><head><script>" + inline + b"</script>"
        b'<script type="module" src="/assets/app.js"></script></head><body></body>'
    )
    _use_dist(monkeypatch, tmp_path)
    csp = _get(base_url + "/").headers["Content-Security-Policy"]
    assert "script-src 'self' " + _sha(inline) in csp
    assert "unsafe-inline" not in csp.split("style-src")[0]  # scripts: no 'unsafe-inline'
    assert "frame-ancestors 'none'" in csp
    assert "object-src 'none'" in csp
    assert "connect-src 'self'" in csp


def test_csp_hash_ignores_windows_line_endings() -> None:
    # Browsers normalise CRLF to LF before hashing an inline script, so the hash must too.
    crlf = b"<script>\r\nvar a = 1;\r\nvar b = 2;\r\n</script>"
    assert _sha(b"\nvar a = 1;\nvar b = 2;\n") in _csp_for_html(crlf)


def test_page_with_inline_handlers_falls_back_to_unsafe_inline_scripts() -> None:
    csp = _csp_for_html(b'<button onclick="go()">x</button><script>go = () => 1</script>')
    assert "script-src 'self' 'unsafe-inline'" in csp
    assert "sha256-" not in csp


def test_external_scripts_are_not_hashed() -> None:
    csp = _csp_for_html(b'<script src="/a.js"></script><script type="module" src="/b.js"></script>')
    assert "script-src 'self';" in csp


def test_svg_is_served_sandboxed(tmp_path: Path, monkeypatch, base_url) -> None:
    (tmp_path / "index.html").write_text("<p>hi</p>", encoding="utf-8")
    (tmp_path / "logo.svg").write_text('<svg xmlns="http://www.w3.org/2000/svg"/>', encoding="utf-8")
    _use_dist(monkeypatch, tmp_path)
    resp = _get(base_url + "/logo.svg")
    assert resp.status == 200
    assert "sandbox" in resp.headers["Content-Security-Policy"]


def test_hosted_mode_adds_hsts(base_url, monkeypatch) -> None:
    monkeypatch.setenv("AEGISSCAN_MODE", "hosted")
    monkeypatch.setenv("AEGISSCAN_ACCESS_TOKEN", "x" * 24)
    resp = _get(base_url + "/api/health")
    assert resp.headers["Strict-Transport-Security"].startswith("max-age=")


def test_dashboard_fonts_are_served_as_fonts(tmp_path: Path, monkeypatch, base_url) -> None:
    (tmp_path / "assets").mkdir()
    (tmp_path / "assets" / "f.woff2").write_bytes(b"wOF2")
    _use_dist(monkeypatch, tmp_path)
    resp = _get(base_url + "/assets/f.woff2")
    assert resp.status == 200
    assert resp.headers["Content-Type"] == "font/woff2"


def test_csp_allows_no_third_party_font_service() -> None:
    csp = _csp_for_html(b"<!doctype html><body></body>")
    assert "googleapis" not in csp and "gstatic" not in csp
    assert "font-src 'self'" in csp

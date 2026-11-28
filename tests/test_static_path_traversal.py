"""The server must never serve a file from outside the UI build folder.

`/assets/<path>` used to be joined onto the build folder without a check, so
`GET /assets/../../../../main.py` returned the server's own source (and, on a host, anything the
server user can read, such as .env or /proc/self/environ). Requests are sent over a raw socket
because browsers and urllib normalise ".." away before sending.
"""
from __future__ import annotations

import socket
import threading
from collections.abc import Iterator
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

import scanner.server.app as app
from scanner.server.app import AegisScanRequestHandler, _dist_file

SECRET = "TOP-SECRET-OUTSIDE-THE-BUILD"


@pytest.fixture
def served(tmp_path: Path, monkeypatch) -> Iterator[tuple[int, Path]]:
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "assets" / "app.js").write_text("console.log('ok')", encoding="utf-8")
    (dist / "index.html").write_text("<p>spa</p>", encoding="utf-8")
    (dist / "favicon.svg").write_text('<svg xmlns="http://www.w3.org/2000/svg"/>', encoding="utf-8")
    (tmp_path / "secret.txt").write_text(SECRET, encoding="utf-8")
    monkeypatch.setattr(app, "_DIST_DIR", dist)
    monkeypatch.setattr(app, "_INDEX_HTML", dist / "index.html")
    monkeypatch.delenv("AEGISSCAN_MODE", raising=False)
    server = ThreadingHTTPServer(("127.0.0.1", 0), AegisScanRequestHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1], tmp_path
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _raw_get(port: int, path: str) -> tuple[int, bytes]:
    with socket.create_connection(("127.0.0.1", port), timeout=10) as conn:
        conn.sendall(f"GET {path} HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n".encode())
        data = b""
        while chunk := conn.recv(65536):
            data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    return int(head.split(b" ", 2)[1]), body


@pytest.mark.parametrize(
    "path",
    [
        "/assets/../../secret.txt",
        "/assets/../../../../../../../../secret.txt",
        "/assets/..\\..\\secret.txt",
        "/assets/../index.html/../../secret.txt",
        "/assets/%2e%2e/%2e%2e/secret.txt",
        "/assets/..%2f..%2fsecret.txt",
        "/assets/app.js/../../../secret.txt",
        "/assets/\x00/../../secret.txt".replace("\x00", "%00"),
    ],
)
def test_paths_that_leave_the_build_folder_are_refused(served, path: str) -> None:
    port, _ = served
    status, body = _raw_get(port, path)
    assert SECRET.encode() not in body
    assert status in (400, 404)


def test_normal_assets_and_public_files_are_still_served(served) -> None:
    port, _ = served
    status, body = _raw_get(port, "/assets/app.js")
    assert (status, body) == (200, b"console.log('ok')")
    status, body = _raw_get(port, "/favicon.svg")
    assert status == 200 and body.startswith(b"<svg")


def test_unknown_routes_still_get_the_single_page_app(served) -> None:
    port, _ = served
    status, body = _raw_get(port, "/some/client/route")
    assert (status, body) == (200, b"<p>spa</p>")


def test_a_symlink_out_of_the_build_is_not_followed(served) -> None:
    port, tmp_path = served
    link = tmp_path / "dist" / "assets" / "link.txt"
    try:
        link.symlink_to(tmp_path / "secret.txt")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available here")
    status, body = _raw_get(port, "/assets/link.txt")
    assert SECRET.encode() not in body
    assert status == 404


def test_dist_file_rejects_the_build_folder_itself_and_nul_bytes(served) -> None:
    assert _dist_file("/") is None
    assert _dist_file("/assets/a\x00b") is None

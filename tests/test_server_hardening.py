"""Hardening found by the server security review (none of these was an exploitable vulnerability).

1. a hosted result no longer shows the server's workspace path in the tool-problem text
2. the export file name is built from safe characters only
3. X-Forwarded-For is believed only behind a trusted proxy; the rate limiter forgets stale keys
4. git is told which addresses to connect to, and a host that turns private is refused
5. wrong access tokens are logged and, past a limit, locked out
6. /api/history?limit= is validated
"""
from __future__ import annotations

import json
import logging
import socket
import subprocess
import threading
import urllib.error
import urllib.request
from collections.abc import Iterator
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from scanner.models.scan import ScanResult
from scanner.server import hosted
from scanner.server.app import AegisScanRequestHandler

TOKEN = "t" * 24


class _Headers(dict):
    def get(self, key, default=None):  # case-sensitive like the dicts the unit tests pass in
        return super().get(key, default)


@pytest.fixture
def clean_env(monkeypatch):
    for var in ("AEGISSCAN_MODE", "AEGISSCAN_ACCESS_TOKEN", "AEGISSCAN_TRUST_PROXY", "RENDER_EXTERNAL_HOSTNAME", "AEGISSCAN_ALLOWED_HOSTS"):
        monkeypatch.delenv(var, raising=False)


@pytest.fixture
def server(clean_env) -> Iterator[str]:
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), AegisScanRequestHandler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{httpd.server_address[1]}"
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


def _call(url: str, headers: dict | None = None):
    request = urllib.request.Request(url, headers=headers or {})
    try:
        return urllib.request.urlopen(request, timeout=10)  # noqa: S310 - local test server
    except urllib.error.HTTPError as exc:
        return exc


# ---- 1. scrub tool-problem text ---------------------------------------------------------------

def test_the_workspace_path_is_scrubbed_from_tool_problem_text(tmp_path: Path) -> None:
    root = tmp_path / "ws" / ("a" * 32) / "code"
    root.mkdir(parents=True)
    result = ScanResult(
        target_path=root,
        static_tool_issues={
            "semgrep": f"reported an error, results may be incomplete: Syntax error at {root}{chr(92)}a.py:3 and {root.as_posix()}/b.py",
            "bandit": "not installed",
        },
    )
    hosted.sanitize_result(result, root, "my-upload")
    text = json.dumps(result.static_tool_issues)
    assert str(root) not in text.replace("\\\\", "\\")
    assert root.as_posix() not in text
    assert "my-upload" in result.static_tool_issues["semgrep"]
    assert result.static_tool_issues["bandit"] == "not installed"


# ---- 2. export file name ----------------------------------------------------------------------

def _export_head(base: str, scan_id: str) -> str:
    doc = json.loads(ScanResult(target_path=Path("x")).model_dump_json())
    doc["scan_id"] = scan_id
    body = json.dumps(doc).encode()
    port = int(base.rsplit(":", 1)[1])
    with socket.create_connection(("127.0.0.1", port), timeout=10) as conn:
        conn.sendall(f"POST /api/export?format=json HTTP/1.0\r\nHost: 127.0.0.1\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body)
        data = b""
        while chunk := conn.recv(65536):
            data += chunk
    return data.split(b"\r\n\r\n", 1)[0].decode("latin-1")


def test_a_hostile_scan_id_cannot_split_the_download_header(server) -> None:
    head = _export_head(server, "ab\r\nX-Evil: 1\r\nZ")
    lines = head.split("\r\n")
    assert lines[0].startswith("HTTP/1.0 200")
    assert all(": " in line for line in lines[1:]), lines  # every line is a whole "Name: value" header
    assert not any(line.startswith(("X-Evil", "Evil")) for line in lines)
    assert 'filename="aegisscan-abX-Evil.json"' in head


def test_an_empty_scan_id_still_gets_a_file_name(server) -> None:
    assert 'filename="aegisscan-scan.json"' in _export_head(server, "")


def test_a_normal_scan_id_keeps_its_first_eight_characters(server) -> None:
    assert 'filename="aegisscan-9f661513.json"' in _export_head(server, "9f661513-0000-4000-8000-000000000000")


# ---- 3. proxy trust and limiter memory --------------------------------------------------------

def test_x_forwarded_for_is_ignored_without_a_trusted_proxy(clean_env, monkeypatch) -> None:
    monkeypatch.setenv("AEGISSCAN_MODE", "hosted")
    headers = _Headers({"X-Forwarded-For": "203.0.113.77"})
    assert hosted.client_ip(headers, ("198.51.100.9", 1234)) == "198.51.100.9"


def test_the_rightmost_forwarded_address_is_used_behind_a_trusted_proxy(clean_env, monkeypatch) -> None:
    monkeypatch.setenv("AEGISSCAN_MODE", "hosted")
    monkeypatch.setenv("AEGISSCAN_TRUST_PROXY", "1")
    headers = _Headers({"X-Forwarded-For": "6.6.6.6, 203.0.113.77"})  # the first entry is client-supplied
    assert hosted.client_ip(headers, ("10.0.0.1", 1234)) == "203.0.113.77"


def test_a_hosting_platform_variable_alone_does_not_make_the_proxy_trusted(clean_env, monkeypatch) -> None:
    monkeypatch.setenv("AEGISSCAN_MODE", "hosted")
    monkeypatch.setenv("RENDER_EXTERNAL_HOSTNAME", "aegis.example.com")
    assert not hosted.trusts_proxy()
    assert hosted.client_ip(_Headers({"X-Forwarded-For": "203.0.113.5"}), ("10.0.0.1", 1)) == "10.0.0.1"


def test_local_mode_never_reads_the_forwarded_header(clean_env, monkeypatch) -> None:
    monkeypatch.setenv("AEGISSCAN_TRUST_PROXY", "1")
    assert hosted.client_ip(_Headers({"X-Forwarded-For": "203.0.113.5"}), ("127.0.0.1", 1)) == "127.0.0.1"


def test_the_limiter_forgets_keys_whose_events_have_expired() -> None:
    now = [0.0]
    limiter = hosted.RateLimiter(5, 10, clock=lambda: now[0])
    for i in range(hosted.RateLimiter._PRUNE_ABOVE + 500):
        limiter.allow(f"client-{i}")
    assert len(limiter._events) > hosted.RateLimiter._PRUNE_ABOVE
    now[0] = 60.0  # every earlier event is outside the window
    limiter.allow("fresh")
    assert len(limiter._events) <= 2


def test_count_and_record_do_not_disturb_the_limit() -> None:
    now = [0.0]
    limiter = hosted.RateLimiter(2, 10, clock=lambda: now[0])
    assert limiter.count("a") == 0 and "a" not in limiter._events  # looking does not create a key
    limiter.record("a")
    limiter.record("a")
    assert limiter.count("a") == 2
    now[0] = 11.0
    assert limiter.count("a") == 0


# ---- 4. git address pinning -------------------------------------------------------------------

PUBLIC_V4 = "93.184.216.34"
PUBLIC_V6 = "2606:4700:4700::1111"


def _dns(monkeypatch, answers: list[list[str]]) -> list[int]:
    """Fake DNS: the Nth lookup of any host returns answers[N] (the last one repeats)."""
    calls = [0]

    def getaddrinfo(host, port, *args, **kwargs):
        ips = answers[min(calls[0], len(answers) - 1)]
        calls[0] += 1
        return [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)) for ip in ips]

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    return calls


def _fake_git(monkeypatch) -> dict:
    seen: dict = {}

    def run(command, **kwargs):
        seen["command"] = command
        dest = Path(command[-1])
        (dest / "a.py").write_text("x = 1\n", encoding="utf-8")
        (dest / ".git").mkdir(exist_ok=True)
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(subprocess, "run", run)
    return seen


def test_git_is_told_to_connect_to_the_addresses_that_were_checked(tmp_path, monkeypatch) -> None:
    _dns(monkeypatch, [[PUBLIC_V4]])
    seen = _fake_git(monkeypatch)
    dest = tmp_path / "code"
    dest.mkdir()
    hosted.clone_repo("https://example.org/owner/repo", dest)
    command = seen["command"]
    assert f"http.curloptResolve=example.org:443:{PUBLIC_V4}" in command
    assert command[-3:-1] == ["--", "https://example.org/owner/repo"]  # the URL still follows "--"


def test_ipv6_addresses_are_bracketed_and_several_are_joined(tmp_path, monkeypatch) -> None:
    _dns(monkeypatch, [[PUBLIC_V4, PUBLIC_V6]])
    seen = _fake_git(monkeypatch)
    dest = tmp_path / "code"
    dest.mkdir()
    hosted.clone_repo("https://example.org/owner/repo", dest)
    pin = next(a for a in seen["command"] if a.startswith("http.curloptResolve="))
    prefix = "http.curloptResolve=example.org:443:"
    assert pin.startswith(prefix)
    assert set(pin[len(prefix):].split(",")) == {PUBLIC_V4, f"[{PUBLIC_V6}]"}  # order does not matter to git


def test_a_host_that_turns_private_after_validation_is_refused_without_running_git(tmp_path, monkeypatch) -> None:
    # DNS rebinding: public when the URL is validated, private when git would connect.
    _dns(monkeypatch, [[PUBLIC_V4], ["127.0.0.1"]])
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: pytest.fail("git must not run"))
    assert hosted.validate_git_url("https://example.org/owner/repo")
    dest = tmp_path / "code"
    dest.mkdir()
    with pytest.raises(hosted.GitError) as exc:
        hosted.clone_repo("https://example.org/owner/repo", dest)
    assert "private" in str(exc.value)


# ---- 5. failed-token logging and lockout ------------------------------------------------------

@pytest.fixture
def hosted_server(server, monkeypatch) -> str:
    monkeypatch.setenv("AEGISSCAN_MODE", "hosted")
    monkeypatch.setenv("AEGISSCAN_ACCESS_TOKEN", TOKEN)
    monkeypatch.setenv("AEGISSCAN_TRUST_PROXY", "1")
    monkeypatch.setattr(hosted, "_auth_failures", hosted.RateLimiter(3, 600))
    return server


def _as(client: str, token: str | None) -> dict:
    headers = {"X-Forwarded-For": client}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def test_wrong_tokens_are_refused_then_locked_out_even_for_the_right_token(hosted_server) -> None:
    url = hosted_server + "/api/history"
    assert [_call(url, _as("198.51.100.1", "w" * 24)).status for _ in range(3)] == [401, 401, 401]
    assert _call(url, _as("198.51.100.1", "w" * 24)).status == 429
    assert _call(url, _as("198.51.100.1", TOKEN)).status == 429  # locked: the right token does not help


def test_the_lockout_is_per_client_and_right_tokens_never_count(hosted_server) -> None:
    url = hosted_server + "/api/history"
    for _ in range(4):
        _call(url, _as("198.51.100.1", "bad-token-value-here-xx"))
    assert _call(url, _as("198.51.100.2", TOKEN)).status == 200  # another client is unaffected
    assert all(_call(url, _as("198.51.100.3", TOKEN)).status == 200 for _ in range(10))  # no failures recorded


def test_a_missing_token_counts_and_is_logged_without_the_token(hosted_server, caplog) -> None:
    caplog.set_level(logging.WARNING, logger="scanner.server.app")
    wrong = "this-wrong-token-must-not-be-logged"
    _call(hosted_server + "/api/history", _as("198.51.100.7", wrong))
    _call(hosted_server + "/api/history", _as("198.51.100.7", None))
    text = "\n".join(r.getMessage() for r in caplog.records)
    assert "198.51.100.7" in text and "Rejected" in text
    assert wrong not in text and TOKEN not in text


def test_local_mode_has_no_lockout(server, monkeypatch) -> None:
    monkeypatch.setattr(hosted, "_auth_failures", hosted.RateLimiter(1, 600))
    assert not hosted.auth_locked("127.0.0.1")


# ---- 6. /api/history limit --------------------------------------------------------------------

def test_a_non_numeric_limit_is_a_400_not_a_crash(server) -> None:
    response = _call(server + "/api/history?limit=abc")
    assert response.status == 400
    assert "whole number" in json.loads(response.read())["error"]


def test_the_limit_is_clamped(server, monkeypatch) -> None:
    asked: list[int] = []

    class FakeHistory:
        def get_history(self, limit=20):
            asked.append(limit)
            return []

    monkeypatch.setattr("scanner.storage.history.ScanHistoryDB", FakeHistory)
    monkeypatch.setattr("scanner.storage.results.kept_ids", lambda: set())
    for raw in ("7", "99999", "-5", "0"):
        assert _call(server + f"/api/history?limit={raw}").status == 200
    assert asked == [7, 500, 1, 1]

"""
Local annotation server (stdlib only). Binds to 127.0.0.1 and checks the Host header and a
per-run token, so a web page you happen to have open cannot read or write reviews.

Roles: a server is started either as a reviewer or as an adjudicator, never both. A reviewer's
endpoints return only what ``Store.view`` whitelists: code, a redacted path, language, and the
reviewer's own earlier answer. Nothing about the scanner, severity, origin, or another reviewer.
"""
from __future__ import annotations

import html
import json
import secrets
from dataclasses import dataclass, field
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from scanner.annotation.store import Store, StoreError
from scanner.annotation.ui import PAGE

MAX_BODY = 64 * 1024

try:   # optional: nicer highlighting when Pygments is installed
    from pygments import highlight as _highlight
    from pygments.formatters import HtmlFormatter
    from pygments.lexers import get_lexer_by_name
except ImportError:   # pragma: no cover
    _highlight = None

_LEXER = {"python": "python", "javascript": "javascript", "typescript": "typescript", "java": "java",
          "go": "go", "php": "php", "csharp": "csharp"}


def highlight_lines(code: str, language: str) -> list[str]:
    """HTML for each line of *code*. Always escaped; token spans come only from Pygments."""
    lines = code.split("\n")
    name = _LEXER.get(language)
    if _highlight is None or name is None:
        return [html.escape(x) for x in lines]
    try:
        out = _highlight(code, get_lexer_by_name(name), HtmlFormatter(nowrap=True))
    except Exception:   # a lexer failure must never block a review
        return [html.escape(x) for x in lines]
    rows = out.split("\n")
    if len(rows) != len(lines):
        return [html.escape(x) for x in lines]
    return rows


@dataclass
class Context:
    store: Store
    dataset: str
    version: int
    role: str                       # "reviewer" or "adjudicator"
    name: str
    port: int = 0
    token: str = field(default_factory=lambda: secrets.token_urlsafe(24))


class _Handler(BaseHTTPRequestHandler):
    ctx: Context
    server_version = "AegisAnnotate"

    # -- plumbing
    def log_message(self, fmt: str, *args: object) -> None:   # keep the console quiet
        return

    def _host_ok(self) -> bool:
        return self.headers.get("Host", "") in (f"127.0.0.1:{self.ctx.port}", f"localhost:{self.ctx.port}")

    def _send(self, status: int, body: bytes, ctype: str = "application/json") -> None:
        self.send_response(status)
        self.send_header("Content-Type", f"{ctype}; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
                         "connect-src 'self'; base-uri 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, data: object, status: int = 200) -> None:
        self._send(status, json.dumps(data).encode())

    def _error(self, status: int, msg: str) -> None:
        self._json({"error": msg}, status)

    def _authorised(self) -> bool:
        return secrets.compare_digest(self.headers.get("X-Token", ""), self.ctx.token)

    def _body(self) -> dict | None:
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None
        if n <= 0 or n > MAX_BODY:
            return None
        try:
            data = json.loads(self.rfile.read(n))
        except ValueError:
            return None
        return data if isinstance(data, dict) else None

    # -- routing
    def do_GET(self) -> None:   # noqa: N802 (http.server API)
        self._route("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._route("POST")

    def _route(self, method: str) -> None:
        if not self._host_ok():
            return self._error(HTTPStatus.FORBIDDEN, "bad host")
        url = urlparse(self.path)
        if method == "GET" and url.path == "/":
            page = PAGE.replace("__TOKEN__", self.ctx.token).replace("__ROLE__", self.ctx.role)
            return self._send(200, page.encode(), "text/html")
        if not url.path.startswith("/api/") or not self._authorised():
            return self._error(HTTPStatus.FORBIDDEN, "forbidden")
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        try:
            result = self.dispatch(method, url.path, query)
        except StoreError as e:
            return self._error(HTTPStatus.BAD_REQUEST, str(e))
        if result is None:
            return self._error(HTTPStatus.NOT_FOUND, "not found")
        self._json(result)

    def dispatch(self, method: str, path: str, query: dict) -> object | None:
        c = self.ctx
        if method == "GET" and path == "/api/state":
            return {"role": c.role, "name": c.name, **self._state()}
        if c.role == "reviewer":
            return self._reviewer(method, path, query)
        return self._adjudicator(method, path, query)

    def _state(self) -> dict:
        c = self.ctx
        return {"progress": c.store.progress(c.dataset, c.version, c.name)} if c.role == "reviewer" else {}

    # -- reviewer
    def _reviewer(self, method: str, path: str, query: dict) -> object | None:
        c = self.ctx
        if method == "GET" and path == "/api/next":
            queue = c.store.queue(c.dataset, c.version, c.name)
            return {"id": queue[0] if queue else None, "progress": c.store.progress(c.dataset, c.version, c.name)}
        if method == "GET" and path == "/api/location":
            v = c.store.view(c.dataset, c.version, query.get("id", ""), c.name)
            v["lines"] = highlight_lines(v.pop("code"), v["language"])
            return v
        if method == "POST" and path == "/api/review":
            b = self._body()
            if b is None:
                raise StoreError("bad request body")
            c.store.submit_review(
                c.dataset, c.version, str(b.get("id", "")), c.name,
                verdict=str(b.get("verdict", "")), cwe=_opt(b.get("cwe")), confidence=str(b.get("confidence", "")),
                reachable=bool(b.get("reachable", True)), leak=bool(b.get("leak", False)),
                evidence=str(b.get("evidence", "")),
            )
            return {"ok": True, "progress": c.store.progress(c.dataset, c.version, c.name)}
        return None

    # -- adjudicator (stage 2)
    def _adjudicator(self, method: str, path: str, query: dict) -> object | None:
        c = self.ctx
        if method == "GET" and path == "/api/disputes":
            return {"disputes": c.store.disputes(c.dataset, c.version)}
        if method == "GET" and path == "/api/summary":
            return c.store.summary(c.dataset, c.version)
        if method == "GET" and path == "/api/dispute":
            v = c.store.dispute_view(c.dataset, c.version, query.get("id", ""), c.name)
            v["lines"] = highlight_lines(v.pop("code"), v["language"])
            return v
        if method == "POST" and path == "/api/adjudicate":
            b = self._body()
            if b is None:
                raise StoreError("bad request body")
            c.store.adjudicate(
                c.dataset, c.version, str(b.get("id", "")), c.name,
                verdict=str(b.get("verdict", "")), cwe=_opt(b.get("cwe")),
                confidence=str(b.get("confidence", "")), rationale=str(b.get("rationale", "")),
            )
            return {"ok": True, "disputes": c.store.disputes(c.dataset, c.version)}
        return None


def _opt(v: object) -> str | None:
    return str(v) if v not in (None, "") else None


def make_server(ctx: Context, host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    """Build (not start) the server. ``port=0`` picks a free port; ctx.port is set to it."""
    if host != "127.0.0.1":
        raise ValueError("the annotation server only binds to 127.0.0.1")
    handler = type("Handler", (_Handler,), {"ctx": ctx})
    srv = ThreadingHTTPServer((host, port), handler)
    ctx.port = srv.server_address[1]
    return srv

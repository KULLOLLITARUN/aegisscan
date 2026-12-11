"""
SemgrepRunner — wraps Semgrep CLI and normalizes output to Finding.

Config: --config=p/python --config=p/javascript (no login required, OSS ruleset).
This choice is intentional (plan §2 + user decision): a V1 static layer that
blocks headlessly waiting for auth is a bad foundation.

Semgrep is optional: if not on PATH the runner logs a warning and returns [].

Confidence mapping note:
  The severity→confidence values are heuristic mappings, not yet calibrated —
  revisit after benchmark runs in §7 of the plan.
"""
from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

from scanner.models.cwe import parse_cwe
from scanner.models.finding import Finding, Severity
from scanner.static_analysis import status
from scanner.static_analysis.audit import as_audit, is_semgrep_audit
from scanner.static_analysis.scope import batches

log = logging.getLogger(__name__)


def _find_tool(name: str) -> str | None:
    """Find a tool on PATH or in the current venv's Scripts directory."""
    found = shutil.which(name)
    if found:
        return found
    # Fallback: check the active venv's Scripts directory (pip-installed tools)
    if hasattr(sys, 'prefix'):
        venv_scripts = Path(sys.prefix) / "Scripts" / f"{name}.exe"
        if venv_scripts.is_file():
            return str(venv_scripts)
        venv_bin = Path(sys.prefix) / "bin" / name
        if venv_bin.is_file():
            return str(venv_bin)
    return None

# heuristic mapping, not yet calibrated — revisit after benchmark runs in §7
_SEMGREP_SEVERITY_MAP: dict[str, Severity] = {
    "ERROR":   Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "INFO":    Severity.LOW,
}

_SEMGREP_CONFIDENCE: dict[str, float] = {
    "ERROR":   0.80,
    "WARNING": 0.75,   # was 0.65; the benchmark showed WARNING findings correct ~90% of the time
    "INFO":    0.50,
}

_SEMGREP_CONFIGS = ["p/python", "p/javascript", "p/owasp-top-ten", "p/security-audit", "p/nodejsscan"]

#: AegisScan's own rules (bundled with the package); they run offline alongside the registry packs.
_RULES_DIR = Path(__file__).parent / "rules"
_LOCAL_RULES = _RULES_DIR / "js_security.yml"
# AegisScan's own rules, one file per language (js, java, go, php, csharp), loaded next to the registry packs.
_LOCAL_RULE_FILES = tuple(sorted(_RULES_DIR.glob("*_security.yml")))


# Words that decide a category. Matched against whole words of the rule id, never inside a word:
# a substring test sent `monkey-patch` to secrets, `author` to access_control and `operand` to crypto.
# `_CATEGORY_STEMS` are matched as word prefixes, which is safe for long stems (`injection`,
# `credential`) and so also covers `credentials`, `hashing`, `exec`/`execute`.
_CATEGORY_WORDS: tuple[tuple[str, frozenset[str], tuple[str, ...]], ...] = (
    ("injection", frozenset({"sqli", "xss", "ssrf", "rce", "xxe"}), ("injection", "command", "exec")),
    ("secrets", frozenset({"secret", "secrets", "key", "keys", "apikey", "token", "tokens", "password",
                           "passwords", "passwd"}), ("credential",)),
    ("access_control", frozenset({"auth", "authn", "authz", "csrf", "access", "permission", "permissions",
                                  "privilege", "privileges"}), ("authentication", "authorization", "unauthenticated")),
    ("crypto", frozenset({"crypto", "hash", "hashes", "cipher", "tls", "ssl", "rand", "random", "md5", "sha1"}),
     ("cryptograph", "hashing", "encrypt", "decrypt")),
    ("performance", frozenset({"perf", "performance", "n+1", "cache", "complexity"}), ()),
)

# CWE ids that name a category outright. A rule that carries a CWE is more reliable than its id.
_CWE_CATEGORY: dict[int, str] = {
    **dict.fromkeys((20, 22, 23, 77, 78, 79, 88, 89, 90, 91, 94, 95, 98, 113, 117, 611, 643, 652, 918), "injection"),
    502: "deserialization",   # the project's benchmark labels pickle and yaml.load this way
    **dict.fromkeys((256, 259, 321, 522, 532, 798), "secrets"),
    **dict.fromkeys((284, 285, 287, 306, 352, 639, 862, 863), "access_control"),
    **dict.fromkeys((295, 310, 326, 327, 328, 329, 330, 331, 338, 347), "crypto"),
}


def _category_from_cwe(metadata: object) -> str | None:
    """Category named by the first mapped CWE in the rule's metadata, or None."""
    if not isinstance(metadata, dict):
        return None
    cwe = metadata.get("cwe")
    for entry in cwe if isinstance(cwe, list) else [cwe]:
        match = _CWE_NUMBER_RE.search(str(entry or ""))
        if match and int(match.group(1)) in _CWE_CATEGORY:
            return _CWE_CATEGORY[int(match.group(1))]
    return None


def _infer_category(rule_id: str, metadata: object = None) -> str:
    """Category for a Semgrep rule: its CWE if it names one, else whole words of the rule id."""
    by_cwe = _category_from_cwe(metadata)
    if by_cwe:
        return by_cwe
    words = [w for w in re.split(r"[^a-z0-9+]+", rule_id.lower()) if w]
    for category, exact, stems in _CATEGORY_WORDS:
        if any(w in exact or w.startswith(stems) for w in words):
            return category
    return "best_practices"


def _rule_timeout_args() -> list[str]:
    """``--timeout N`` when AEGISSCAN_SEMGREP_RULE_TIMEOUT_S is set: seconds one rule may spend on one file.

    Unset (the default), Semgrep keeps its own limit (5 s), after which it drops that rule's results for
    the file (and the whole file after a few such timeouts). Large source files can exceed it; a higher
    value trades scan time for those findings. 0 means no limit, as in Semgrep.
    """
    raw = os.environ.get("AEGISSCAN_SEMGREP_RULE_TIMEOUT_S", "").strip()
    try:
        seconds = int(raw)
    except ValueError:
        return []
    return ["--timeout", str(seconds)] if seconds >= 0 else []


def _semgrep_timeout() -> int:
    """Seconds Semgrep may run. Shorter in hosted mode so a slow Semgrep cannot use up the whole scan limit."""
    try:
        return max(10, int(os.environ["AEGISSCAN_SEMGREP_TIMEOUT_S"]))
    except (KeyError, ValueError):
        return 150 if os.environ.get("AEGISSCAN_MODE", "").strip().lower() == "hosted" else 300


def _kill_tree(proc: subprocess.Popen) -> None:
    """Stop Semgrep and the semgrep-core workers it started (killing only the parent leaves them running)."""
    try:
        if sys.platform == "win32":
            subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True, timeout=15)
        else:
            proc.kill()
    except Exception:  # noqa: BLE001 - best effort
        pass
    try:
        proc.kill()
    except Exception:  # noqa: BLE001
        pass


def _run_bounded(cmd: list[str], timeout_s: int) -> subprocess.CompletedProcess:
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace")
    try:
        out, err = proc.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        _kill_tree(proc)
        proc.communicate()
        raise
    return subprocess.CompletedProcess(cmd, proc.returncode, out, err)


def run_semgrep(
    target: Path,
    files: list[Path] | None = None,
    exclude_dirs: frozenset[str] = frozenset(),
    use_local_rules: bool = True,
) -> list[Finding]:
    """
    Run Semgrep on *target* and return normalized Findings.

    Directories named in *exclude_dirs* (``.aegisscan.toml``) are skipped. With *files*
    (``--changed-only``) only those files are scanned, in as few Semgrep runs as the command-line
    length allows; the caller has already dropped excluded files, since ``--exclude`` does not
    apply to explicitly listed files. ``use_local_rules=False`` runs only the registry rulesets
    (used by the benchmark to measure plain Semgrep). Returns [] if Semgrep is not installed or produces no output.
    """
    semgrep_bin = _find_tool("semgrep")
    if semgrep_bin is None:
        log.warning("semgrep not found on PATH or venv — skipping")
        status.problem("semgrep", "not installed")
        return []

    config_flags = []
    for cfg in _SEMGREP_CONFIGS:
        config_flags += ["--config", cfg]
    for rule_file in _LOCAL_RULE_FILES if use_local_rules else ():
        config_flags += ["--config", str(rule_file)]

    base = [
        semgrep_bin, "scan",
        *config_flags,
        "--json",
        "--quiet",
        "--no-git-ignore",        # respect our own ignore list, not semgrep's
        # Without a project root, Semgrep treats a folder that is not a Git repo as "somewhere inside
        # your disk" and walks up and around the user's profile folders (minutes of wasted time).
        # Pinning the root to the scanned folder keeps it there and also avoids creating any files.
        *(["--project-root", str(target)] if Path(target).is_dir() else []),
        "--metrics=off",
        *_rule_timeout_args(),
        *(arg for d in sorted(exclude_dirs) for arg in ("--exclude", d)),
    ]

    if files is None:
        findings = _run_semgrep_once([*base, str(target)])
    else:
        if not files:
            return []
        findings = []
        for batch in batches(files, fixed_len=sum(len(a) + 1 for a in base)):
            findings.extend(_run_semgrep_once([*base, *batch]))
    log.info("Semgrep: %d findings in %s", len(findings), target)
    return findings


def _error_type(err: dict) -> str:
    """Semgrep's error type in lower case; it is a string, or a list whose first item is the name."""
    kind = err.get("type")
    if isinstance(kind, list):
        kind = kind[0] if kind else ""
    return str(kind or "").lower()


def _relative(path: str, root: Path | None) -> str:
    """*path* relative to the scanned folder (posix), or its bare name: never a local folder name."""
    p = Path(path)
    if root is not None:
        try:
            return (p if p.is_absolute() else root / p).resolve().relative_to(root.resolve()).as_posix()
        except (OSError, ValueError):
            pass
    return p.name


# Error types (lower case, spaces and underscores removed) after which Semgrep has dropped some or all of
# a file's results: a rule or the data-flow analysis ran out of time, memory or stack, a rule matched too
# often and was cut off, or the engine failed on the file. Parse errors are not here: Semgrep still scans
# the parts it could read, and they repeat identically on every run.
_STOPPED_EARLY = ("timeout", "memory", "stackoverflow", "toomanymatches", "fatalerror")


def _stopped_early(err: dict) -> bool:
    kind = _error_type(err).replace(" ", "").replace("_", "")
    # Semgrep's OCaml engine can fail on a file with a system error (Sys_error: a file it could not
    # open or read) under a type that is not one of the words above; the message is the only sign.
    return any(word in kind for word in _STOPPED_EARLY) or "sys_error" in str(err.get("message", "")).lower()


def _unreadable(err: dict) -> bool:
    """A syntax-error warning (Semgrep could not parse the file)."""
    return "syntaxerror" in _error_type(err).replace(" ", "").replace("_", "")


def _report_gave_up(errors: list, root: Path | None, with_results: set[str] | None = None) -> None:
    """Report files where Semgrep stopped early (see ``_STOPPED_EARLY``), and keep every per-file error.

    Semgrep files these as warnings, not errors, and drops that file's results for the rule (after a
    few timeouts, for the whole file), while the scan still "succeeds". Two runs of the same folder
    then differ by whichever files happened to time out, and a partial scan looked complete. Users
    see a warning; the benchmark counts a pair incomplete only when one of these is a fix-region file.
    Every per-file warning's type is also recorded (``status.file_error``), so a file whose results
    vanish between two runs can be explained afterwards.
    """
    warnings = [err for err in errors if isinstance(err, dict) and err.get("level") != "error"]
    for err in warnings:
        kind = err.get("type")
        if isinstance(kind, list):
            kind = kind[0] if kind else ""
        # A warning that names no file is kept too: it may explain results missing from any file.
        where = _relative(str(err["path"]), root) if err.get("path") else "(no path)"
        status.file_error("semgrep", where, str(kind or "unknown"))
    # A system error that names no file still means some file's results are missing: say so.
    if any(not err.get("path") and "sys_error" in str(err.get("message", "")).lower() for err in errors
           if isinstance(err, dict)):
        log.warning("Semgrep hit a system error (Sys_error) on a file it does not name")
        status.problem("semgrep", "hit a system error (Sys_error) on a file it did not name, so results for "
                                  "some files may be missing")
    # A syntax error normally leaves the readable parts scanned, so it only counts when the file has no
    # results at all (run 11: a valid web.py reported "Other syntax error" once and lost every result).
    # ``with_results`` None means the caller cannot tell, so none are counted.
    stopped = [err for err in errors if isinstance(err, dict) and err.get("path")
               and (_stopped_early(err) or (_unreadable(err) and with_results is not None
                                           and _relative(str(err["path"]), root) not in with_results))]
    files = sorted({_relative(str(err["path"]), root) for err in stopped})
    if not files:
        return
    shown = ", ".join(files[:3]) + (f" and {len(files) - 3} more" if len(files) > 3 else "")
    log.warning("Semgrep gave up on %d file(s) (rule timeout, memory or other limit): %s", len(files), shown)
    # Only a rule timeout is helped by more time per rule; say so only then.
    hint = ("; AEGISSCAN_SEMGREP_RULE_TIMEOUT_S gives each rule more time"
            if any(_error_type(err) == "timeout" for err in stopped) else "")
    status.gave_up_on("semgrep", files, f"gave up on {len(files)} file(s) (a rule timed out, ran out of "
                                        f"memory or stopped early), so results for them may be missing: "
                                        f"{shown}{hint}")


def _project_root(cmd: list[str]) -> Path | None:
    """The folder passed to Semgrep with ``--project-root`` (the scanned folder), if any."""
    try:
        return Path(cmd[cmd.index("--project-root") + 1])
    except (ValueError, IndexError):
        return None


def _run_semgrep_once(cmd: list[str]) -> list[Finding]:
    """Run one Semgrep command line and normalise its JSON output."""
    timeout_s = _semgrep_timeout()
    try:
        proc = _run_bounded(cmd, timeout_s)
    except subprocess.TimeoutExpired:
        log.warning("Semgrep stopped after %d s; continuing with the other tools' results", timeout_s)
        status.problem("semgrep", f"timed out after {timeout_s} s")
        return []
    except (FileNotFoundError, OSError) as exc:
        log.warning("Semgrep subprocess failed: %s", exc)
        status.problem("semgrep", f"could not be started ({exc})")
        return []

    output = proc.stdout.strip()
    if not output:
        # With --json Semgrep always prints a document, even with no results.
        log.warning("Semgrep produced no output (exit %d): %s", proc.returncode, proc.stderr.strip()[:200])
        status.problem("semgrep", f"produced no report (exit {proc.returncode})")
        return []

    try:
        data = json.loads(output)
    except json.JSONDecodeError as exc:
        log.warning("Semgrep output is not valid JSON: %s", exc)
        status.problem("semgrep", "produced an unreadable report")
        return []

    # A single invalid config (e.g. a renamed registry pack -> HTTP 404) makes Semgrep
    # exit 7 with zero results, which used to look identical to "nothing found".
    for err in data.get("errors", []):
        if err.get("level") == "error":
            message = str(err.get("message", ""))[:200]
            log.warning("Semgrep error (exit %d): %s", proc.returncode, message)
            status.problem("semgrep", f"reported an error, results may be incomplete: {message}")
    root = _project_root(cmd)
    _report_gave_up(data.get("errors", []), root,
                    {_relative(str(r["path"]), root) for r in data.get("results", []) if r.get("path")})

    findings: list[Finding] = []
    seen: set[tuple] = set()
    for item in data.get("results", []):
        # Semgrep can report one match several times (seen with `$X.$M($ARG, ...)` rules); the
        # deduplicator never merges two findings from the same source, so drop exact repeats here.
        start, end = item.get("start", {}), item.get("end", {})
        key = (item.get("check_id"), item.get("path"),
               start.get("line"), start.get("col"), end.get("line"), end.get("col"))
        if key in seen:
            continue
        seen.add(key)
        if _is_known_misfire(item):
            log.debug("Semgrep: dropped a known mis-match of %s at %s:%s", item.get("check_id"), item.get("path"), start.get("line"))
            continue
        try:
            findings.append(_normalize(item))
        except Exception as exc:
            log.debug("Failed to normalize Semgrep result: %s — %s", item, exc)

    return findings


def _rule_confidence(metadata: object) -> float | None:
    """A rule's own ``aegis_confidence`` (bundled rules set it), or None to use the severity default.

    Rubric for bundled rules, by the shape of the rule and not by benchmark results: 0.90 unsafe by
    construction or a visible request source; 0.85 a dangerous sink guarded to non-literal
    arguments; 0.80 request-driven or name-based weak crypto; 0.70 a sink whose argument may or may
    not be attacker-controlled (no taint tracking).
    """
    if not isinstance(metadata, dict):
        return None
    # Stored as a quoted string ("0.85") because Semgrep's rule loader rejects float metadata values.
    value = metadata.get("aegis_confidence")
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        return None
    try:
        number = float(value)
    except ValueError:
        return None
    return number if 0.0 < number <= 1.0 else None


#: What Semgrep puts in ``extra.lines`` when it will not show the code (no login to the Semgrep app).
_HIDDEN_LINES = "requires login"
_MAX_EVIDENCE_LINES = 5

_LOGGER_CREDENTIAL_RULE = "python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure"
_REDOS_RULE = "ajinabraham.njsscan.dos.regex_dos.regex_dos"
_HTTP_RULE = "python.lang.security.audit.insecure-transport.requests.request-with-http.request-with-http"
_APP_RUN_RULE = "python.flask.security.audit.app-run-security-config.avoid_using_app_run_directly"
_CWE_NUMBER_RE = re.compile(r"CWE-(\d+)", re.IGNORECASE)
_HTTP_URL_RE = re.compile(r"http://[^\s'\"<>)]+")
_LOOPBACK_URL_RE = re.compile(r"http://(?:localhost|127(?:\.\d{1,3}){3}|\[?::1\]?|0\.0\.0\.0)(?=[:/]|$)", re.IGNORECASE)
# "hardcoded secret "<the logged literal>" being logged": the literal the registry rule quotes back.
_LOGGED_LITERAL_RE = re.compile(r'hardcoded secret "(?P<literal>.*)" being logged', re.DOTALL)
# A printf-style (%s, %d, %-5.2f) or str.format ({}, {0}, {name}) placeholder: the value arrives at run time.
_FORMAT_PLACEHOLDER_RE = re.compile(r"%[-+ #0]*\d*(?:\.\d+)?[sdifrxXeEgGcab]|\{[^{}\s]*\}")
# Calls that take a regular expression, and the RegExp constructor.
_REGEX_USE_RE = re.compile(r"\bRegExp\b|\.(?:test|match|matchAll|exec|search|replace|replaceAll|split)\s*\(")


def _source_text(item: dict) -> str:
    """The flagged source lines, read from the file (at most a few), or "" if they cannot be read."""
    start = int(item.get("start", {}).get("line") or 0)
    end = int(item.get("end", {}).get("line") or start)
    if start < 1:
        return ""
    try:
        with open(item["path"], encoding="utf-8", errors="replace") as handle:
            lines = handle.read().splitlines()
    except (OSError, KeyError):
        return ""
    return "\n".join(lines[start - 1:min(end, start - 1 + _MAX_EVIDENCE_LINES)]).strip()


def _evidence(item: dict) -> str:
    """Semgrep's matched lines, or the real source lines when it hides them behind a login."""
    shown = (item.get("extra", {}).get("lines") or "").strip()
    return _source_text(item) if shown.lower() in ("", _HIDDEN_LINES) else shown


def _only_loopback_http(item: dict) -> bool:
    """True when every ``http://`` address in the file points at this machine (a local demo or test).

    The rule may fire on ``requests.post(URL, ...)`` where the address is a constant defined
    elsewhere in the file, so the whole file is read, not just the matched lines.
    """
    try:
        text = Path(item["path"]).read_text(encoding="utf-8", errors="replace")
    except (OSError, KeyError):
        return False
    urls = _HTTP_URL_RE.findall(text)
    return bool(urls) and all(_LOOPBACK_URL_RE.match(u) for u in urls)


def _is_known_misfire(item: dict) -> bool:
    """True for a match of a registry rule that is wrong in a way the match itself proves.

    Two guards, each tied to one rule id and to the evidence that the rule's own claim is untrue:
      * logger credential disclosure: the "secret" is a log message template (``%d secrets found``),
        so no secret value is hardcoded in it;
      * regex DoS: the flagged lines contain no regular expression at all.
    Anything else, and any doubt (code that cannot be read), keeps the finding.
    """
    rule = item.get("check_id", "")
    if rule == _LOGGER_CREDENTIAL_RULE:
        match = _LOGGED_LITERAL_RE.search(item.get("extra", {}).get("message", ""))
        return bool(match and _FORMAT_PLACEHOLDER_RE.search(match.group("literal")))
    if rule == _REDOS_RULE:
        code = _source_text(item)
        return bool(code) and not _REGEX_USE_RE.search(code)
    if rule == _APP_RUN_RULE:
        return True      # a maintainability hint ("ignored by flask run"); debug=True has its own rule
    if rule == _HTTP_RULE:
        return _only_loopback_http(item)
    return False


_MAX_FIX_CHARS = 500
_MAX_REFERENCES = 5
_REFERENCE_RE = re.compile(r"https?://[^\s<>\"'`]+")


def _rule_fix(meta: dict) -> str | None:
    """The rule's own suggested replacement (Semgrep's ``fix``), or None when the rule has none.

    Semgrep fills the rule's metavariables with matched code, so this text can quote the scanned
    file: it is kept as data (masked like any other text field) and capped in length.
    """
    fix = meta.get("fix")
    if not isinstance(fix, str) or not fix.strip():
        return None
    fix = fix.strip()
    return fix if len(fix) <= _MAX_FIX_CHARS else fix[:_MAX_FIX_CHARS].rstrip() + " …"


def _rule_references(metadata: dict | None) -> list[str]:
    """The rule's documentation links: bare http(s) addresses only, deduplicated, at most a few."""
    raw = (metadata or {}).get("references")
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list):
        return []
    out: list[str] = []
    for value in raw:
        if isinstance(value, str) and _REFERENCE_RE.fullmatch(value.strip()) and value.strip() not in out:
            out.append(value.strip())
        if len(out) == _MAX_REFERENCES:
            break
    return out


def _normalize(item: dict) -> Finding:
    meta  = item.get("extra", {})
    sev   = meta.get("severity", "INFO").upper()
    start = item.get("start", {})
    end   = item.get("end", {})

    finding = Finding(
        file_path=Path(item["path"]),
        issue_type=meta.get("message", "Semgrep finding")[:120],
        category=meta.get("metadata", {}).get("aegis_category") or _infer_category(item.get("check_id", ""), meta.get("metadata")),
        severity=_SEMGREP_SEVERITY_MAP.get(sev, Severity.INFO),
        confidence=_rule_confidence(meta.get("metadata")) or _SEMGREP_CONFIDENCE.get(sev, 0.50),
        line_start=int(start.get("line", 1)),
        line_end=int(end.get("line", start.get("line", 1))),
        evidence=_evidence(item),
        explanation=meta.get("message", ""),
        suggested_fix=_rule_fix(meta),
        references=_rule_references(meta.get("metadata")),
        rule_source="semgrep",
        cwe=parse_cwe((meta.get("metadata") or {}).get("cwe")),
    )
    return as_audit(finding) if is_semgrep_audit(meta.get("metadata")) else finding

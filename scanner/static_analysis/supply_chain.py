"""
Supply-chain checks: code that runs when a dependency is installed, and dependencies that come from
somewhere other than a normal registry release.

Pure Python, nothing sent anywhere (so no registry lookups: a package that does not exist is not detected).
Findings use ``rule_source="aegis-supplychain"``, category ``dependencies``.

  SC001  npm install script that downloads and runs remote code (``curl ... | sh``, ``iex (iwr ...)``)
  SC002  npm install script that decodes and runs hidden code (``base64 -d | sh``, ``node -e`` + base64, ``-enc``)
  SC003  npm install script that reaches the network (curl, wget, Invoke-WebRequest) without running what it fetched
  SC004  setup.py that fetches from the network or decodes and executes code while installing
  SC005  Dependency from an insecure or unpinned source: ``http://`` tarball or index, ``--trusted-host``,
         ``--extra-index-url`` (dependency confusion), a git URL that is not pinned to a commit
  SC006  Dependency name one typing slip away from a very popular package (possible typosquat)

Only install-time hooks (preinstall, install, postinstall; prepare and prepublish run on git installs) are read: a
``build`` or ``test`` script runs only when the project's own developer runs it.
"""
from __future__ import annotations

import ast
import json
import logging
import os
import re
from collections.abc import Iterable
from pathlib import Path

from scanner.models.finding import Finding, Severity

log = logging.getLogger(__name__)

RULE_SOURCE = "aegis-supplychain"
_MAX_FILE_BYTES = 1_000_000
_SKIP_DIRS = {".venv", "venv", "node_modules", "__pycache__", "dist", ".git", "build", "site-packages", ".tox", "vendor"}
_LIFECYCLE = ("preinstall", "install", "postinstall", "prepare", "prepublish")
_DEP_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")

_NET = r"(?:curl|wget|invoke-webrequest|iwr|invoke-restmethod|irm|bitsadmin|certutil\s+-urlcache)"
_PIPE_TO_EXEC = re.compile(rf"\b{_NET}\b[^|;&\n]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\b{_NET}\b[^|;&\n]*\|\s*(?:node|python3?|perl|ruby|iex)\b"
                           rf"|\b(?:iex|invoke-expression)\b.*\b{_NET}\b|\b{_NET}\b.*\|\s*(?:iex|invoke-expression)\b", re.IGNORECASE)
_DECODE_EXEC = re.compile(r"base64\s+(?:-d|--decode|-D)[^|;&\n]*\|\s*(?:ba|z|da|k)?sh\b|"
                          r"(?:powershell|pwsh)\b[^\n]*\s-(?:e|enc|encodedcommand)\b|"
                          r"\b(?:node|python3?|perl)\s+-[ec]\b[^\n]*(?:base64|atob|fromCharCode|b64decode|\\x[0-9a-f]{2})|"
                          r"\beval\s*\(\s*(?:atob|Buffer\.from|unescape)", re.IGNORECASE)
_NETWORK = re.compile(rf"\b{_NET}\b|\bhttps?://", re.IGNORECASE)

_REF_NPM = "https://docs.npmjs.com/cli/using-npm/scripts#life-cycle-scripts"
_REF_SC = "https://owasp.org/www-project-top-10-ci-cd-security-risks/CICD-SEC-03-Dependency-Chain-Abuse"
_REF_PIN = "https://pip.pypa.io/en/stable/topics/secure-installs/"


def _find(path: Path, text: str, pattern: str, after: int = 0) -> int:
    """1-based line of the first line at or after line *after* that matches *pattern*; *after* if none does."""
    rx = re.compile(pattern)
    lines = text.splitlines()
    for i in range(max(after - 1, 0), len(lines)):
        if rx.search(lines[i]):
            return i + 1
    return max(after, 1)


class _Out:
    def __init__(self, path: Path, text: str) -> None:
        self.path, self.lines = path, text.splitlines()
        self.findings: list[Finding] = []

    def add(self, rule: str, issue: str, sev: Severity, conf: float, line: int, why: str, fix: str, cwe: str,
            ref: str = _REF_SC) -> None:
        snippet = "\n".join(self.lines[line - 1 : line + 2]).strip()[:300]
        self.findings.append(Finding(
            file_path=self.path, issue_type=issue, category="dependencies", severity=sev, confidence=conf,
            line_start=line, line_end=line, evidence=snippet, explanation=f"[{rule}] {why}",
            suggested_fix=fix, rule_source=RULE_SOURCE, cwe=[cwe], references=[ref],
        ))


# --------------------------------------------------------------------------- npm


def _check_package_json(path: Path, text: str) -> list[Finding]:
    try:
        data = json.loads(text)
    except ValueError:
        return []
    if not isinstance(data, dict):
        return []
    out = _Out(path, text)
    own = str(data["name"]) if isinstance(data.get("name"), str) else ""
    scripts = data.get("scripts")
    start = _find(path, text, r'"scripts"\s*:')
    if isinstance(scripts, dict):
        for hook in _LIFECYCLE:
            cmd = scripts.get(hook)
            if not isinstance(cmd, str):
                continue
            line = _find(path, text, rf'"{hook}"\s*:', start)
            if _PIPE_TO_EXEC.search(cmd):
                out.add("SC001", "Install script downloads and runs remote code", Severity.HIGH, 0.85, line,
                        f"The `{hook}` script pipes a download straight into a shell or interpreter, so whatever the server "
                        "returns at install time runs on every machine and CI job that installs this package.",
                        "Ship the code in the package, or download a pinned file and verify its checksum before running it.",
                        "CWE-494", _REF_NPM)
            elif _DECODE_EXEC.search(cmd):
                out.add("SC002", "Install script runs decoded or hidden code", Severity.HIGH, 0.8, line,
                        f"The `{hook}` script decodes text (base64, encoded PowerShell, character codes) and runs the result. "
                        "Legitimate install steps have no reason to hide what they run; this is a common malware pattern.",
                        "Replace it with a plain, readable command or a script file kept in the repository.",
                        "CWE-506", _REF_NPM)
            elif _NETWORK.search(cmd):
                out.add("SC003", "Install script reaches the network", Severity.LOW, 0.5, line,
                        f"The `{hook}` script contacts the network while the package installs. This is sometimes a legitimate "
                        "binary download, but it is also how install-time malware fetches its payload.",
                        "Verify the downloaded file against a pinned checksum, or move the download out of the install step.",
                        "CWE-829", _REF_NPM)
    for section in _DEP_SECTIONS:
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for name, spec in deps.items():
            if not isinstance(name, str) or not isinstance(spec, str):
                continue
            line = _find(path, text, rf'"{re.escape(name)}"\s*:', _find(path, text, rf'"{section}"\s*:'))
            _source_issue(out, name, spec, line)
            _typosquat(out, "npm", name, line, own)
    return out.findings


def _source_issue(out: _Out, name: str, spec: str, line: int) -> None:
    s = spec.strip()
    if re.match(r"^(?:https?|ftp)://", s) and s.startswith(("http://", "ftp://")):
        out.add("SC005", "Dependency fetched over an insecure connection", Severity.MEDIUM, 0.85, line,
                f"`{name}` is installed from `{s[:80]}`, which is not encrypted, so anyone on the network path can swap the package.",
                "Use https and pin the exact version or an integrity hash, or install from the registry.", "CWE-319", _REF_SC)
    elif re.match(r"^(?:git\+|git://|github:|[\w.-]+/[\w.-]+(?:#|$)|git@)", s) or s.startswith(("https://github.com", "git+https")):
        ref = s.rpartition("#")[2] if "#" in s else ""
        if not re.fullmatch(r"(?:semver:.*|[0-9a-f]{40})", ref):
            out.add("SC005", "Git dependency not pinned to a commit", Severity.LOW, 0.6, line,
                    f"`{name}` comes from a git repository by branch or tag (`{s[:80]}`). Branches move and tags can be rewritten, "
                    "so a later install can fetch different code.",
                    "Pin to the full 40-character commit hash, for example `github:owner/repo#<sha>`.", "CWE-829", _REF_SC)


# --------------------------------------------------------------------------- Python


def _check_setup_py(path: Path, text: str) -> list[Finding]:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return []
    out = _Out(path, text)
    net_names = {"urlopen", "urlretrieve", "get", "post", "request"}
    decoders = {"b64decode", "decodebytes", "decompress", "loads", "fromhex", "unhexlify", "a85decode", "b85decode"}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn = node.func
        name = fn.attr if isinstance(fn, ast.Attribute) else fn.id if isinstance(fn, ast.Name) else ""
        owner = ast.unparse(fn.value) if isinstance(fn, ast.Attribute) else ""
        if name in ("exec", "eval") and any(
            isinstance(c, ast.Call) and getattr(c.func, "attr", getattr(c.func, "id", "")) in decoders
            for a in node.args for c in ast.walk(a)
        ):
            out.add("SC004", "setup.py decodes and executes hidden code", Severity.HIGH, 0.85, node.lineno,
                    "setup.py passes decoded data (base64, zlib, marshal ...) to exec/eval. It runs on every install of "
                    "the source distribution, and hiding the code like this is a common malware pattern.",
                    "Remove it. setup.py should build metadata, not run encoded payloads.", "CWE-506", _REF_SC)
        elif (name in ("urlopen", "urlretrieve") or (name in net_names and owner.split(".")[0] in ("requests", "httpx", "urllib3"))):
            out.add("SC004", "setup.py reaches the network while installing", Severity.MEDIUM, 0.7, node.lineno,
                    "setup.py downloads from the network during installation. What it fetches is not covered by the package's "
                    "hash or by any scanner, and it can change after you reviewed the package.",
                    "Ship what is needed inside the package, or fetch at run time with a pinned checksum.", "CWE-494", _REF_SC)
        elif owner == "os" and name == "system" or (owner == "subprocess" and name in ("call", "run", "Popen", "check_call", "check_output")):
            cmd = ast.unparse(node.args[0]) if node.args else ""
            if _NETWORK.search(cmd):
                out.add("SC004", "setup.py runs a download command", Severity.HIGH if _PIPE_TO_EXEC.search(cmd) else Severity.MEDIUM,
                        0.75, node.lineno,
                        "setup.py runs a shell command that downloads from the network while installing.",
                        "Remove the download from the install step.", "CWE-494", _REF_SC)
    return out.findings


_REQ_LINE = re.compile(r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?P<rest>[^#]*)")


def _check_requirements(path: Path, text: str) -> list[Finding]:
    out = _Out(path, text)
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        low = line.lower()
        if low.startswith(("--extra-index-url", "--index-url", "-i ", "--find-links", "-f ")):
            index_url = line.split(None, 1)[1] if " " in line else line.split("=", 1)[-1]
            if index_url.strip().lower().startswith("http://"):
                out.add("SC005", "Package index over an insecure connection", Severity.MEDIUM, 0.85, i,
                        "Packages are downloaded from this index without encryption, so anyone on the network path can swap them.",
                        "Use an https index.", "CWE-319", _REF_PIN)
            elif low.startswith("--extra-index-url"):
                out.add("SC005", "Extra package index (dependency confusion risk)", Severity.MEDIUM, 0.6, i,
                        "With --extra-index-url pip takes the highest version of a name from either index, so an attacker who "
                        "publishes your internal package name on PyPI with a higher version wins.",
                        "Use --index-url for a single trusted index, or pin hashes with --require-hashes.", "CWE-427", _REF_PIN)
            continue
        if low.startswith("--trusted-host"):
            out.add("SC005", "TLS verification turned off for a host", Severity.MEDIUM, 0.85, i,
                    "--trusted-host tells pip to accept this host without a valid certificate.",
                    "Fix the certificate and remove the option.", "CWE-295", _REF_PIN)
            continue
        if line.startswith("-"):
            continue
        url = re.search(r"(?:@\s*|^)((?:git\+)?(?:https?|ssh|git)://\S+)", line)
        if url:
            target = url.group(1)
            if target.startswith("http://") and not target.startswith("git+"):
                out.add("SC005", "Dependency fetched over an insecure connection", Severity.MEDIUM, 0.85, i,
                        f"`{target[:80]}` is not encrypted, so anyone on the network path can swap the package.",
                        "Use https and pin a hash.", "CWE-319", _REF_PIN)
            elif target.startswith(("git+", "git://")) and not re.search(r"@[0-9a-f]{40}\b", target):
                out.add("SC005", "Git dependency not pinned to a commit", Severity.LOW, 0.6, i,
                        f"`{target[:80]}` follows a branch or tag, which can change between installs.",
                        "Pin to the full 40-character commit hash: `...repo.git@<sha>`.", "CWE-829", _REF_PIN)
            continue
        m = _REQ_LINE.match(line)
        if m:
            _typosquat(out, "pypi", m.group("name"), i, "")
    return out.findings


# --------------------------------------------------------------------------- look-alike names

_POPULAR = {
    "pypi": set("""requests urllib3 numpy pandas boto3 botocore setuptools certifi charset-normalizer idna typing-extensions
        python-dateutil six pyyaml cryptography packaging jmespath s3transfer pip wheel attrs pytest cffi pycparser
        rsa pyasn1 click jinja2 markupsafe pydantic flask django sqlalchemy scipy matplotlib pillow tqdm colorama
        protobuf grpcio awscli werkzeug psycopg2 lxml beautifulsoup4 selenium openpyxl scikit-learn tensorflow torch
        fastapi uvicorn aiohttp httpx redis celery gunicorn paramiko pymysql pycryptodome simplejson docutils
        pygments setuptools-scm tomli virtualenv filelock platformdirs zipp importlib-metadata decorator pytz
        psycopg googleapis-common-protos google-api-core cachetools oauthlib requests-oauthlib pyparsing regex scrapy
        keras h5py sympy networkx joblib transformers openai anthropic langchain pyjwt bcrypt passlib""".split()),
    "npm": set("""lodash react react-dom express axios chalk commander debug moment request async underscore uuid
        typescript webpack babel-core eslint jquery vue angular next tslib glob rimraf mkdirp minimist yargs
        inquirer colors semver body-parser cors dotenv mongoose mysql redis socket.io passport jsonwebtoken bcrypt
        bluebird fs-extra node-fetch cheerio puppeteer jest mocha chai sinon prettier rollup vite nodemon
        classnames prop-types immutable redux react-redux rxjs core-js regenerator-runtime ws underscore.string
        handlebars ejs pug marked highlight.js validator joi nanoid dayjs date-fns bootstrap tailwindcss
        postcss autoprefixer sass less gulp grunt browserify through2 readable-stream safe-buffer inherits""".split()),
}


def _normalise(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.lower())


def _one_slip(a: str, b: str) -> bool:
    """True when *a* is *b* with one adjacent swap, one missing letter or one doubled letter."""
    if a == b:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        return len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]]
    if len(a) == len(b) - 1:   # a letter is missing
        return any(a == b[:i] + b[i + 1:] for i in range(len(b)))
    if len(a) == len(b) + 1:   # a letter is doubled
        return any(a == b[:i] + b[i] + b[i:] for i in range(len(b)))
    return False


def _typosquat(out: _Out, eco: str, name: str, line: int, own: str) -> None:
    if name.startswith("@"):
        return
    n = _normalise(name)
    if len(n) < 6 or n in {_normalise(p) for p in _POPULAR[eco]} or n == _normalise(own):
        return
    for p in sorted(_POPULAR[eco]):
        pn = _normalise(p)
        if len(pn) >= 6 and _one_slip(n, pn):
            out.add("SC006", "Dependency name looks like a popular package", Severity.LOW, 0.4, line,
                    f"`{name}` is one typing slip away from the popular package `{p}`. Attackers publish look-alike names "
                    "hoping a typo installs their code. This is a name heuristic only: nothing was looked up.",
                    f"Check that `{name}` is really the package you meant, and that you did not intend `{p}`.",
                    "CWE-1357", _REF_SC)
            return


# --------------------------------------------------------------------------- entry points


def analyze_file(path: Path) -> list[Finding]:
    """Supply-chain findings for one manifest file; never raises."""
    try:
        if path.stat().st_size > _MAX_FILE_BYTES:
            return []
        text = path.read_text(encoding="utf-8", errors="replace")
        name = path.name.lower()
        if name == "package.json":
            return _check_package_json(path, text)
        if name == "setup.py":
            return _check_setup_py(path, text)
        return _check_requirements(path, text)
    except Exception as exc:  # one odd file must not stop the scan
        log.debug("Supply-chain check skipped %s: %s", path, exc)
        return []


def _is_manifest(path: Path) -> bool:
    name = path.name.lower()
    if name in ("package.json", "setup.py"):
        return True
    return name.endswith(".txt") and (name.startswith(("requirements", "constraints")) or path.parent.name.lower() == "requirements")


def run_supply_chain(
    target: Path,
    exclude_dirs: Iterable[str] = (),
    files: list[Path] | None = None,
) -> list[Finding]:
    """Check every manifest under *target* (or only *files*, for ``--changed-only``)."""
    target = target.resolve()
    skip = _SKIP_DIRS | set(exclude_dirs)
    candidates: list[Path] = []
    if files is not None:
        candidates = sorted(Path(f) for f in files)
    else:
        for dirpath, dirnames, filenames in os.walk(target):
            dirnames[:] = [d for d in dirnames if d not in skip]
            candidates.extend(Path(dirpath) / n for n in filenames)
        candidates.sort()
    found: list[Finding] = []
    for path in candidates:
        if path.is_file() and _is_manifest(path):
            found.extend(analyze_file(path))
    return found

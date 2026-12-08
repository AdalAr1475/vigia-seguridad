"""VIGÍA scanner API (internal, network `tools`). Standard library only.

POST /scan   {"asset": "<name>", "language": "python|javascript|php", "tools": ["semgrep", "codeql", "sbom"]}
GET  /health
GET  /versions

Repositories are mounted read-only at /repos/<asset>. The API never takes a path, a rule or a command from the
caller: the asset name selects a mounted directory and the language selects a fixed, local tool configuration.
One scan runs at a time. Raw tool outputs (SARIF, SBOM, Grype JSON) are returned as JSON for the orchestrator to
normalize; they are untrusted data from the orchestrator's point of view (they embed code snippets).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

REPOS = Path(os.environ.get("SCANNER_REPOS", "/repos"))
RULES = Path(os.environ.get("SEMGREP_RULES", "/opt/semgrep-rules"))
WORK = Path(os.environ.get("SCANNER_WORK", "/work"))
CODEQL_RAM_MB = int(os.environ.get("CODEQL_RAM_MB", "4096"))
THREADS = int(os.environ.get("SCANNER_THREADS", "4"))
TOOL_TIMEOUT_S = int(os.environ.get("SCANNER_TOOL_TIMEOUT_S", "3600"))
MAX_BODY = 4096

ASSET_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
SEMGREP_CONFIGS: dict[str, tuple[str, ...]] = {
    "python": ("python", "generic/secrets"),
    "javascript": ("javascript", "typescript", "generic/secrets"),
    "php": ("php", "generic/secrets"),
}
CODEQL_LANGUAGES: dict[str, tuple[str, str] | None] = {
    "python": ("python", "codeql/python-queries:codeql-suites/python-security-extended.qls"),
    "javascript": ("javascript", "codeql/javascript-queries:codeql-suites/javascript-security-extended.qls"),
    "php": None,  # CodeQL does not support PHP (CLAUDE.md §2.1)
}
EXCLUDES = ("node_modules", ".git", "frontend/dist", "build", "dist", "coverage")
TOOLS = ("semgrep", "codeql", "sbom")

_lock = threading.Lock()


def _run(argv: list[str], cwd: Path | None = None) -> tuple[int, str, float]:
    started = time.monotonic()
    proc = subprocess.run(  # noqa: S603 - fixed argv built from allow-listed values
        argv, cwd=cwd, capture_output=True, text=True, timeout=TOOL_TIMEOUT_S, check=False
    )
    return proc.returncode, (proc.stderr or "")[-4000:], time.monotonic() - started


def _version(argv: list[str]) -> str:
    try:
        out = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False)  # noqa: S603
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"unavailable: {exc}"
    lines = (out.stdout or out.stderr).strip().splitlines()
    # syft/grype print a table ("Application: ...", "Version: ..."); semgrep/codeql print the bare version
    for line in lines:
        if line.startswith("Version:"):
            return line.split(":", 1)[1].strip()
    return lines[0] if lines else ""


def versions() -> dict[str, Any]:
    grype_db = subprocess.run(
        ["grype", "db", "status", "-o", "json"],  # noqa: S607 - PATH is fixed in the image
        capture_output=True,
        text=True,
        check=False,
    )
    try:
        db_status: Any = json.loads(grype_db.stdout)
    except json.JSONDecodeError:
        db_status = {"error": (grype_db.stderr or grype_db.stdout).strip()[-500:]}
    return {
        "semgrep": _version(["semgrep", "--version"]),
        "semgrep_rules_commit": (RULES / "COMMIT").read_text().strip() if (RULES / "COMMIT").exists() else None,
        "codeql": _version(["codeql", "version", "--format=terse"]),
        "syft": _version(["syft", "version"]),
        "grype": _version(["grype", "version"]),
        "grype_db": db_status,
    }


def _semgrep(repo: Path, language: str, out: Path) -> dict[str, Any]:
    sarif = out / "semgrep.sarif"
    argv = [
        "semgrep",
        "scan",
        "--metrics=off",
        "--disable-version-check",
        "--oss-only",
        "--sarif",
        "--dataflow-traces",
        f"--output={sarif}",
        f"--jobs={THREADS}",
        "--timeout=30",
        "--timeout-threshold=3",
        "--max-target-bytes=2000000",
        "--no-git-ignore",
    ]
    for cfg in SEMGREP_CONFIGS[language]:
        argv.append(f"--config={RULES / cfg}")
    for ex in EXCLUDES:
        argv.append(f"--exclude={ex}")
    argv.append(str(repo))
    code, err, secs = _run(argv, cwd=repo)
    # semgrep exits 0 (no findings) or 1 (findings) on success
    ok = code in (0, 1) and sarif.exists()
    return {
        "ok": ok,
        "exit_code": code,
        "seconds": round(secs, 2),
        "stderr_tail": "" if ok else err,
        "sarif": json.loads(sarif.read_text()) if ok else None,
    }


def _codeql(repo: Path, language: str, out: Path) -> dict[str, Any]:
    spec = CODEQL_LANGUAGES[language]
    if spec is None:
        return {"ok": False, "skipped": f"CodeQL does not support {language}", "sarif": None}
    lang, suite = spec
    db = out / "codeql-db"
    sarif = out / "codeql.sarif"
    cfg = out / "codeql-config.yml"
    cfg.write_text("paths-ignore:\n" + "".join(f"  - '{ex}'\n" for ex in EXCLUDES))
    code, err, secs1 = _run(
        [
            "codeql",
            "database",
            "create",
            str(db),
            f"--language={lang}",
            f"--source-root={repo}",
            f"--codescanning-config={cfg}",
            f"--threads={THREADS}",
            f"--ram={CODEQL_RAM_MB}",
            "--overwrite",
        ]
    )
    if code != 0:
        return {"ok": False, "exit_code": code, "seconds": round(secs1, 2), "stderr_tail": err, "sarif": None}
    code, err, secs2 = _run(
        [
            "codeql",
            "database",
            "analyze",
            str(db),
            suite,
            "--format=sarif-latest",
            f"--output={sarif}",
            f"--threads={THREADS}",
            f"--ram={CODEQL_RAM_MB}",
            "--sarif-include-query-help=never",
        ]
    )
    ok = code == 0 and sarif.exists()
    return {
        "ok": ok,
        "exit_code": code,
        "seconds": round(secs1 + secs2, 2),
        "stderr_tail": "" if ok else err,
        "sarif": json.loads(sarif.read_text()) if ok else None,
    }


def _sbom(repo: Path, out: Path) -> dict[str, Any]:
    sbom = out / "sbom.cdx.json"
    code, err, secs1 = _run(
        ["syft", "scan", f"dir:{repo}", "-o", f"cyclonedx-json={sbom}", "-q", *[f"--exclude=./{ex}" for ex in EXCLUDES]]
    )
    if code != 0 or not sbom.exists():
        return {"ok": False, "exit_code": code, "seconds": round(secs1, 2), "stderr_tail": err, "sbom": None}
    report = out / "grype.json"
    code, err, secs2 = _run(["grype", f"sbom:{sbom}", "--by-cve", "-o", f"json={report}", "-q"])
    ok = code == 0 and report.exists()
    return {
        "ok": ok,
        "exit_code": code,
        "seconds": round(secs1 + secs2, 2),
        "stderr_tail": "" if ok else err,
        "sbom": json.loads(sbom.read_text()),
        "grype": json.loads(report.read_text()) if ok else None,
    }


def scan(asset: str, language: str, tools: list[str]) -> tuple[int, dict[str, Any]]:
    if not ASSET_RE.match(asset) or not (REPOS / asset).is_dir():
        return HTTPStatus.NOT_FOUND, {"error": "unknown asset"}
    if language not in SEMGREP_CONFIGS:
        return HTTPStatus.BAD_REQUEST, {"error": "unsupported language"}
    if not tools or any(t not in TOOLS for t in tools):
        return HTTPStatus.BAD_REQUEST, {"error": f"tools must be a subset of {list(TOOLS)}"}
    if not _lock.acquire(blocking=False):
        return HTTPStatus.CONFLICT, {"error": "a scan is already running"}
    out = Path(tempfile.mkdtemp(prefix=f"scan-{asset}-", dir=WORK))
    try:
        repo = (REPOS / asset).resolve()
        result: dict[str, Any] = {"asset": asset, "language": language, "repo_root": str(repo), "versions": versions()}
        if "semgrep" in tools:
            result["semgrep"] = _semgrep(repo, language, out)
        if "codeql" in tools:
            result["codeql"] = _codeql(repo, language, out)
        if "sbom" in tools:
            result["sbom"] = _sbom(repo, out)
        return HTTPStatus.OK, result
    finally:
        shutil.rmtree(out, ignore_errors=True)
        _lock.release()


class Handler(BaseHTTPRequestHandler):
    server_version = "vigia-scanner"

    def _send(self, status: int, body: dict[str, Any]) -> None:
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        if self.path == "/health":
            self._send(HTTPStatus.OK, {"status": "ok"})
        elif self.path == "/versions":
            self._send(HTTPStatus.OK, versions())
        else:
            self._send(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def do_POST(self) -> None:
        if self.path != "/scan":
            self._send(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > MAX_BODY:
            self._send(HTTPStatus.BAD_REQUEST, {"error": "bad body"})
            return
        try:
            req = json.loads(self.rfile.read(length))
            status, body = scan(str(req["asset"]), str(req["language"]), [str(t) for t in req["tools"]])
        except (KeyError, TypeError, ValueError, json.JSONDecodeError):
            status, body = HTTPStatus.BAD_REQUEST, {"error": "bad request"}
        except subprocess.TimeoutExpired:
            status, body = HTTPStatus.GATEWAY_TIMEOUT, {"error": "tool timeout"}
        self._send(status, body)

    def log_message(self, fmt: str, *args: Any) -> None:
        print(json.dumps({"ts": time.time(), "msg": fmt % args}), flush=True)


if __name__ == "__main__":
    WORK.mkdir(parents=True, exist_ok=True)
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()  # noqa: S104 - internal network `tools` only

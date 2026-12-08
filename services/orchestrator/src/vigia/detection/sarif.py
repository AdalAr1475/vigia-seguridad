"""Normalize SARIF 2.1.0 results (Semgrep CE, CodeQL) into typed candidates (CLAUDE.md §5.1 step 1).

Only rule metadata shipped with the pinned tools (rule id, short description, CWE tags, default level) is treated as
trusted. The per-result message may quote the scanned code (CodeQL embeds identifiers, Semgrep may template
metavariables), so it is wrapped in ``Untrusted``.
"""

from __future__ import annotations

import hashlib
import posixpath
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any
from urllib.parse import unquote

from vigia.detection.cwe import cwes_from_tags
from vigia.security.untrusted import Untrusted


class ToolSource(StrEnum):
    SEMGREP = "semgrep"
    CODEQL = "codeql"


class FlowRole(StrEnum):
    SOURCE = "source"
    STEP = "step"
    SINK = "sink"


@dataclass(frozen=True, slots=True)
class FlowStep:
    path: str
    line: int
    role: FlowRole


@dataclass(frozen=True, slots=True)
class RuleInfo:
    rule_id: str
    description: str
    cwes: tuple[str, ...]
    level: str


@dataclass(frozen=True, slots=True)
class Candidate:
    source: ToolSource
    rule: RuleInfo
    path: str  # relative to the repository root, POSIX
    start_line: int
    end_line: int
    start_column: int | None
    level: str
    flow: tuple[FlowStep, ...]
    fingerprint: str
    message: Untrusted[str] = field(compare=False)

    @property
    def cwe(self) -> str:
        return self.rule.cwes[0]

    def location(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "start_column": self.start_column,
        }


@dataclass(frozen=True, slots=True)
class NormalizeReport:
    candidates: tuple[Candidate, ...]
    dropped_without_cwe: int
    dropped_bad_location: int


LEVELS = ("error", "warning", "note", "none")


def relative_path(uri: str, repo_root: str) -> str | None:
    """Map a SARIF artifact URI to a repo-relative POSIX path; None if it escapes the repository."""
    path = unquote(uri.removeprefix("file://"))
    root = repo_root.rstrip("/") + "/"
    if path.startswith(root):
        path = path[len(root) :]
    elif path.startswith("/"):
        return None
    norm = posixpath.normpath(path)
    if norm.startswith("../") or norm == ".." or norm.startswith("/") or norm == ".":
        return None
    return norm


def _rule_index(run: dict[str, Any]) -> dict[str, RuleInfo]:
    rules: dict[str, RuleInfo] = {}
    for r in run.get("tool", {}).get("driver", {}).get("rules", []) or []:
        rid = r.get("id")
        if not isinstance(rid, str):
            continue
        props = r.get("properties") or {}
        desc = (r.get("shortDescription") or {}).get("text") or (
            r.get("name") if isinstance(r.get("name"), str) else rid
        )
        level = (r.get("defaultConfiguration") or {}).get("level") or "warning"
        rules[rid] = RuleInfo(rid, str(desc)[:300], cwes_from_tags(props.get("tags") or []), str(level))
    return rules


def _phys(loc: dict[str, Any]) -> tuple[str, dict[str, Any]] | None:
    pl = loc.get("physicalLocation") or {}
    uri = (pl.get("artifactLocation") or {}).get("uri")
    region = pl.get("region") or {}
    if not isinstance(uri, str) or not isinstance(region.get("startLine"), int):
        return None
    return uri, region


def _flow(result: dict[str, Any], repo_root: str) -> tuple[FlowStep, ...]:
    flows = result.get("codeFlows") or []
    if not flows:
        return ()
    thread = ((flows[0].get("threadFlows") or [{}])[0]).get("locations") or []
    steps: list[FlowStep] = []
    for i, tfl in enumerate(thread):
        phys = _phys(tfl.get("location") or {})
        if phys is None:
            continue
        rel = relative_path(phys[0], repo_root)
        if rel is None:
            continue
        role = FlowRole.SOURCE if i == 0 else FlowRole.SINK if i == len(thread) - 1 else FlowRole.STEP
        step = FlowStep(rel, int(phys[1]["startLine"]), role)
        if not steps or (steps[-1].path, steps[-1].line) != (step.path, step.line):
            steps.append(step)
    return tuple(steps)


def _fingerprint(source: ToolSource, rule_id: str, path: str, line: int, column: int | None) -> str:
    material = "\x1f".join((str(source), rule_id, path, str(line), str(column or 0)))
    return hashlib.sha256(material.encode()).hexdigest()


def normalize_sarif(sarif: dict[str, Any], source: ToolSource, repo_root: str) -> NormalizeReport:
    candidates: list[Candidate] = []
    no_cwe = bad_loc = 0
    for run in sarif.get("runs", []) or []:
        rules = _rule_index(run)
        for res in run.get("results", []) or []:
            rid = res.get("ruleId")
            rule = rules.get(rid) if isinstance(rid, str) else None
            if rule is None or not rule.cwes:
                no_cwe += 1
                continue
            phys = _phys((res.get("locations") or [{}])[0])
            rel = relative_path(phys[0], repo_root) if phys else None
            if phys is None or rel is None:
                bad_loc += 1
                continue
            region = phys[1]
            start = int(region["startLine"])
            end = int(region.get("endLine") or start)
            col = region.get("startColumn") if isinstance(region.get("startColumn"), int) else None
            level = res.get("level") if res.get("level") in LEVELS else rule.level
            msg = str((res.get("message") or {}).get("text") or "")[:1000]
            candidates.append(
                Candidate(
                    source=source,
                    rule=rule,
                    path=rel,
                    start_line=start,
                    end_line=max(end, start),
                    start_column=col,
                    level=str(level),
                    flow=_flow(res, repo_root),
                    fingerprint=_fingerprint(source, rule.rule_id, rel, start, col),
                    message=Untrusted(msg, source=f"sarif:{source}"),
                )
            )
    # the same rule can report the same location twice (e.g. several code flows): keep the first
    unique: dict[str, Candidate] = {}
    for c in candidates:
        unique.setdefault(c.fingerprint, c)
    return NormalizeReport(tuple(unique.values()), no_cwe, bad_loc)

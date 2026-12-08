"""Software composition analysis: Syft SBOM + Grype matches (CLAUDE.md §5.1 steps 1 and 6; D-025).

Applicability is decided deterministically: a vulnerable package is "applicable" when the repository imports it
directly (an `import`/`require` line names the package). That line becomes the cited evidence of the SCA claim. The
vulnerable *function* is not known offline (Grype does not ship symbol-level data), so the check stays at package
level; it is reported as such.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any

from vigia.detection.slicing import SourceRepo, language_of

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


@dataclass(frozen=True, slots=True)
class ScaMatch:
    cve: str
    purl: str
    name: str
    version: str
    pkg_type: str
    severity: str
    cvss: float | None
    epss: float | None
    fixed_in: tuple[str, ...]

    @property
    def fingerprint(self) -> str:
        return hashlib.sha256(f"grype\x1f{self.purl}\x1f{self.cve}".encode()).hexdigest()


@dataclass(frozen=True, slots=True)
class ScaReport:
    matches: tuple[ScaMatch, ...]
    components: tuple[tuple[str, str, str], ...]  # (purl, name, version) of every SBOM component
    skipped_non_cve: int


def _max_cvss(vuln: dict[str, Any]) -> float | None:
    scores = [
        float(c["metrics"]["baseScore"])
        for c in vuln.get("cvss") or []
        if isinstance(c.get("metrics"), dict) and isinstance(c["metrics"].get("baseScore"), int | float)
    ]
    return max(scores) if scores else None


def _epss(vuln: dict[str, Any], cve: str) -> float | None:
    for e in vuln.get("epss") or []:
        if e.get("cve") == cve and isinstance(e.get("epss"), int | float):
            return float(e["epss"])
    return None


def parse_grype(report: dict[str, Any] | None, sbom: dict[str, Any] | None) -> ScaReport:
    matches: dict[tuple[str, str], ScaMatch] = {}
    skipped = 0
    for m in (report or {}).get("matches", []) or []:
        vuln = m.get("vulnerability") or {}
        art = m.get("artifact") or {}
        cve = str(vuln.get("id", ""))
        if not CVE_RE.match(cve):
            skipped += 1
            continue
        purl = str(art.get("purl") or "")
        if not purl:
            continue
        fixed = tuple(str(v) for v in (vuln.get("fix") or {}).get("versions") or [])
        matches.setdefault(
            (purl, cve),
            ScaMatch(
                cve,
                purl,
                str(art.get("name", "")),
                str(art.get("version", "")),
                str(art.get("type", "")),
                str(vuln.get("severity", "")),
                _max_cvss(vuln),
                _epss(vuln, cve),
                fixed,
            ),
        )
    comps = tuple(
        (str(c["purl"]), str(c.get("name", "")), str(c.get("version", "")))
        for c in (sbom or {}).get("components", []) or []
        if c.get("purl")
    )
    return ScaReport(tuple(matches.values()), comps, skipped)


def _import_pattern(name: str, pkg_type: str) -> tuple[re.Pattern[str], set[str]] | None:
    """Regex that matches a direct import of the package, and the language family of files to search."""
    q = re.escape(name)
    if pkg_type == "npm":
        return re.compile(
            rf"""(require\(\s*['"]{q}(/[^'"]*)?['"]\s*\)|from\s+['"]{q}(/[^'"]*)?['"]|import\s+['"]{q}(/[^'"]*)?['"])"""
        ), {"javascript", "typescript", "tsx"}
    if pkg_type == "python":
        mod = re.escape(name.lower().replace("-", "_"))
        return re.compile(rf"^\s*(import|from)\s+{mod}(\.|\s|$)", re.IGNORECASE), {"python"}
    return None  # other ecosystems: applicability not determinable at package level


@dataclass(frozen=True, slots=True)
class ImportSite:
    path: str
    line: int
    content: str


def find_imports(repo: SourceRepo, name: str, pkg_type: str, limit: int = 3) -> list[ImportSite] | None:
    """Direct import sites of a package, or None when the ecosystem is not supported."""
    spec = _import_pattern(name, pkg_type)
    if spec is None:
        return None
    pattern, langs = spec
    sites: list[ImportSite] = []
    for path in repo.files():
        if language_of(path) not in langs:
            continue
        for i, text in enumerate(repo.lines(path) or [], start=1):
            if pattern.search(text):
                sites.append(ImportSite(path, i, text[:1000]))
                if len(sites) >= limit:
                    return sites
    return sites

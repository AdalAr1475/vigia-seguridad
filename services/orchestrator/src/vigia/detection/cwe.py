"""CWE identifiers and families (config/cwe_families.yaml)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path

import yaml

CWE_RE = re.compile(r"^CWE-[1-9]\d{0,4}$")
_SEMGREP_TAG = re.compile(r"^\s*CWE-0*(\d{1,5})\b", re.IGNORECASE)
_CODEQL_TAG = re.compile(r"^external/cwe/cwe-0*(\d{1,5})$", re.IGNORECASE)


def normalize_cwe(value: str) -> str | None:
    """`CWE-089`, `cwe-89`, `CWE-89: SQL Injection`, `external/cwe/cwe-089` -> `CWE-89`."""
    for pattern in (_CODEQL_TAG, _SEMGREP_TAG):
        m = pattern.match(value.strip())
        if m:
            return f"CWE-{int(m.group(1))}"
    return None


def cwes_from_tags(tags: list[str] | tuple[str, ...]) -> tuple[str, ...]:
    """CWE ids in tag order, deduplicated (the first one is the rule's primary CWE)."""
    out: list[str] = []
    for tag in tags:
        cwe = normalize_cwe(tag) if isinstance(tag, str) else None
        if cwe and cwe not in out:
            out.append(cwe)
    return tuple(out)


@dataclass(frozen=True)
class CweFamilies:
    families: dict[str, tuple[str, ...]]

    @cached_property
    def _index(self) -> dict[str, str]:
        index: dict[str, str] = {}
        for name, members in self.families.items():
            for cwe in members:
                if cwe in index:
                    raise ValueError(f"{cwe} belongs to two families ({index[cwe]}, {name})")
                index[cwe] = name
        return index

    def family_of(self, cwe: str) -> str:
        return self._index.get(cwe, cwe)

    def admissible(self, rule_cwes: tuple[str, ...]) -> tuple[str, ...]:
        """CWEs the adjudicator may claim for a rule: every family member of every CWE tagged on the rule."""
        out: list[str] = []
        for cwe in rule_cwes:
            fam = self._index.get(cwe)
            for member in self.families[fam] if fam else (cwe,):
                if member not in out:
                    out.append(member)
        return tuple(out)

    def coherent(self, claimed: str, rule_cwes: tuple[str, ...]) -> bool:
        return claimed in self.admissible(rule_cwes)


def load_families(config_dir: Path) -> CweFamilies:
    data = yaml.safe_load((config_dir / "cwe_families.yaml").read_text(encoding="utf-8"))
    families = {str(k): tuple(str(c) for c in v) for k, v in data["families"].items()}
    for members in families.values():
        for cwe in members:
            if not CWE_RE.match(cwe):
                raise ValueError(f"invalid CWE id in cwe_families.yaml: {cwe}")
    fams = CweFamilies(families)
    _ = fams._index  # validate uniqueness eagerly
    return fams

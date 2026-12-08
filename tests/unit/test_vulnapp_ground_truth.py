"""D3 ground truth of vulnapp: 30 vulnerabilities in 8 CWE, each symbol present in both variants."""

from __future__ import annotations

import ast
from collections import Counter
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
VULNAPP = ROOT / "lab" / "vulnapp"


def _ground_truth() -> dict[str, Any]:
    data = yaml.safe_load((VULNAPP / "ground_truth.yaml").read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _symbols(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            names.add(node.name)
        elif isinstance(node, ast.Assign):
            names.update(t.id for t in node.targets if isinstance(t, ast.Name))
    return names


def test_thirty_vulnerabilities_in_eight_cwe() -> None:
    vulns = _ground_truth()["vulnerabilities"]
    assert len(vulns) == 30
    assert len({v["id"] for v in vulns}) == 30
    per_cwe = Counter(v["cwe"] for v in vulns)
    assert len(per_cwe) == 8, per_cwe


@pytest.mark.parametrize("variant", ["vulnerable", "fixed"])
def test_every_symbol_exists_in_both_variants(variant: str) -> None:
    gt = _ground_truth()
    base = ROOT / gt["variants"][variant]
    for v in gt["vulnerabilities"]:
        assert v["symbol"] in _symbols(base / v["file"]), (variant, v["id"])


def test_ground_truth_is_not_inside_the_scanned_tree() -> None:
    """The scanner mounts only the variant directory; the ground truth must stay outside it."""
    gt = _ground_truth()
    for variant in gt["variants"].values():
        assert not (ROOT / variant / "ground_truth.yaml").exists()


def test_routes_of_vulnerable_variant_are_declared_in_code() -> None:
    gt = _ground_truth()
    sources = "\n".join(p.read_text(encoding="utf-8") for p in (ROOT / gt["variants"]["vulnerable"]).glob("*.py"))
    for v in gt["vulnerabilities"]:
        if "route" in v:
            assert f'"{v["route"]}"' in sources, v["id"]

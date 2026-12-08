"""Grype/Syft parsing, package-level applicability (D-025) and ZAP seed requests through the DAST listeners."""

from __future__ import annotations

from pathlib import Path

import pytest

from vigia.detection.sca import find_imports, parse_grype
from vigia.detection.slicing import SourceRepo
from vigia.detection.zap import ZapAlert, load_policies, request_for, zap_claim_entities
from vigia.inventory import load_inventory
from vigia.verify.claims import entity_present

REPO_ROOT = Path(__file__).resolve().parents[2]

GRYPE = {
    "matches": [
        {
            "vulnerability": {
                "id": "CVE-2024-1234",
                "severity": "High",
                "cvss": [{"metrics": {"baseScore": 7.5}}, {"metrics": {"baseScore": 8.1}}],
                "epss": [{"cve": "CVE-2024-1234", "epss": 0.42}],
                "fix": {"versions": ["4.17.21"]},
            },
            "artifact": {"name": "lodash", "version": "4.17.20", "type": "npm", "purl": "pkg:npm/lodash@4.17.20"},
        },
        {"vulnerability": {"id": "GHSA-xxxx-yyyy-zzzz"}, "artifact": {"purl": "pkg:npm/x@1"}},
        {"vulnerability": {"id": "CVE-2024-1234"}, "artifact": {"purl": "pkg:npm/lodash@4.17.20"}},
    ]
}
SBOM = {"components": [{"purl": "pkg:npm/lodash@4.17.20", "name": "lodash", "version": "4.17.20"}, {"name": "x"}]}


def test_parse_grype_keeps_cve_matches_with_max_cvss_and_epss() -> None:
    rep = parse_grype(GRYPE, SBOM)
    assert rep.skipped_non_cve == 1
    assert len(rep.matches) == 1  # duplicate (purl, cve) collapsed
    m = rep.matches[0]
    assert (m.cve, m.cvss, m.epss, m.fixed_in) == ("CVE-2024-1234", 8.1, 0.42, ("4.17.21",))
    assert rep.components == (("pkg:npm/lodash@4.17.20", "lodash", "4.17.20"),)


def test_parse_grype_tolerates_missing_reports() -> None:
    rep = parse_grype(None, None)
    assert rep.matches == ()
    assert rep.components == ()


def test_find_imports_by_ecosystem(tmp_path: Path) -> None:
    (tmp_path / "a.ts").write_text("import * as _ from 'lodash'\nconst x = require('lodash/fp')\n")
    (tmp_path / "b.py").write_text("import yaml\nfrom lxml import etree\n")
    repo = SourceRepo(tmp_path)
    assert [s.line for s in find_imports(repo, "lodash", "npm") or []] == [1, 2]
    assert [s.path for s in find_imports(repo, "lxml", "python") or []] == ["b.py"]
    assert find_imports(repo, "lodash-es", "npm") == []
    assert find_imports(repo, "monolog/monolog", "php-composer") is None  # not determinable: reported as such


def test_zap_policies_cover_the_dynamic_families() -> None:
    policies = load_policies(REPO_ROOT / "config")
    for family in ("xss", "sql_injection", "os_command_injection", "path_traversal", "xxe"):
        assert policies.by_family[family], family


@pytest.mark.parametrize("asset_name", ["vulnapp", "juice-shop"])
def test_seed_requests_go_through_the_gateway_dast_listener(asset_name: str) -> None:
    inv = load_inventory(REPO_ROOT / "config")
    asset = inv.get(asset_name)
    assert asset is not None
    assert asset.scan_port is not None
    assert asset.endpoints
    for ep in asset.endpoints:
        url, raw, body, ctype = request_for(asset, ep)
        assert url.startswith(f"http://gateway:{asset.scan_port}{ep.route}")
        assert raw.startswith(f"{ep.method} ")
        if ep.method != "GET" and body is not None:
            assert f"Content-Length: {len(body.encode())}" in raw
            assert ctype is not None
            assert raw.endswith(body)


def test_dvwa_has_no_dast_endpoints() -> None:
    asset = load_inventory(REPO_ROOT / "config").get("dvwa")
    assert asset is not None
    assert asset.endpoints == ()


def _alert(param: str) -> ZapAlert:
    return ZapAlert(
        40012,
        "Cross Site Scripting (Reflected)",
        "CWE-79",
        "High",
        "Medium",
        "http://gateway:9083/search?q=%3Cscript%3E",
        "GET",
        param,
        "<scrIpt>",
        "<scrIpt>",
        "7",
    )


@pytest.mark.parametrize("param", ["q", "name", "user_id"])
def test_zap_claim_entities_are_verifiable_against_the_alert_evidence(param: str) -> None:
    alert = _alert(param)
    entities = zap_claim_entities("/search", alert)
    assert entities[0] == "/search"
    assert all(entity_present(e, [alert.content()]) for e in entities)


def test_zap_claim_without_parameter_cites_only_the_route() -> None:
    assert zap_claim_entities("/search", _alert("")) == ["/search"]

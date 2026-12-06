"""Catalog parsing and the CAPEC-mediated CWE -> ATT&CK derivation (small synthetic excerpts)."""

from __future__ import annotations

from pathlib import Path

from vigia.catalogs.load import build_cwe_technique_map, parse_attack_stix, parse_capec, parse_supplement

STIX = {
    "objects": [
        {
            "type": "attack-pattern",
            "name": "Exploit Public-Facing Application",
            "external_references": [
                {"source_name": "mitre-attack", "external_id": "T1190"},
                {"source_name": "capec", "external_id": "CAPEC-66"},
            ],
            "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "initial-access"}],
        },
        {
            "type": "attack-pattern",
            "name": "Old thing",
            "revoked": True,
            "external_references": [{"source_name": "mitre-attack", "external_id": "T9999"}],
        },
        {
            "type": "attack-pattern",
            "name": "Deprecated thing",
            "x_mitre_deprecated": True,
            "external_references": [{"source_name": "mitre-attack", "external_id": "T9998"}],
        },
        {
            "type": "attack-pattern",
            "name": "Unix Shell",
            "external_references": [{"source_name": "mitre-attack", "external_id": "T1059.004"}],
            "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
        },
        {"type": "malware", "name": "x"},
    ]
}

CAPEC_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<Attack_Pattern_Catalog xmlns="http://capec.mitre.org/capec-3" Name="CAPEC" Version="3.9">
  <Attack_Patterns>
    <Attack_Pattern ID="66" Name="SQL Injection" Status="Draft">
      <Related_Weaknesses><Related_Weakness CWE_ID="89"/><Related_Weakness CWE_ID="1286"/></Related_Weaknesses>
    </Attack_Pattern>
    <Attack_Pattern ID="88" Name="OS Command Injection" Status="Draft">
      <Related_Weaknesses><Related_Weakness CWE_ID="78"/></Related_Weaknesses>
      <Taxonomy_Mappings>
        <Taxonomy_Mapping Taxonomy_Name="ATTACK"><Entry_ID>1059.004</Entry_ID></Taxonomy_Mapping>
        <Taxonomy_Mapping Taxonomy_Name="WASC"><Entry_ID>31</Entry_ID></Taxonomy_Mapping>
      </Taxonomy_Mappings>
    </Attack_Pattern>
    <Attack_Pattern ID="1" Name="Gone" Status="Deprecated">
      <Related_Weaknesses><Related_Weakness CWE_ID="1"/></Related_Weaknesses>
      <Taxonomy_Mappings>
        <Taxonomy_Mapping Taxonomy_Name="ATTACK"><Entry_ID>1190</Entry_ID></Taxonomy_Mapping>
      </Taxonomy_Mappings>
    </Attack_Pattern>
  </Attack_Patterns>
</Attack_Pattern_Catalog>
"""


def test_parse_attack_stix_filters_inactive() -> None:
    techniques, links = parse_attack_stix(STIX)
    assert {t.attack_id for t in techniques} == {"T1190", "T1059.004"}
    t1190 = next(t for t in techniques if t.attack_id == "T1190")
    assert t1190.tactic == "initial-access"
    assert links == {("CAPEC-66", "T1190")}


def test_parse_capec() -> None:
    weaknesses, mappings = parse_capec(CAPEC_XML)
    assert ("CAPEC-66", "CWE-89") in weaknesses
    assert ("CAPEC-1", "CWE-1") not in weaknesses  # deprecated pattern ignored
    assert mappings == {("CAPEC-88", "T1059.004")}


def test_map_uses_both_directions_and_known_techniques_only() -> None:
    techniques, attack_capec = parse_attack_stix(STIX)
    weaknesses, capec_attack = parse_capec(CAPEC_XML)
    rows = build_cwe_technique_map(weaknesses, capec_attack, attack_capec, {t.attack_id for t in techniques})
    assert ("CWE-89", "T1190", "CAPEC-66") in rows  # ATT&CK -> CAPEC direction
    assert ("CWE-78", "T1059.004", "CAPEC-88") in rows  # CAPEC -> ATT&CK direction
    assert all(tid in {"T1190", "T1059.004"} for _, tid, _ in rows)


def test_curated_links_are_marked_and_official_wins() -> None:
    techniques, attack_capec = parse_attack_stix(STIX)
    weaknesses, capec_attack = parse_capec(CAPEC_XML)
    known = {t.attack_id for t in techniques}
    curated = {("CAPEC-66", "T1190"), ("CAPEC-88", "T1190"), ("CAPEC-88", "T1059.004"), ("CAPEC-66", "T0000")}
    rows = build_cwe_technique_map(weaknesses, capec_attack, attack_capec, known, curated)
    assert rows[("CWE-89", "T1190", "CAPEC-66")] == "attack"  # official ATT&CK link wins over curated
    assert rows[("CWE-78", "T1059.004", "CAPEC-88")] == "capec"  # official CAPEC link wins over curated
    assert rows[("CWE-78", "T1190", "CAPEC-88")] == "curated"
    assert not any(tid == "T0000" for _, tid, _ in rows)  # unknown technique never enters the map


def test_repo_supplement_is_valid() -> None:
    from pathlib import Path

    links = parse_supplement(Path(__file__).resolve().parents[2] / "config" / "capec_attack_supplement.yaml")
    assert ("CAPEC-66", "T1190") in links


def test_supplement_requires_justification(tmp_path: Path) -> None:
    import pytest

    bad = tmp_path / "s.yaml"
    bad.write_text("links:\n  - {capec: CAPEC-66, attack_id: T1190, justification: ''}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid supplement"):
        parse_supplement(bad)


def test_billion_laughs_is_rejected() -> None:
    import pytest
    from defusedxml import EntitiesForbidden

    bomb = b'<?xml version="1.0"?><!DOCTYPE l [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;">]><r>&b;</r>'
    with pytest.raises(EntitiesForbidden):
        parse_capec(bomb)

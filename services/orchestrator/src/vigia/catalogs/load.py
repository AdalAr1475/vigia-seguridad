"""catalog-load: import downloaded catalogs (data/catalogs) into `techniques` and `cwe_technique_map`.

Runs inside `core` (no egress) as the database owner. The CWE -> ATT&CK map is derived through CAPEC, from two
directions, and both are kept with the CAPEC that justifies them (CLAUDE.md §4 `via_capec`):
  1. CAPEC attack pattern: Related_Weaknesses (CWE) x Taxonomy_Mappings[ATTACK] (technique)
  2. ATT&CK technique external_references[capec] x that CAPEC's Related_Weaknesses
Only techniques present in the ATT&CK bundle (not revoked, not deprecated) are kept.
"""

from __future__ import annotations

import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import psycopg
import structlog
import yaml
from defusedxml import ElementTree

log = structlog.get_logger("vigia.catalogs")

TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
CAPEC_NS = "{http://capec.mitre.org/capec-3}"


@dataclass(frozen=True, slots=True)
class Technique:
    attack_id: str
    name: str
    tactic: str | None


def parse_attack_stix(bundle: dict[str, Any]) -> tuple[list[Technique], set[tuple[str, str]]]:
    """Return active techniques and (CAPEC-n, Txxxx) links declared by ATT&CK."""
    techniques: list[Technique] = []
    links: set[tuple[str, str]] = set()
    for obj in bundle.get("objects", []):
        if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        refs = obj.get("external_references") or []
        attack_id = next(
            (r.get("external_id") for r in refs if r.get("source_name") == "mitre-attack"),
            None,
        )
        if not isinstance(attack_id, str) or not TECHNIQUE_RE.match(attack_id):
            continue
        phases = sorted(
            {p["phase_name"] for p in obj.get("kill_chain_phases") or [] if p.get("kill_chain_name") == "mitre-attack"}
        )
        techniques.append(Technique(attack_id, str(obj.get("name", attack_id)), ",".join(phases) or None))
        for r in refs:
            ext = r.get("external_id")
            if r.get("source_name") == "capec" and isinstance(ext, str) and re.fullmatch(r"CAPEC-\d{1,5}", ext):
                links.add((ext, attack_id))
    return techniques, links


def parse_capec(xml_bytes: bytes) -> tuple[set[tuple[str, str]], set[tuple[str, str]]]:
    """Return (CAPEC-n, CWE-m) weaknesses and (CAPEC-n, Txxxx) ATT&CK mappings of non-deprecated patterns."""
    root = ElementTree.fromstring(xml_bytes)
    weaknesses: set[tuple[str, str]] = set()
    mappings: set[tuple[str, str]] = set()
    for ap in root.iter(f"{CAPEC_NS}Attack_Pattern"):
        if ap.get("Status") in {"Deprecated", "Obsolete"}:
            continue
        capec = f"CAPEC-{ap.get('ID')}"
        if not re.fullmatch(r"CAPEC-\d{1,5}", capec):
            continue
        for rw in ap.iter(f"{CAPEC_NS}Related_Weakness"):
            cwe_id = rw.get("CWE_ID", "")
            if cwe_id.isdigit():
                weaknesses.add((capec, f"CWE-{cwe_id}"))
        for tm in ap.iter(f"{CAPEC_NS}Taxonomy_Mapping"):
            if tm.get("Taxonomy_Name") != "ATTACK":
                continue
            entry = tm.find(f"{CAPEC_NS}Entry_ID")
            if entry is not None and entry.text:
                tid = "T" + entry.text.strip().removeprefix("T")
                if TECHNIQUE_RE.match(tid):
                    mappings.add((capec, tid))
    return weaknesses, mappings


def parse_supplement(path: Path) -> set[tuple[str, str]]:
    """Curated CAPEC -> technique links (config/capec_attack_supplement.yaml, D-015); each needs a justification."""
    if not path.exists():
        return set()
    links: set[tuple[str, str]] = set()
    for entry in yaml.safe_load(path.read_text(encoding="utf-8")).get("links", []):
        capec, tid, why = entry.get("capec", ""), entry.get("attack_id", ""), entry.get("justification", "")
        if not re.fullmatch(r"CAPEC-\d{1,5}", capec) or not TECHNIQUE_RE.match(tid) or not str(why).strip():
            raise ValueError(f"invalid supplement entry: {entry!r}")
        links.add((capec, tid))
    return links


# When the same (cwe, technique, capec) edge has several origins, the official ones win.
SOURCE_PRIORITY = ("capec", "attack", "curated")


def build_cwe_technique_map(
    weaknesses: set[tuple[str, str]],
    capec_attack: set[tuple[str, str]],
    attack_capec: set[tuple[str, str]],
    known_techniques: set[str],
    curated: set[tuple[str, str]] | None = None,
) -> dict[tuple[str, str, str], str]:
    """(cwe, attack_id, via_capec) -> source, for every CAPEC that links a CWE to an active technique."""
    by_capec: dict[str, set[str]] = {}
    for capec, cwe in weaknesses:
        by_capec.setdefault(capec, set()).add(cwe)
    rows: dict[tuple[str, str, str], str] = {}
    origins = {"capec": capec_attack, "attack": attack_capec, "curated": curated or set()}
    for source in reversed(SOURCE_PRIORITY):  # lower priority first, overwritten by higher priority
        for capec, tid in origins[source]:
            if tid not in known_techniques:
                continue
            for cwe in by_capec.get(capec, ()):
                rows[(cwe, tid, capec)] = source
    return rows


def load(conn: psycopg.Connection, catalog_dir: Path, config_dir: Path) -> dict[str, int]:
    spec = yaml.safe_load((config_dir / "catalogs.yaml").read_text(encoding="utf-8"))["catalogs"]
    attack_file = catalog_dir / spec["attack_enterprise"]["file"]
    capec_file = catalog_dir / spec["capec"]["file"]
    techniques, attack_capec = parse_attack_stix(json.loads(attack_file.read_bytes()))
    weaknesses, capec_attack = parse_capec(capec_file.read_bytes())
    curated = parse_supplement(config_dir / "capec_attack_supplement.yaml")
    known = {t.attack_id for t in techniques}
    rows = build_cwe_technique_map(weaknesses, capec_attack, attack_capec, known, curated)
    with conn.transaction(), conn.cursor() as cur:
        cur.executemany(
            "INSERT INTO techniques (attack_id, name, tactic) VALUES (%s, %s, %s) "
            "ON CONFLICT (attack_id) DO UPDATE SET name = EXCLUDED.name, tactic = EXCLUDED.tactic",
            [(t.attack_id, t.name, t.tactic) for t in techniques],
        )
        cur.execute("DELETE FROM cwe_technique_map")
        cur.executemany(
            "INSERT INTO cwe_technique_map (cwe, attack_id, via_capec, source) VALUES (%s, %s, %s, %s)",
            [(*key, source) for key, source in sorted(rows.items())],
        )
    by_source = {s: sum(1 for v in rows.values() if v == s) for s in SOURCE_PRIORITY}
    return {
        "techniques": len(techniques),
        "cwe_technique_map": len(rows),
        **{f"edges_{k}": v for k, v in by_source.items()},
    }


def main() -> int:
    catalog_dir = Path(os.environ.get("CATALOG_DIR", "/data/catalogs"))
    config_dir = Path(os.environ.get("VIGIA_CONFIG", "/app/config/vigia.yaml")).parent
    manifest = catalog_dir / "manifest.json"
    if not manifest.exists():
        print(f"no manifest in {catalog_dir}: run the download step first", file=sys.stderr)
        return 1
    with psycopg.connect(
        host=os.environ.get("POSTGRES_HOST", "postgres"),
        dbname=os.environ["POSTGRES_DB"],
        user=os.environ["POSTGRES_USER"],
        password=os.environ["POSTGRES_PASSWORD"],
    ) as conn:
        counts = load(conn, catalog_dir, config_dir)
    print(json.dumps({"loaded": counts, "manifest": json.loads(manifest.read_text(encoding="utf-8"))}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())

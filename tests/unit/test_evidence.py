"""Content-addressed evidence ids (formula shared with the DB CHECK constraint)."""

from __future__ import annotations

import hashlib

from vigia.gcs.evidence import Evidence, EvidenceKind, evidence_id


def test_formula_matches_spec() -> None:
    expected = hashlib.sha256(b"log_line\x1fgateway\x1faccess.json:1\x1fGET /").hexdigest()
    assert evidence_id(EvidenceKind.LOG_LINE, "gateway", "access.json:1", "GET /") == expected


def test_any_field_changes_the_id() -> None:
    base = Evidence(EvidenceKind.LOG_LINE, "s", "l", "c")
    variants = [
        Evidence(EvidenceKind.CODE_LINE, "s", "l", "c"),
        Evidence(EvidenceKind.LOG_LINE, "s2", "l", "c"),
        Evidence(EvidenceKind.LOG_LINE, "s", "l2", "c"),
        Evidence(EvidenceKind.LOG_LINE, "s", "l", "c2"),
    ]
    assert len({base.id, *(v.id for v in variants)}) == 5


def test_separator_prevents_field_shifting() -> None:
    assert evidence_id("log_line", "ab", "c", "d") != evidence_id("log_line", "a", "bc", "d")


def test_unicode_content_is_utf8() -> None:
    content = "usuario=josé " + chr(0x02C6) + " ' OR 1=1--"  # datamarking character
    expected = hashlib.sha256(("log_line\x1fs\x1fl\x1f" + content).encode()).hexdigest()
    assert evidence_id("log_line", "s", "l", content) == expected

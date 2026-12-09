"""Regression tests for governance decisions and the independent audit verifier."""

import hashlib
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vigia.governance import audit
from vigia.governance.policy import target
from vigia.response.fastpath import load_catalog, load_map
from vigia.response.investigation import Indicator, grounded

CONFIG = Path(__file__).resolve().parents[2] / "config"


@pytest.mark.invariant("INV-3")
def test_catalog_rejects_unlisted_rule(tmp_path):
    (tmp_path / "fastpath_map.yaml").write_text("rules: {sensor: arbitrary-command}")
    with pytest.raises(ValueError, match="catalogued"):
        load_map(tmp_path, load_catalog(CONFIG))


def snapshot():
    return {"asset": "dvwa", "params": {"container": "dvwa"}, "level": "N2", "playbook_id": "pb-pause-container"}


@pytest.mark.invariant("INV-6")
def test_n2_cannot_be_reclassified_as_automatic():
    assert target(snapshot(), CONFIG) == "dvwa"
    with pytest.raises(ValueError, match="unsupported catalog"):
        target(dict(snapshot(), level="N1"), CONFIG)


@pytest.mark.invariant("INV-7")
@pytest.mark.parametrize("name", ["gateway", "postgres", "unknown", "dvwa/../gateway"])
def test_container_param_requires_exact_unprotected_inventory_target(name):
    with pytest.raises(ValueError, match="protected container"):
        target(dict(snapshot(), asset=name, params={"container": name}), CONFIG)


@pytest.mark.invariant("INV-12")
def test_missing_and_invented_llm_entities_do_not_replace_regex():
    items = grounded('{"user":"ana","src":"192.0.2.1"}', [Indicator(kind="ipv4", value="192.0.2.99")])
    assert {(i.kind, i.value) for i in items} == {("user", "ana"), ("ipv4", "192.0.2.1")}


@pytest.mark.invariant("INV-8")
def test_signature_and_chain_tampering(monkeypatch):
    key = Ed25519PrivateKey.generate()
    monkeypatch.setattr(audit, "verify", lambda role, data, sig: key.public_key().verify(bytes.fromhex(sig), data))
    record = {"event": "pause", "status": "executed"}
    digest = hashlib.sha256(bytes.fromhex(audit.ZERO) + audit.canonical(record)).digest()
    row = (0, audit.ZERO, digest.hex(), key.sign(digest).hex(), record)
    assert audit.verify_chain([row]) == 1
    with pytest.raises(ValueError, match="broken audit chain"):
        audit.verify_chain([(*row[:4], {"status": "modified"})])
    with pytest.raises(InvalidSignature):
        audit.verify_chain([(*row[:3], "00" * 64, record)])

"""Ed25519 keys and serialized append-only PostgreSQL audit chain."""

import hashlib
import json
import os
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from psycopg.types.json import Jsonb

from vigia.llm.client import LLMCallRecord

ZERO = "0" * 64


def canonical(record: object) -> bytes:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def initialize() -> None:
    # One Compose init job owns the persistent key volumes. Never replace an existing key.
    for role in ("audit", "approval"):
        directory = Path("/keys") / role
        secret = directory / "private"
        if not secret.exists():
            with secret.open("xb") as out:
                out.write(Ed25519PrivateKey.generate().private_bytes_raw())
        secret.chmod(0o400)

        if hasattr(os, "chown"):
            os.chown(secret, 10001, 10001)
        public = Path("/keys/public") / role
        expected = Ed25519PrivateKey.from_private_bytes(secret.read_bytes()).public_key().public_bytes_raw()
        if public.exists() and public.read_bytes() != expected:
            raise ValueError("public key mismatch")
        public.write_bytes(expected)
        public.chmod(0o444)


def sign(role: str, data: bytes) -> str:
    return Ed25519PrivateKey.from_private_bytes((Path("/keys") / role / "private").read_bytes()).sign(data).hex()


def verify(role: str, data: bytes, signature: str) -> None:
    key = Ed25519PublicKey.from_public_bytes((Path("/keys/public") / role).read_bytes())
    key.verify(bytes.fromhex(signature), data)


def append(conn: psycopg.Connection, record: dict[str, Any], role: str = "audit") -> None:
    # Lock is transaction-scoped, including while creating the genesis record.
    conn.execute("SELECT pg_advisory_xact_lock(731090)")
    last = conn.execute("SELECT seq,hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
    seq, prev = (last[0] + 1, last[1]) if last else (0, ZERO)
    digest = hashlib.sha256(bytes.fromhex(prev) + canonical(record)).digest()
    conn.execute(
        "INSERT INTO audit_log(seq,prev_hash,hash,signature,record) VALUES (%s,%s,%s,%s,%s)",
        (seq, prev, digest.hex(), sign(role, digest), Jsonb(record)),
    )


def verify_chain(rows: Iterable[tuple[Any, ...]]) -> int:
    previous = ZERO
    count = 0
    for seq, prev, stored, signature, record in rows:
        digest = hashlib.sha256(bytes.fromhex(previous) + canonical(record)).digest()
        if (seq, prev, stored) != (count, previous, digest.hex()):
            raise ValueError(f"broken audit chain at {seq}")
        role = "approval" if record.get("event") == "operator_decision" else "audit"
        verify(role, digest, signature)
        previous = stored
        count += 1
    return count


def queue_call(record: LLMCallRecord) -> None:
    from vigia.broker.__main__ import _db

    with _db() as conn:
        conn.execute(
            "INSERT INTO llm_audit_queue VALUES (%s,%s) ON CONFLICT DO NOTHING",
            (record.call_id, Jsonb(record.model_dump(mode="json", exclude={"error"}))),
        )


def drain_calls(conn: psycopg.Connection) -> None:
    from vigia.llm.client import LLMCallRecord

    for call_id, metadata in conn.execute(
        "SELECT call_id,metadata FROM llm_audit_queue ORDER BY call_id LIMIT 32 FOR UPDATE SKIP LOCKED"
    ).fetchall():
        try:
            record = LLMCallRecord.model_validate(metadata)
            if record.call_id != call_id:
                raise ValueError("call identifier mismatch")
        except ValueError:
            append(conn, {"event": "invalid_llm_metadata", "call_id": str(call_id)})
        else:
            append(conn, {"event": "llm_call", "call": record.model_dump(mode="json", exclude={"error"})})
        conn.execute("DELETE FROM llm_audit_queue WHERE call_id=%s", (call_id,))


if __name__ == "__main__":
    import sys

    if sys.argv[1:] == ["init"]:
        initialize()
    elif sys.argv[1:] == ["verify"]:
        from vigia.broker.__main__ import _db

        with _db() as conn:
            print(
                "Verified records:",
                verify_chain(conn.execute("SELECT seq,prev_hash,hash,signature,record FROM audit_log ORDER BY seq")),
            )
    else:
        raise SystemExit("expected init or verify")

"""CWE knowledge base for retrieval-augmented adjudication (RAG over pgvector, CLAUDE.md §5.1 step 3).

The catalog text is MITRE CWE 5.0 (downloaded by `make sync-catalogs`, sha256-pinned): trusted reference text, not
untrusted input. Retrieval is support, not a source of truth (article §IV.C): the verifier never relies on it.
"""

from __future__ import annotations

import re
import zipfile
from dataclasses import dataclass
from pathlib import Path

import psycopg
import structlog
from defusedxml import ElementTree

from vigia.llm import LLMClient

log = structlog.get_logger("vigia.knowledge")

CWE_NS = "{http://cwe.mitre.org/cwe-8}"
MAX_CONTENT_CHARS = 1200
_WS = re.compile(r"\s+")


@dataclass(frozen=True, slots=True)
class CweEntry:
    cwe: str
    name: str
    content: str


@dataclass(frozen=True, slots=True)
class Retrieved:
    cwe: str
    content: str
    distance: float | None  # None for the rule's own CWE, included without similarity


def _text(el: object | None) -> str:
    if el is None:
        return ""
    return _WS.sub(" ", " ".join(el.itertext())).strip()  # type: ignore[attr-defined]


def parse_cwe_catalog(zip_path: Path) -> list[CweEntry]:
    """Active weaknesses (not Deprecated/Obsolete) with name, description and up to two mitigations."""
    with zipfile.ZipFile(zip_path) as zf:
        name = next(n for n in zf.namelist() if n.endswith(".xml"))
        root = ElementTree.fromstring(zf.read(name))
    entries: list[CweEntry] = []
    for w in root.iter(f"{CWE_NS}Weakness"):
        if w.get("Status") in {"Deprecated", "Obsolete"} or not (w.get("ID") or "").isdigit():
            continue
        cwe = f"CWE-{int(w.get('ID') or 0)}"
        title = _WS.sub(" ", w.get("Name") or "").strip()
        desc = _text(w.find(f"{CWE_NS}Description"))
        mitigations = [
            _text(m.find(f"{CWE_NS}Description"))
            for m in w.iter(f"{CWE_NS}Mitigation")
            if m.find(f"{CWE_NS}Description") is not None
        ][:2]
        parts = [f"{cwe}: {title}.", desc]
        if mitigations:
            parts.append("Mitigations: " + " | ".join(mitigations))
        entries.append(CweEntry(cwe, title, " ".join(p for p in parts if p)[:MAX_CONTENT_CHARS]))
    return entries


def vector_literal(vec: list[float]) -> str:
    return "[" + ",".join(f"{x:.7g}" for x in vec) + "]"


async def ensure_cwe_embeddings(conn: psycopg.AsyncConnection, client: LLMClient, entries: list[CweEntry]) -> int:
    """Embed and store every catalog entry not yet embedded with the current model. Returns how many were added."""
    model = client.embedding_model
    cur = await conn.execute("SELECT ref FROM embeddings WHERE kind = 'cwe' AND model = %s", (model,))
    have = {r[0] for r in await cur.fetchall()}
    missing = [e for e in entries if e.cwe not in have]
    if not missing:
        return 0
    log.info("cwe_embeddings_build", missing=len(missing), model=model)
    vectors = await client.embed([e.content for e in missing])
    async with conn.transaction():
        for entry, vec in zip(missing, vectors, strict=True):
            await conn.execute(
                "INSERT INTO embeddings (kind, ref, model, content, embedding) VALUES ('cwe', %s, %s, %s, %s::vector) "
                "ON CONFLICT (kind, ref, model) DO NOTHING",
                (entry.cwe, model, entry.content, vector_literal(vec)),
            )
    return len(missing)


async def cwe_entries(conn: psycopg.AsyncConnection, model: str, cwes: list[str]) -> dict[str, str]:
    cur = await conn.execute(
        "SELECT ref, content FROM embeddings WHERE kind = 'cwe' AND model = %s AND ref = ANY(%s)", (model, cwes)
    )
    return {r[0]: r[1] for r in await cur.fetchall()}


async def retrieve(
    conn: psycopg.AsyncConnection, model: str, query_vec: list[float], k: int, always: list[str]
) -> list[Retrieved]:
    """The rule's own CWE entries first (`always`), then the top-k most similar other entries (cosine distance)."""
    own = await cwe_entries(conn, model, always)
    out = [Retrieved(c, own[c], None) for c in always if c in own]
    if k > 0:
        cur = await conn.execute(
            "SELECT ref, content, embedding <=> %s::vector AS d FROM embeddings "
            "WHERE kind = 'cwe' AND model = %s AND NOT (ref = ANY(%s)) ORDER BY d LIMIT %s",
            (vector_literal(query_vec), model, always, k),
        )
        out.extend(Retrieved(r[0], r[1], float(r[2])) for r in await cur.fetchall())
    return out

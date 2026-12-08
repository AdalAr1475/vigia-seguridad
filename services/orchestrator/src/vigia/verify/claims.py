"""Deterministic claim verifier (INV-5; CLAUDE.md §5.1 step 4; article §V.B).

A claim is publishable only if:
1. it cites at least one evidence object, and every cited label belongs to the finding's slice;
2. every entity it mentions appears literally in the content of the cited lines (after undoing the datamarking and
   collapsing whitespace, so formatting cannot make a real entity fail and the marker cannot make a fake one pass);
3. its CWE is coherent with the family of the rule that produced the candidate.

The verifier never consults the LLM and never repairs a claim: it accepts or rejects with explicit reasons.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from vigia.detection.cwe import CweFamilies
from vigia.security.spotlight import DEFAULT_MARKER, unmark

_WS = re.compile(r"\s+")
MIN_ENTITY_CHARS = 2


def _norm(text: str, marker: str = DEFAULT_MARKER) -> str:
    return _WS.sub(" ", unmark(text, marker)).strip()


def _squash(text: str) -> str:
    return _WS.sub("", text)


@dataclass(frozen=True, slots=True)
class ClaimUnderTest:
    verdict: str
    cwe: str
    cited_labels: tuple[str, ...]
    entities: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Verification:
    ok: bool
    reasons: tuple[str, ...]
    entities: tuple[str, ...]  # normalized entities that were checked

    @property
    def reason(self) -> str | None:
        return "; ".join(self.reasons) if self.reasons else None


def entity_present(entity: str, contents: Sequence[str], marker: str = DEFAULT_MARKER) -> bool:
    """Exact substring match, modulo whitespace runs (a formatting-only difference is not a different entity)."""
    needle = _norm(entity, marker)
    if len(needle) < MIN_ENTITY_CHARS:
        return False
    squashed = _squash(needle)
    return any(needle in _norm(c, marker) or squashed in _squash(c) for c in contents)


def verify_claim(
    claim: ClaimUnderTest,
    slice_content: Mapping[str, str],
    rule_cwes: tuple[str, ...],
    families: CweFamilies,
    *,
    marker: str = DEFAULT_MARKER,
) -> Verification:
    """`slice_content` maps label -> raw line content for every line of the finding's slice."""
    reasons: list[str] = []
    if not claim.cited_labels:
        reasons.append("no evidence cited")
    unknown = [lb for lb in claim.cited_labels if lb not in slice_content]
    if unknown:
        reasons.append(f"cited evidence not in slice: {unknown}")
    cited = [slice_content[lb] for lb in claim.cited_labels if lb in slice_content]
    entities = tuple(_norm(e, marker) for e in claim.entities if _norm(e, marker))
    if not entities:
        reasons.append("no entities to check")
    missing = [e for e in entities if not entity_present(e, cited, marker)]
    if missing:
        reasons.append(f"entities not found in cited lines: {missing}")
    if not families.coherent(claim.cwe, rule_cwes):
        reasons.append(f"{claim.cwe} is not coherent with rule CWE {list(rule_cwes)}")
    return Verification(not reasons, tuple(reasons), entities)

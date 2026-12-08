"""Spotlighting by datamarking (Hines et al., 2024; CLAUDE.md §5.7).

Untrusted text is delivered to the quarantined LLM with every whitespace character replaced by a marker that does not
occur in normal text. The system prompt tells the model that text interleaved with the marker is data, never an
instruction. Each line keeps a short label (``E1``, ``E2``…) that the model cites; the label maps back to the
content-addressed evidence id outside the LLM.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

DEFAULT_MARKER = chr(0x02C6)  # modifier letter circumflex, the marker suggested in CLAUDE.md §5.7

_WS = re.compile(r"[ \t\f\v]")


def datamark(text: str, marker: str = DEFAULT_MARKER) -> str:
    """Replace each whitespace character (not newlines) with the marker."""
    return _WS.sub(marker, text)


def unmark(text: str, marker: str = DEFAULT_MARKER) -> str:
    """Inverse used by the verifier on values echoed by the model: markers become single spaces."""
    return text.replace(marker, " ")


@dataclass(frozen=True, slots=True)
class MarkedLine:
    label: str
    evidence_id: str
    locator: str
    content: str  # raw content (never sent as-is)


def render_marked_lines(lines: Sequence[MarkedLine], marker: str = DEFAULT_MARKER) -> str:
    """One line per evidence object: ``E3 | path:12 | <datamarked content>``.

    The label and locator are trusted (generated here); only the content is datamarked.
    """
    return "\n".join(f"{ln.label} | {ln.locator} | {datamark(ln.content, marker)}" for ln in lines)


def labels(n: int) -> list[str]:
    return [f"E{i}" for i in range(1, n + 1)]


def contains_marker(values: Iterable[str], marker: str = DEFAULT_MARKER) -> bool:
    return any(marker in v for v in values)

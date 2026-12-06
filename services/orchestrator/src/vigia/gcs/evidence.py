"""Content-addressed, immutable evidence (CLAUDE.md §4).

The id formula is enforced by the database (CHECK `evidence_id_is_content_hash` in migration 0001):
    id = sha256(kind || 0x1f || source || 0x1f || locator || 0x1f || content)
Any change here must be mirrored by a new migration.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from enum import StrEnum

SEPARATOR = "\x1f"


class EvidenceKind(StrEnum):
    CODE_LINE = "code_line"
    LOG_LINE = "log_line"
    TOOL_OUTPUT = "tool_output"
    HTTP_RESPONSE = "http_response"
    INJECTION_ATTEMPT = "injection_attempt"
    SENSOR_EVENT = "sensor_event"


def evidence_id(kind: EvidenceKind | str, source: str, locator: str, content: str) -> str:
    material = SEPARATOR.join((str(kind), source, locator, content))
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class Evidence:
    kind: EvidenceKind
    source: str
    locator: str
    content: str

    @property
    def id(self) -> str:
        return evidence_id(self.kind, self.source, self.locator, self.content)

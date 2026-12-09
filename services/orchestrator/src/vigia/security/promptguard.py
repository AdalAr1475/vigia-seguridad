"""Prompt-injection detection as a signal (INV-11).

The configured internal service runs the pinned D-003 classifier. Missing or failed inference is reported
explicitly; both detection and investigation continue.
"""

from __future__ import annotations

import math
import os
from dataclasses import dataclass
from typing import Protocol

import httpx

from vigia.config import LLMRole
from vigia.gcs.evidence import Evidence, EvidenceKind
from vigia.security.untrusted import Untrusted

# Storing flagged text as evidence is a quarantine-side operation: it never reaches the planner.
QUARANTINE_READER = LLMRole.EXTRACTOR


@dataclass(frozen=True, slots=True)
class DetectionResult:
    available: bool  # False when no detector is deployed: the pipeline records that the check did not run
    injection: bool
    score: float | None
    detector: str


class PromptInjectionDetector(Protocol):
    name: str

    async def scan(self, text: Untrusted[str]) -> DetectionResult: ...


class NoDetector:
    """Explicit "not deployed" detector: reports unavailability instead of pretending the text is clean."""

    name = "none"

    async def scan(self, text: Untrusted[str]) -> DetectionResult:
        del text
        return DetectionResult(available=False, injection=False, score=None, detector=self.name)


def injection_evidence(result: DetectionResult, scanned: Untrusted[str], locator: str) -> Evidence | None:
    """The ``injection_attempt`` evidence of a positive detection (INV-11), or None when nothing was detected.

    The scanned text itself is the content: the evidence shows exactly what the detector flagged.
    """
    if not (result.available and result.injection):
        return None
    content = scanned.unwrap(QUARANTINE_READER)
    return Evidence(EvidenceKind.INJECTION_ATTEMPT, f"promptguard:{result.detector}", locator, content)


class RemoteDetector:
    name = "deberta-v3-base-prompt-injection-v2"
    revision = "90c9989b1a342275dd0d1a95aad283c04e075671"

    def __init__(self, url: str) -> None:
        self.url = url

    async def scan(self, text: Untrusted[str]) -> DetectionResult:
        try:
            async with httpx.AsyncClient(timeout=15) as client:
                result = await client.post(self.url, json={"text": text.unwrap(QUARANTINE_READER)})
                result.raise_for_status()
                data = result.json()
                score = float(data["score"])
                if data["revision"] != self.revision or not math.isfinite(score) or not 0 <= score <= 1:
                    raise ValueError("invalid detector result")
            return DetectionResult(True, score >= 0.5, score, self.name)
        except (httpx.HTTPError, ValueError, TypeError, KeyError):
            return DetectionResult(False, False, None, self.name)


def configured_detector() -> PromptInjectionDetector:
    url = os.environ.get("VIGIA_PROMPTGUARD_URL")
    return RemoteDetector(url) if url else NoDetector()

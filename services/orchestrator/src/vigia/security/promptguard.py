"""Prompt-injection detection as a signal (INV-11).

Interface only in F2: the detector service (`promptguard`, D-003) is deployed in F4. The detection pipeline already
calls :meth:`PromptInjectionDetector.scan` on every slice and honours the result (an `injection_attempt` evidence and
forced human review of any "not vulnerable" verdict), so plugging the service in later changes no pipeline logic.
A detector never suppresses an analysis.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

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

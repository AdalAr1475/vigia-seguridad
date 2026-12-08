"""From adjudication samples to a finding status (Fig. 2; CLAUDE.md §5.1 step 4; D-021).

| situation                                                           | status       | r    |
|---------------------------------------------------------------------|--------------|------|
| winner (vulnerable, cwe), c ≥ τ_abs                                  | adjudicated  | 0.5  |
|   … and the endpoint answers through the DAST listener               | reachable    | 0.75 |
|   … and ZAP confirms the CWE family on that endpoint                 | confirmed    | 1.0  |
| winner (not_vulnerable, cwe), c ≥ τ_abs, no injection detected       | discarded    | —    |
| winner (not_vulnerable, cwe) with injection detected (INV-11)        | abstained    | —    |
| undetermined, c < τ_abs, every sample unsupported, LLM failure (INV-10) | abstained | —    |

An unsupported claim is rejected and recorded (``claims.verified = false``), never published (INV-5). Rejecting a
claim does not discard the candidate: a candidate without a supported verdict goes to the human queue (abstained).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from vigia.detection.cwe import CweFamilies
from vigia.llm.roles.adjudicator import AdjudicationOutput, AdjudicationRun, Sample
from vigia.verify.agreement import REJECTED, Agreement, agreement
from vigia.verify.claims import ClaimUnderTest, Verification, verify_claim

R_LEVEL = {"adjudicated": 0.5, "reachable": 0.75, "confirmed": 1.0}


@dataclass(frozen=True, slots=True)
class SampleVerdict:
    sample: Sample
    verification: Verification | None  # None when the sample failed schema validation

    @property
    def group(self) -> tuple[str, ...]:
        out = self.sample.output
        if out is None or self.verification is None:
            return REJECTED
        if out.verdict == "undetermined":  # an explicit "cannot decide" is a meaning group, not an unsupported claim
            return ("undetermined",)
        if not self.verification.ok:
            return REJECTED
        return (out.verdict, out.cwe)


@dataclass(slots=True)
class Decision:
    status: str
    r_level: float | None
    reason: str
    agreement: Agreement | None
    published: SampleVerdict | None  # the verified sample whose claim is published
    rejected: list[SampleVerdict] = field(default_factory=list)
    human_review: bool = False

    def verdict_json(self, run: AdjudicationRun, extra: dict[str, Any]) -> dict[str, Any]:
        out: dict[str, Any] = {
            "status_reason": self.reason,
            "human_review": self.human_review,
            "escalated": run.escalated,
            "aborted": run.aborted,
            "prompt_sha256": run.prompt_sha256,
            "samples": [
                {
                    "index": s.index,
                    "temperature": s.temperature,
                    "seed": s.seed,
                    "call_id": str(s.record.call_id),
                    "model": s.record.model,
                    "model_digest": s.record.model_digest,
                    "latency_ms": round(s.record.latency_ms, 1),
                    "prompt_tokens": s.record.prompt_tokens,
                    "completion_tokens": s.record.completion_tokens,
                    "output": s.output.model_dump() if s.output is not None else None,
                    "rejected_reason": s.rejected_reason,
                }
                for s in run.samples
            ],
            **extra,
        }
        if self.agreement is not None:
            out["agreement"] = {
                "k": self.agreement.k,
                "winner": list(self.agreement.winner),
                "c": self.agreement.c,
                "entropy": round(self.agreement.entropy, 4),
                "distribution": self.agreement.distribution,
            }
        return out


def check_sample(
    out: AdjudicationOutput, slice_content: dict[str, str], rule_cwes: tuple[str, ...], families: CweFamilies
) -> Verification:
    return verify_claim(
        ClaimUnderTest(out.verdict, out.cwe, tuple(out.cited_evidence), tuple(out.entities)),
        slice_content,
        rule_cwes,
        families,
    )


def decide(
    run: AdjudicationRun,
    slice_content: dict[str, str],
    rule_cwes: tuple[str, ...],
    families: CweFamilies,
    tau_abs: float,
    injection_detected: bool,
) -> Decision:
    verdicts: list[SampleVerdict] = []
    for s in run.samples:
        ver = None if s.output is None else check_sample(s.output, slice_content, rule_cwes, families)
        verdicts.append(SampleVerdict(s, ver))
    rejected = [v for v in verdicts if v.group == REJECTED and v.sample.output is not None]

    if run.aborted is not None:  # INV-10: never a default action, the case goes to a human
        return Decision("abstained", None, f"llm_failure ({run.aborted})", None, None, rejected, human_review=True)
    if not verdicts:
        return Decision("abstained", None, "no samples", None, None, rejected, human_review=True)

    agr = agreement([v.group for v in verdicts])
    if agr.winner == REJECTED:
        return Decision(
            "abstained",
            None,
            "no supported claim (all majority samples rejected by the verifier)",
            agr,
            None,
            rejected,
            human_review=True,
        )
    if agr.winner == ("undetermined",):
        return Decision("abstained", None, "adjudicator undetermined", agr, None, rejected, human_review=True)
    if agr.c < tau_abs:
        return Decision(
            "abstained", None, f"agreement {agr.c:.2f} < tau_abs {tau_abs}", agr, None, rejected, human_review=True
        )

    published = next(v for v in verdicts if v.group == agr.winner)
    verdict = agr.winner[0]
    if verdict == "vulnerable":
        return Decision("adjudicated", R_LEVEL["adjudicated"], "verified vulnerable verdict", agr, published, rejected)
    if injection_detected:  # INV-11: a "not vulnerable" verdict on a candidate with injection goes to a human
        return Decision(
            "abstained",
            None,
            "not_vulnerable with prompt injection detected (INV-11)",
            agr,
            published,
            rejected,
            human_review=True,
        )
    return Decision("discarded", None, "verified not_vulnerable verdict", agr, published, rejected)

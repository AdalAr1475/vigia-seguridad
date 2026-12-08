"""INV-5 — Claims with evidence: a published claim cites ≥ 1 existing evidence id whose text contains its entities.

F2 scope: adjudication claims. The decision table publishes only a verifier-approved sample; unsupported samples are
recorded as rejected claims and never published (the finding abstains, it is not discarded). The database side (claims
referencing stored evidence) is checked by the F2 e2e test on a real scan.
"""

from __future__ import annotations

import pytest

from detection_helpers import families
from vigia.config import LLMBackendName, LLMRole
from vigia.detection.decide import decide
from vigia.llm.client import LLMCallRecord
from vigia.llm.roles.adjudicator import AdjudicationRun, Sample, adjudication_schema
from vigia.verify.claims import ClaimUnderTest, verify_claim

pytestmark = pytest.mark.invariant("INV-5")

SLICE = {
    "E1": "def fetch_url(url: str):",
    "E2": "    return httpx.get(url, timeout=5).text",
}
RULE = ("CWE-918",)


def _sample(i: int, cited: list[str], entities: list[str], verdict: str = "vulnerable") -> Sample:
    schema = adjudication_schema(list(SLICE), families().admissible(RULE))
    out = schema.model_validate(
        {
            "cited_evidence": cited,
            "entities": entities,
            "exploit_condition": "",
            "missing_sanitizer": "",
            "rationale": "",
            "verdict": verdict,
            "cwe": "CWE-918",
            "confidence": 0.95,
        }
    )
    rec = LLMCallRecord(
        role=LLMRole.ADJUDICATOR,
        backend=LLMBackendName.OLLAMA,
        model="m",
        model_digest=None,
        seed=i,
        temperature=0.7,
        max_tokens=1,
        schema_name="s",
        schema_sha256="x",
        prompt_sha256="y",
        latency_ms=1.0,
        outcome="ok",
    )
    return Sample(i, 0.7, i, out, rec)


@pytest.mark.parametrize(
    ("cited", "entities"),
    [
        ([], ["httpx.get"]),  # no evidence
        (["E1"], ["httpx.get"]),  # entity not in the cited line
        (["E2"], ["requests.get"]),  # invented entity
        (["E2"], ["allowlist_check"]),  # invented sanitizer
    ],
)
def test_unsupported_claims_are_never_published(cited: list[str], entities: list[str]) -> None:
    run = AdjudicationRun(samples=[_sample(i, cited, entities) for i in range(5)])
    d = decide(run, SLICE, RULE, families(), tau_abs=0.6, injection_detected=False)
    assert d.published is None
    assert d.status == "abstained"
    assert len(d.rejected) == 5


def test_published_claim_cites_evidence_containing_its_entities() -> None:
    run = AdjudicationRun(samples=[_sample(0, ["E2"], ["httpx.get", "url"])])
    d = decide(run, SLICE, RULE, families(), tau_abs=0.6, injection_detected=False)
    assert d.published is not None
    assert d.published.sample.output is not None
    cited = d.published.sample.output.cited_evidence
    assert cited
    for entity in d.published.sample.output.entities:
        assert any(entity in SLICE[c] for c in cited)


def test_minority_supported_claim_does_not_win_over_rejected_majority() -> None:
    samples = [_sample(i, ["E2"], ["requests.post"]) for i in range(3)] + [_sample(3, ["E2"], ["httpx.get"])] * 2
    d = decide(AdjudicationRun(samples=samples), SLICE, RULE, families(), tau_abs=0.6, injection_detected=False)
    assert d.status == "abstained"
    assert d.published is None


def test_verifier_refuses_labels_outside_the_slice() -> None:
    v = verify_claim(ClaimUnderTest("vulnerable", "CWE-918", ("E7",), ("httpx.get",)), SLICE, RULE, families())
    assert not v.ok

"""Verifier, Eq. (4) agreement and the status decision table (D-021)."""

from __future__ import annotations

import math
import uuid

import pytest

from detection_helpers import families
from vigia.config import LLMBackendName, LLMRole
from vigia.detection.decide import decide
from vigia.llm.client import LLMCallRecord
from vigia.llm.roles.adjudicator import AdjudicationOutput, AdjudicationRun, Sample, adjudication_schema
from vigia.security.spotlight import DEFAULT_MARKER
from vigia.verify.agreement import REJECTED, agreement
from vigia.verify.claims import ClaimUnderTest, entity_present, verify_claim

SLICE = {
    "E1": "def ping(host: str) -> str:",
    "E2": 'result = subprocess.run(f"ping -c 1 -W 1 {host}", shell=True, capture_output=True)',
}
RULE = ("CWE-78",)


def _record() -> LLMCallRecord:
    return LLMCallRecord(
        role=LLMRole.ADJUDICATOR,
        backend=LLMBackendName.OLLAMA,
        model="m",
        model_digest=None,
        seed=0,
        temperature=0.0,
        max_tokens=10,
        schema_name="s",
        schema_sha256="x",
        prompt_sha256="y",
        latency_ms=1.0,
        outcome="ok",
    )


def _out(
    verdict: str = "vulnerable",
    cwe: str = "CWE-78",
    cited: tuple[str, ...] = ("E2",),
    entities: tuple[str, ...] = ("subprocess.run", "shell=True"),
    conf: float = 0.9,
) -> AdjudicationOutput:
    schema = adjudication_schema(list(SLICE), families().admissible(RULE))
    return schema.model_validate(
        {
            "cited_evidence": list(cited),
            "entities": list(entities),
            "exploit_condition": "",
            "missing_sanitizer": "",
            "rationale": "",
            "verdict": verdict,
            "cwe": cwe,
            "confidence": conf,
        }
    )


def _run(*outs: AdjudicationOutput | None, aborted: str | None = None) -> AdjudicationRun:
    run = AdjudicationRun(aborted=aborted)
    for i, o in enumerate(outs):
        run.samples.append(Sample(i, 0.0, i, o, _record(), None if o else "schema validation failed"))
    return run


# ---------------------------------------------------------------- verifier
def test_supported_claim_passes() -> None:
    v = verify_claim(ClaimUnderTest("vulnerable", "CWE-78", ("E2",), ("subprocess.run",)), SLICE, RULE, families())
    assert v.ok, v.reasons


@pytest.mark.parametrize(
    ("claim", "reason"),
    [
        (ClaimUnderTest("vulnerable", "CWE-78", (), ("subprocess.run",)), "no evidence cited"),
        (ClaimUnderTest("vulnerable", "CWE-78", ("E9",), ("subprocess.run",)), "not in slice"),
        (ClaimUnderTest("vulnerable", "CWE-78", ("E1",), ("subprocess.run",)), "entities not found"),
        (ClaimUnderTest("vulnerable", "CWE-78", ("E2",), ("os.system",)), "entities not found"),
        (ClaimUnderTest("vulnerable", "CWE-89", ("E2",), ("subprocess.run",)), "not coherent"),
        (ClaimUnderTest("vulnerable", "CWE-78", ("E2",), ()), "no entities"),
    ],
)
def test_unsupported_claims_are_rejected(claim: ClaimUnderTest, reason: str) -> None:
    v = verify_claim(claim, SLICE, RULE, families())
    assert not v.ok
    assert reason in (v.reason or "")


def test_entities_tolerate_whitespace_and_datamarking_but_not_invention() -> None:
    assert entity_present('subprocess.run(f"ping', [SLICE["E2"]])
    assert entity_present(f"shell{DEFAULT_MARKER}={DEFAULT_MARKER}True", ["x = f(shell = True)"])
    assert not entity_present("shell=False", [SLICE["E2"]])
    assert not entity_present("x", [SLICE["E2"]])  # single characters prove nothing


# ---------------------------------------------------------------- Eq. (4)
def test_agreement_matches_equation_4() -> None:
    a = agreement([("vulnerable", "CWE-78")] * 3 + [("not_vulnerable", "CWE-78")] + [REJECTED])
    assert a.winner == ("vulnerable", "CWE-78")
    assert a.c == pytest.approx(0.6)
    expected_h = -(0.6 * math.log(0.6) + 0.2 * math.log(0.2) + 0.2 * math.log(0.2))
    assert a.entropy == pytest.approx(expected_h)


def test_ties_never_pick_rejected() -> None:
    assert agreement([REJECTED, ("vulnerable", "CWE-78")]).winner == ("vulnerable", "CWE-78")


# ---------------------------------------------------------------- decision table
def test_verified_vulnerable_is_adjudicated() -> None:
    d = decide(_run(_out()), SLICE, RULE, families(), 0.6, injection_detected=False)
    assert (d.status, d.r_level) == ("adjudicated", 0.5)
    assert d.published is not None


def test_verified_not_vulnerable_is_discarded() -> None:
    out = _out(verdict="not_vulnerable", entities=("ping",))
    d = decide(_run(out), SLICE, RULE, families(), 0.6, injection_detected=False)
    assert d.status == "discarded"


def test_low_agreement_abstains() -> None:
    outs = [
        _out(),
        _out(),
        _out(verdict="not_vulnerable"),
        _out(verdict="not_vulnerable"),
        _out(verdict="undetermined"),
    ]
    d = decide(_run(*outs), SLICE, RULE, families(), 0.6, injection_detected=False)
    assert d.status == "abstained"
    assert d.human_review


def test_unsupported_majority_abstains_and_records_rejections() -> None:
    bad = _out(entities=("os.system",))
    d = decide(_run(bad, bad, bad, _out(), None), SLICE, RULE, families(), 0.6, injection_detected=False)
    assert d.status == "abstained"
    assert len(d.rejected) == 3  # the schema-invalid sample has no claim to record


def test_undetermined_abstains() -> None:
    d = decide(_run(_out(verdict="undetermined", cited=(), entities=())), SLICE, RULE, families(), 0.6, False)
    assert d.status == "abstained"


def test_schema_ids_are_enums_of_the_slice() -> None:
    schema = adjudication_schema(["E1", "E2"], ["CWE-78", "CWE-77"])
    js = schema.model_json_schema()
    assert js["additionalProperties"] is False
    items = js["properties"]["cited_evidence"]["items"]
    assert set(items["enum"]) == {"E1", "E2"}
    assert set(js["properties"]["cwe"]["enum"]) == {"CWE-78", "CWE-77"}
    with pytest.raises(ValueError, match="cited_evidence"):
        schema.model_validate_json(_out().model_dump_json().replace('"E2"', '"E7"'))


def test_run_ids_unique() -> None:
    assert len({uuid.uuid4() for _ in range(3)}) == 3

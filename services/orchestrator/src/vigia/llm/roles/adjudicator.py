"""Quarantined code adjudicator (CLAUDE.md §5.1 step 3; INV-1, INV-2).

* No tools: every call goes through ``LLMClient.structured`` (schema-constrained, Pydantic-validated).
* The code slice arrives as ``Untrusted`` and is only unwrapped here, with the adjudicator role, to be datamarked.
* The output schema is built per finding: the cited labels and the CWE are ``enum``s of the slice labels and of the
  CWEs admissible for the rule's family (D-011), so the decoder cannot even express a line outside the slice.
* Adaptive sampling: k=1 at the default temperature; if that sample is invalid, unverifiable or under-confident
  (``confidence < τ_k``), k is raised to ``k_adaptive.escalated`` with samples at ``k_adaptive.temperature``.
  Confidence is the model's self-assessment (D-007); calibration on the validation split happens in F6 (D-023).
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Annotated, Any, Literal, cast

from pydantic import Field, StringConstraints, create_model

from vigia.config import LLMRole, VigiaConfig
from vigia.llm.client import (
    ChatMessage,
    LLMBudgetExceeded,
    LLMCallRecord,
    LLMClient,
    LLMError,
    LLMValidationError,
    TokenBudget,
)
from vigia.llm.prompts import load_prompt
from vigia.schemas import LLMOutput
from vigia.security.spotlight import DEFAULT_MARKER, MarkedLine, render_marked_lines
from vigia.security.untrusted import Untrusted

ROLE = LLMRole.ADJUDICATOR
SYSTEM_PROMPT = "adjudicator_system.j2"
USER_PROMPT = "adjudicator_user.j2"
VERDICTS = ("vulnerable", "not_vulnerable", "undetermined")

Entity = Annotated[str, StringConstraints(min_length=1, max_length=120)]


class AdjudicationOutput(LLMOutput):
    """Static view of the adjudication schema (the per-finding schema narrows labels and CWE to enums)."""

    cited_evidence: list[str]
    entities: list[str]
    exploit_condition: str
    missing_sanitizer: str
    rationale: str
    verdict: Literal["vulnerable", "not_vulnerable", "undetermined"]
    cwe: str
    confidence: float


def adjudication_schema(labels: Sequence[str], cwes: Sequence[str]) -> type[AdjudicationOutput]:
    if not labels or not cwes:
        raise ValueError("an adjudication schema needs at least one label and one admissible CWE")
    label_t: Any = Literal.__getitem__(tuple(labels))
    cwe_t: Any = Literal.__getitem__(tuple(cwes))
    verdict_t: Any = Literal.__getitem__(VERDICTS)
    model = create_model(
        "Adjudication",
        __base__=LLMOutput,
        cited_evidence=(list[label_t], Field(max_length=8)),
        entities=(list[Entity], Field(max_length=6)),
        exploit_condition=(str, Field(max_length=600)),
        missing_sanitizer=(str, Field(max_length=400)),
        rationale=(str, Field(max_length=1200)),
        verdict=(verdict_t, ...),
        cwe=(cwe_t, ...),
        confidence=(float, Field(ge=0.0, le=1.0)),
    )
    return cast(type[AdjudicationOutput], model)


@dataclass(frozen=True, slots=True)
class KnowledgeItem:
    cwe: str
    content: str


@dataclass(frozen=True, slots=True)
class AdjudicationRequest:
    tool: str
    rule_id: str
    rule_description: str
    rule_cwes: tuple[str, ...]
    admissible_cwes: tuple[str, ...]
    language: str
    lines: Untrusted[tuple[MarkedLine, ...]]
    sink_labels: tuple[str, ...]
    labels: tuple[str, ...]
    knowledge: tuple[KnowledgeItem, ...]


@dataclass(frozen=True, slots=True)
class Sample:
    index: int
    temperature: float
    seed: int
    output: AdjudicationOutput | None  # None when the output failed schema validation (claim_rejected)
    record: LLMCallRecord
    rejected_reason: str | None = None


@dataclass(slots=True)
class AdjudicationRun:
    samples: list[Sample] = field(default_factory=list)
    escalated: bool = False
    aborted: str | None = None  # budget/backend/load failure: INV-10, the finding goes to the human queue
    prompt_sha256: dict[str, str] = field(default_factory=dict)


SampleCheck = Callable[[AdjudicationOutput], bool]


class Adjudicator:
    def __init__(self, client: LLMClient, config: VigiaConfig, *, marker: str = DEFAULT_MARKER) -> None:
        self._client = client
        self._config = config
        self._marker = marker
        self._system = load_prompt(SYSTEM_PROMPT)
        self._user = load_prompt(USER_PROMPT)

    def messages(self, req: AdjudicationRequest) -> list[ChatMessage]:
        lines = req.lines.unwrap(ROLE)  # INV-1: only quarantined roles may read untrusted code
        system = self._system.render(marker=self._marker)
        user = self._user.render(
            tool=req.tool,
            rule_id=req.rule_id,
            rule_description=req.rule_description,
            rule_cwes=list(req.rule_cwes),
            language=req.language,
            sink_labels=list(req.sink_labels),
            knowledge=list(req.knowledge),
            allowed_cwes=list(req.admissible_cwes),
            labels=list(req.labels),
            marker=self._marker,
            code=render_marked_lines(lines, self._marker),
        )
        return [ChatMessage(role="system", content=system), ChatMessage(role="user", content=user)]

    async def adjudicate(self, req: AdjudicationRequest, check: SampleCheck) -> AdjudicationRun:
        """Run adaptive sampling. ``check`` is the deterministic verifier applied to each valid sample."""
        ka = self._config.k_adaptive
        schema = adjudication_schema(req.labels, req.admissible_cwes)
        messages = self.messages(req)
        budget = TokenBudget(self._config.detection.max_tokens_per_finding)
        run = AdjudicationRun(prompt_sha256={"system": self._system.sha256, "user": self._user.sha256})
        max_tokens = self._config.detection.adjudicator_max_tokens

        async def one(index: int, temperature: float, seed: int) -> bool:
            try:
                res = await self._client.structured(
                    ROLE,
                    messages,
                    schema,
                    seed=seed,
                    temperature=temperature,
                    max_tokens=max_tokens,
                    token_budget=budget,
                )
            except LLMValidationError as exc:
                run.samples.append(Sample(index, temperature, seed, None, exc.record, "schema validation failed"))
                return True
            except LLMBudgetExceeded as exc:
                run.aborted = f"budget_exceeded: {exc}"
                return False
            except LLMError as exc:
                run.aborted = f"{exc.record.outcome}: {exc}"
                return False
            run.samples.append(Sample(index, temperature, seed, res.value, res.record))
            return True

        if not await one(0, self._config.llm.default_temperature, self._config.llm.default_seed):
            return run
        first = run.samples[0]
        needs_more = first.output is None or first.output.confidence < ka.tau_k or not check(first.output)
        if needs_more and ka.escalated > ka.initial:
            run.escalated = True
            for i in range(1, ka.escalated):
                if not await one(i, ka.temperature, self._config.llm.default_seed + i):
                    break
        return run

"""``vigia.llm.client`` — the single entry point for LLM calls (CLAUDE.md §2.2).

Guarantees enforced here:

* INV-2: no tools / function calling; output constrained by JSON Schema (guided decoding) and validated with Pydantic.
  An invalid output is discarded and recorded as ``claim_rejected``.
* INV-10: time and token budgets. Exceeding them raises :class:`LLMBudgetExceeded`; callers must route the case to
  the human queue and never fall back to a default action.
* R6: every call produces an :class:`LLMCallRecord` (model, digest, seed, temperature, tokens, latency, hashes).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal

import httpx
import structlog
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from vigia.config import LLMBackendName, LLMRole, VigiaConfig
from vigia.llm.backends import BackendRequest, BackendResponse, ChatTurn, LLMBackend, make_backend
from vigia.schemas.base import LLMOutput

log = structlog.get_logger("vigia.llm")

Outcome = Literal["ok", "claim_rejected", "budget_exceeded", "backend_error"]


class ChatMessage(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    role: Literal["system", "user", "assistant"]
    content: str


class LLMCallRecord(BaseModel):
    """Reproducibility record of one LLM call (later appended to the audit chain, INV-8)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    call_id: uuid.UUID = Field(default_factory=uuid.uuid4)
    ts: datetime = Field(default_factory=lambda: datetime.now(UTC))
    role: LLMRole
    backend: LLMBackendName
    model: str
    model_digest: str | None
    seed: int
    temperature: float
    max_tokens: int
    schema_name: str
    schema_sha256: str
    prompt_sha256: str
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    latency_ms: float
    outcome: Outcome
    error: str | None = None


class LLMError(Exception):
    """Base error. Always carries the call record so it can be audited."""

    def __init__(self, message: str, record: LLMCallRecord) -> None:
        super().__init__(message)
        self.record = record


class LLMValidationError(LLMError):
    """Output did not validate against the schema (``claim_rejected``)."""

    def __init__(self, message: str, record: LLMCallRecord, raw_output: str) -> None:
        super().__init__(message, record)
        self.raw_output = raw_output


class LLMBudgetExceeded(LLMError):
    """Time or token budget exhausted (INV-10: route to the human queue)."""


class LLMBackendError(LLMError):
    """Transport or server error (INV-10: route to the human queue)."""


class EmbeddingError(Exception):
    """The embedding model failed, timed out or returned vectors of the wrong dimension."""


class ModelLoadRecord(BaseModel):
    """Record of an explicit model (pre)load. Load time is reported separately from inference latency (D-010)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    ts: datetime = Field(default_factory=lambda: datetime.now(UTC))
    role: LLMRole
    backend: LLMBackendName
    model: str
    seconds: float
    outcome: Literal["ok", "timeout", "backend_error"]
    error: str | None = None


class LLMModelLoadError(Exception):
    """Model could not be loaded in ``llm.model_load_timeout_s`` (INV-10: route to the human queue)."""

    def __init__(self, message: str, record: ModelLoadRecord) -> None:
        super().__init__(message)
        self.record = record


@dataclass(frozen=True, slots=True)
class StructuredResult[T: LLMOutput]:
    value: T
    record: LLMCallRecord
    raw_output: str


@dataclass(slots=True)
class TokenBudget:
    """Cumulative token budget, e.g. per alert (``llm_budget.max_tokens_per_alert``)."""

    limit: int
    used: int = 0

    @property
    def remaining(self) -> int:
        return max(self.limit - self.used, 0)

    def charge(self, tokens: int) -> None:
        self.used += max(tokens, 0)


def _sha256_json(obj: object) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


Recorder = Callable[[LLMCallRecord], None]


class LLMClient:
    """Structured-output LLM client. Construct one per process and reuse it."""

    def __init__(
        self,
        config: VigiaConfig,
        *,
        backend: LLMBackend | None = None,
        http: httpx.AsyncClient | None = None,
        recorder: Recorder | None = None,
    ) -> None:
        self._config = config
        self._owns_http = http is None and backend is None
        self._http = http or httpx.AsyncClient(timeout=config.llm.request_timeout_s)
        self._backend = backend or make_backend(config.llm.backend, self._http)
        self._recorder = recorder

    async def aclose(self) -> None:
        if self._owns_http:
            await self._http.aclose()

    async def __aenter__(self) -> LLMClient:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

    def model_for(self, role: LLMRole) -> str:
        return self._config.llm.active.models[role]

    async def ensure_loaded(self, role: LLMRole) -> ModelLoadRecord:
        """Load the model of ``role`` before a batch of budgeted calls (D-010).

        Bounded by ``llm.model_load_timeout_s``; on timeout or error raises :class:`LLMModelLoadError`.
        """
        llm_cfg = self._config.llm
        model = llm_cfg.active.models[role]
        started = time.perf_counter()

        def done(outcome: Literal["ok", "timeout", "backend_error"], error: str | None) -> ModelLoadRecord:
            rec = ModelLoadRecord(
                role=role,
                backend=llm_cfg.backend,
                model=model,
                seconds=time.perf_counter() - started,
                outcome=outcome,
                error=error,
            )
            log.info("model_load", **rec.model_dump(mode="json"))
            return rec

        try:
            async with asyncio.timeout(llm_cfg.model_load_timeout_s):
                await self._backend.ensure_loaded(llm_cfg.active.base_url_for(role), model, llm_cfg.keep_alive)
        except TimeoutError:
            rec = done("timeout", f"load exceeded {llm_cfg.model_load_timeout_s}s")
            raise LLMModelLoadError(rec.error or "timeout", rec) from None
        except httpx.HTTPError as exc:
            rec = done("backend_error", f"{type(exc).__name__}: {exc}")
            raise LLMModelLoadError(str(exc), rec) from exc
        return done("ok", None)

    async def unload(self, role: LLMRole) -> None:
        """Free the memory of ``role``'s model (Ollama) before a memory-heavy stage such as CodeQL (D-005)."""
        llm_cfg = self._config.llm
        try:
            await self._backend.unload(llm_cfg.active.base_url_for(role), llm_cfg.active.models[role])
        except httpx.HTTPError as exc:  # best effort: an unload failure only costs memory
            log.warning("model_unload_failed", role=str(role), error=f"{type(exc).__name__}: {exc}")

    @property
    def embedding_model(self) -> str:
        return self._config.embeddings.models[self._config.llm.backend]

    async def embed(self, texts: Sequence[str]) -> list[list[float]]:
        """Embed texts with the configured embedding model, in batches.

        Bounded by ``llm.model_load_timeout_s`` per batch (the first batch may load the model). Raises
        :class:`EmbeddingError` on transport errors, timeouts or a dimension mismatch; callers treat retrieval as
        support only, so a failure degrades the prompt (no CWE knowledge) and is recorded, never invented.
        """
        emb = self._config.embeddings
        backend = self._config.llm.backend
        base_url, model = emb.base_urls[backend], emb.models[backend]
        out: list[list[float]] = []
        started = time.perf_counter()
        for i in range(0, len(texts), emb.batch_size):
            batch = list(texts[i : i + emb.batch_size])
            try:
                async with asyncio.timeout(self._config.llm.model_load_timeout_s):
                    vectors = await self._backend.embed(base_url, model, batch, self._config.llm.keep_alive)
            except TimeoutError:
                raise EmbeddingError(f"embedding batch exceeded {self._config.llm.model_load_timeout_s}s") from None
            except (httpx.HTTPError, KeyError, ValueError, TypeError) as exc:
                raise EmbeddingError(f"{type(exc).__name__}: {exc}") from exc
            if len(vectors) != len(batch) or any(len(v) != emb.dimension for v in vectors):
                raise EmbeddingError(
                    f"embedding model {model} returned unexpected shape (expected dim {emb.dimension})"
                )
            out.extend(vectors)
        log.info("embed", model=model, n=len(texts), seconds=round(time.perf_counter() - started, 3))
        return out

    async def structured[T: LLMOutput](
        self,
        role: LLMRole,
        messages: Sequence[ChatMessage],
        schema: type[T],
        *,
        seed: int | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
        timeout_s: float | None = None,
        token_budget: TokenBudget | None = None,
    ) -> StructuredResult[T]:
        """Run one schema-constrained completion and return the validated object.

        Raises :class:`LLMValidationError`, :class:`LLMBudgetExceeded` or :class:`LLMBackendError`;
        it never returns an unvalidated value.
        """
        if not issubclass(schema, LLMOutput):  # INV-2: only strict LLM output schemas
            raise TypeError("schema must subclass vigia.schemas.LLMOutput")
        if not messages:
            raise ValueError("messages must not be empty")

        llm_cfg = self._config.llm
        budget_cfg = self._config.llm_budget
        settings = llm_cfg.active
        json_schema = schema.model_json_schema()
        cap = budget_cfg.max_tokens_per_alert if token_budget is None else token_budget.remaining
        request = BackendRequest(
            model=settings.models[role],
            messages=tuple(ChatTurn(m.role, m.content) for m in messages),
            json_schema=json_schema,
            schema_name=schema.__name__,
            seed=llm_cfg.default_seed if seed is None else seed,
            temperature=llm_cfg.default_temperature if temperature is None else temperature,
            max_tokens=min(max_tokens or cap, cap),
        )
        deadline = min(timeout_s or budget_cfg.deliberative_timeout_s, budget_cfg.deliberative_timeout_s)

        def record(
            outcome: Outcome, latency_ms: float, resp: BackendResponse | None, error: str | None
        ) -> LLMCallRecord:
            rec = LLMCallRecord(
                role=role,
                backend=llm_cfg.backend,
                model=request.model,
                model_digest=resp.model_digest if resp else None,
                seed=request.seed,
                temperature=request.temperature,
                max_tokens=request.max_tokens,
                schema_name=request.schema_name,
                schema_sha256=_sha256_json(json_schema),
                prompt_sha256=_sha256_json([[m.role, m.content] for m in request.messages]),
                prompt_tokens=resp.prompt_tokens if resp else None,
                completion_tokens=resp.completion_tokens if resp else None,
                latency_ms=latency_ms,
                outcome=outcome,
                error=error,
            )
            if self._recorder is not None:
                self._recorder(rec)
            log.info("llm_call", **rec.model_dump(mode="json", exclude={"prompt_sha256", "schema_sha256"}))
            return rec

        if request.max_tokens <= 0:
            rec = record("budget_exceeded", 0.0, None, "token budget exhausted before the call")
            raise LLMBudgetExceeded("token budget exhausted", rec)

        base_url = settings.base_url_for(role)
        started = time.perf_counter()
        try:
            async with asyncio.timeout(deadline):
                resp = await self._backend.chat(base_url, request)
        except TimeoutError:
            rec = record("budget_exceeded", (time.perf_counter() - started) * 1000, None, f"timeout after {deadline}s")
            raise LLMBudgetExceeded(f"LLM call exceeded {deadline}s", rec) from None
        except (httpx.HTTPError, KeyError, ValueError) as exc:
            rec = record("backend_error", (time.perf_counter() - started) * 1000, None, f"{type(exc).__name__}: {exc}")
            raise LLMBackendError(str(exc), rec) from exc
        latency_ms = (time.perf_counter() - started) * 1000

        if token_budget is not None:
            token_budget.charge((resp.prompt_tokens or 0) + (resp.completion_tokens or 0))

        try:
            value = schema.model_validate_json(resp.content)
        except ValidationError as exc:
            rec = record("claim_rejected", latency_ms, resp, exc.json(include_input=False)[:2000])
            log.warning("claim_rejected", call_id=str(rec.call_id), schema=request.schema_name)
            raise LLMValidationError("LLM output failed schema validation", rec, resp.content) from exc

        rec = record("ok", latency_ms, resp, None)
        return StructuredResult(value=value, record=rec, raw_output=resp.content)

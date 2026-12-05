"""Typed, validated loader for ``config/vigia.yaml`` (CLAUDE.md §5.5)."""

from __future__ import annotations

import math
import os
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Self

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

Unit = Annotated[float, Field(ge=0.0, le=1.0)]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class LLMRole(StrEnum):
    PLANNER = "planner"
    EXTRACTOR = "extractor"
    ADJUDICATOR = "adjudicator"
    SECOND_FAMILY = "second_family"


class LLMBackendName(StrEnum):
    OLLAMA = "ollama"
    VLLM = "vllm"


class TauLevel(_Strict):
    N0: Unit
    N1: Unit


class KAdaptive(_Strict):
    initial: int = Field(ge=1)
    escalated: int = Field(ge=1)
    temperature: float = Field(ge=0.0, le=2.0)
    tau_k: Unit

    @model_validator(mode="after")
    def _escalated_ge_initial(self) -> Self:
        if self.escalated < self.initial:
            raise ValueError("k_adaptive.escalated must be >= initial")
        return self


class TTLMinutes(_Strict):
    N1: int = Field(gt=0)


class Budget(_Strict):
    N1_global_per_10min: int = Field(ge=0)
    N1_per_target_per_10min: int = Field(ge=0)


class LLMBudget(_Strict):
    deliberative_timeout_s: float = Field(gt=0)
    max_tokens_per_alert: int = Field(gt=0)


class BackendSettings(_Strict):
    base_urls: dict[str, str]
    models: dict[LLMRole, str]

    @model_validator(mode="after")
    def _complete(self) -> Self:
        if "default" not in self.base_urls:
            raise ValueError("base_urls must define 'default'")
        missing = set(LLMRole) - set(self.models)
        if missing:
            raise ValueError(f"models missing roles: {sorted(missing)}")
        return self

    def base_url_for(self, role: LLMRole) -> str:
        return self.base_urls.get(role.value, self.base_urls["default"])


class LLMSettings(_Strict):
    backend: LLMBackendName
    request_timeout_s: float = Field(gt=0)
    model_load_timeout_s: float = Field(gt=0)
    keep_alive: str = Field(pattern=r"^-?\d+[smh]?$")
    default_seed: int = 0
    default_temperature: float = Field(ge=0.0, le=2.0)
    backends: dict[LLMBackendName, BackendSettings]

    @model_validator(mode="after")
    def _active_backend_defined(self) -> Self:
        if self.backend not in self.backends:
            raise ValueError(f"backend {self.backend} has no settings")
        return self

    @property
    def active(self) -> BackendSettings:
        return self.backends[self.backend]


def _sums_to_one(values: list[float], name: str) -> None:
    if not math.isclose(sum(values), 1.0, abs_tol=1e-9):
        raise ValueError(f"{name} must sum to 1 (got {sum(values)})")


class VigiaConfig(_Strict):
    weights_vuln: list[Unit] = Field(min_length=5, max_length=5)
    weights_incident: list[Unit] = Field(min_length=3, max_length=3)
    kappa: float = Field(gt=0)
    delta_t_hours: float = Field(gt=0)
    theta_o: Unit
    tau_abs: Unit
    tau_level: TauLevel
    k_adaptive: KAdaptive
    ttl_minutes: TTLMinutes
    budget: Budget
    llm_budget: LLMBudget
    llm: LLMSettings

    @model_validator(mode="after")
    def _weights(self) -> Self:
        _sums_to_one(self.weights_vuln, "weights_vuln")
        _sums_to_one(self.weights_incident, "weights_incident")
        return self


DEFAULT_CONFIG_PATH = Path(__file__).resolve().parents[4] / "config" / "vigia.yaml"


def load_config(path: str | Path | None = None) -> VigiaConfig:
    """Load and validate the configuration.

    Resolution order for the path: explicit argument, ``VIGIA_CONFIG`` env var, repo default.
    ``VIGIA_LLM_BACKEND`` overrides ``llm.backend``.
    """
    resolved = Path(path or os.environ.get("VIGIA_CONFIG") or DEFAULT_CONFIG_PATH)
    raw = yaml.safe_load(resolved.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"{resolved}: top-level YAML must be a mapping")
    backend_override = os.environ.get("VIGIA_LLM_BACKEND")
    if backend_override:
        raw.setdefault("llm", {})["backend"] = backend_override
    return VigiaConfig.model_validate(raw)

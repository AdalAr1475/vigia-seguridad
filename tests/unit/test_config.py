from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from vigia.config import LLMBackendName, LLMRole, VigiaConfig, load_config


def test_default_config_matches_spec(config: VigiaConfig) -> None:
    # CLAUDE.md §5.5 defaults
    assert config.weights_vuln == [0.25, 0.15, 0.25, 0.15, 0.20]
    assert config.weights_incident == [0.35, 0.40, 0.25]
    assert config.kappa == 3
    assert config.theta_o == 0.5
    assert config.tau_abs == 0.6
    assert config.tau_level.N1 == 0.8
    assert config.k_adaptive.escalated == 5
    assert config.ttl_minutes.N1 == 30
    assert config.budget.N1_per_target_per_10min == 1
    assert config.llm_budget.deliberative_timeout_s == 60
    assert config.llm_budget.max_tokens_per_alert == 8000


def test_every_role_has_a_model_in_every_backend(config: VigiaConfig) -> None:
    for backend in config.llm.backends.values():
        assert set(backend.models) == set(LLMRole)


def _write(tmp_path: Path, config_path: Path, **overrides: object) -> Path:
    raw = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    raw.update(overrides)
    out = tmp_path / "vigia.yaml"
    out.write_text(yaml.safe_dump(raw), encoding="utf-8")
    return out


@pytest.mark.parametrize(
    "overrides",
    [
        {"weights_vuln": [0.3, 0.15, 0.25, 0.15, 0.20]},  # sums to 1.05
        {"weights_incident": [0.5, 0.5, 0.5]},
        {"weights_vuln": [0.25, 0.15, 0.25, 0.35]},  # wrong length
        {"tau_abs": 1.5},
        {"kappa": 0},
        {"unknown_key": 1},
    ],
)
def test_invalid_config_is_rejected(tmp_path: Path, config_path: Path, overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        load_config(_write(tmp_path, config_path, **overrides))


def test_backend_env_override(config_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VIGIA_LLM_BACKEND", "vllm")
    cfg = load_config(config_path)
    assert cfg.llm.backend is LLMBackendName.VLLM
    assert cfg.llm.active.base_url_for(LLMRole.ADJUDICATOR) == "http://llm-coder:8000"
    assert cfg.llm.active.base_url_for(LLMRole.PLANNER) == "http://llm:8000"


def test_deliberative_override_also_raises_the_http_timeout(config_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VIGIA_DELIBERATIVE_TIMEOUT_S", "300")
    cfg = load_config(config_path)
    assert cfg.llm_budget.deliberative_timeout_s == 300
    assert cfg.llm.request_timeout_s >= 300


def test_without_override_the_reference_budget_applies(config_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("VIGIA_DELIBERATIVE_TIMEOUT_S", raising=False)
    assert load_config(config_path).llm_budget.deliberative_timeout_s == 60

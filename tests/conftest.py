"""Shared fixtures."""

from __future__ import annotations

from pathlib import Path

import pytest

from vigia.config import VigiaConfig, load_config

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="session")
def config_path() -> Path:
    return REPO_ROOT / "config" / "vigia.yaml"


@pytest.fixture
def config(config_path: Path, monkeypatch: pytest.MonkeyPatch) -> VigiaConfig:
    monkeypatch.delenv("VIGIA_LLM_BACKEND", raising=False)
    return load_config(config_path)

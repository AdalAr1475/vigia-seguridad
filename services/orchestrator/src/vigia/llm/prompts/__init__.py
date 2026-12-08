"""Versioned prompt templates (CLAUDE.md §5.7). The SHA-256 of each template source is recorded with every call."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Any

import jinja2

PROMPT_DIR = Path(__file__).resolve().parent


@dataclass(frozen=True, slots=True)
class PromptTemplate:
    name: str
    sha256: str
    template: jinja2.Template

    def render(self, **values: Any) -> str:
        return self.template.render(**values).strip() + "\n"


@cache
def _env() -> jinja2.Environment:
    # Plain-text prompts: autoescape would alter code; undefined variables are errors, not empty strings.
    return jinja2.Environment(
        loader=jinja2.FileSystemLoader(PROMPT_DIR),
        undefined=jinja2.StrictUndefined,
        keep_trailing_newline=True,
        autoescape=False,  # noqa: S701 - plain-text LLM prompts, never rendered as HTML
    )


@cache
def load_prompt(name: str) -> PromptTemplate:
    source = (PROMPT_DIR / name).read_text(encoding="utf-8")
    return PromptTemplate(name, hashlib.sha256(source.encode()).hexdigest(), _env().get_template(name))

"""Base class for every schema an LLM is allowed to produce (INV-2)."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict


class LLMOutput(BaseModel):
    """Strict base for LLM outputs: unknown fields are rejected, values are immutable.

    Every structured LLM call must use a subclass of this model, so that the JSON Schema sent for guided
    decoding and the Pydantic validation applied afterwards are the same contract.
    """

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

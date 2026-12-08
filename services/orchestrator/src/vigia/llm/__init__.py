"""LLM access layer. Every LLM call in VIGÍA goes through :class:`vigia.llm.client.LLMClient`."""

from vigia.llm.client import (
    ChatMessage,
    EmbeddingError,
    LLMBackendError,
    LLMBudgetExceeded,
    LLMCallRecord,
    LLMClient,
    LLMError,
    LLMModelLoadError,
    LLMValidationError,
    ModelLoadRecord,
    StructuredResult,
    TokenBudget,
)

__all__ = [
    "ChatMessage",
    "EmbeddingError",
    "LLMBackendError",
    "LLMBudgetExceeded",
    "LLMCallRecord",
    "LLMClient",
    "LLMError",
    "LLMModelLoadError",
    "LLMValidationError",
    "ModelLoadRecord",
    "StructuredResult",
    "TokenBudget",
]

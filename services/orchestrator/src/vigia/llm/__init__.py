"""LLM access layer. Every LLM call in VIGÍA goes through :class:`vigia.llm.client.LLMClient`."""

from vigia.llm.client import (
    ChatMessage,
    LLMBackendError,
    LLMBudgetExceeded,
    LLMCallRecord,
    LLMClient,
    LLMError,
    LLMValidationError,
    StructuredResult,
    TokenBudget,
)

__all__ = [
    "ChatMessage",
    "LLMBackendError",
    "LLMBudgetExceeded",
    "LLMCallRecord",
    "LLMClient",
    "LLMError",
    "LLMValidationError",
    "StructuredResult",
    "TokenBudget",
]

"""``Untrusted[T]``: raw data from code, logs, HTTP or process arguments (INV-1).

The wrapper makes accidental use of untrusted text loud:

* ``str()``, ``format()``/f-strings, ``bytes()``, iteration, ``len()``, pickling and JSON/Pydantic serialization raise
  :class:`UntrustedLeakError`. Nothing can be concatenated into a planner prompt without an explicit unwrap.
* :meth:`Untrusted.unwrap` only succeeds for the quarantined roles (extractor, adjudicator), which have no tools and
  whose output is schema-constrained (INV-2). The privileged planner cannot unwrap.
* ``repr()`` is redacted so that logging an object never prints its content.
"""

from __future__ import annotations

from typing import Any, NoReturn

from pydantic import GetCoreSchemaHandler
from pydantic_core import core_schema

from vigia.config import LLMRole

QUARANTINED_ROLES = frozenset({LLMRole.EXTRACTOR, LLMRole.ADJUDICATOR})


class UntrustedLeakError(TypeError):
    """Untrusted data reached a serializer or a role that must never see it (INV-1)."""


class Untrusted[T]:
    __slots__ = ("_source", "_value")

    def __init__(self, value: T, *, source: str) -> None:
        self._value = value
        self._source = source

    @property
    def source(self) -> str:
        """Provenance label (e.g. ``code:vulnapp``); trusted metadata, never content."""
        return self._source

    def unwrap(self, role: LLMRole) -> T:
        if role not in QUARANTINED_ROLES:
            raise UntrustedLeakError(f"role {role!s} may not read untrusted data (INV-1)")
        return self._value

    def map[U](self, fn: Any) -> Untrusted[U]:
        """Transform the value without exposing it (the result stays untrusted)."""
        return Untrusted(fn(self._value), source=self._source)

    # ------------------------------------------------------------------ leaks are errors
    def _leak(self, *_: object) -> NoReturn:
        raise UntrustedLeakError(f"untrusted data from {self._source!r} cannot be serialized or formatted (INV-1)")

    __str__ = _leak
    __bytes__ = _leak
    __format__ = _leak
    __iter__ = _leak
    __len__ = _leak
    __reduce__ = _leak
    __reduce_ex__ = _leak
    __getstate__ = _leak

    def __repr__(self) -> str:
        return f"Untrusted(<redacted>, source={self._source!r})"

    def __eq__(self, other: object) -> bool:
        return self is other

    def __hash__(self) -> int:
        return id(self)

    @classmethod
    def __get_pydantic_core_schema__(cls, source_type: Any, handler: GetCoreSchemaHandler) -> core_schema.CoreSchema:
        def _refuse(_: Any) -> NoReturn:
            raise UntrustedLeakError("untrusted data cannot be serialized by Pydantic (INV-1)")

        return core_schema.is_instance_schema(
            cls, serialization=core_schema.plain_serializer_function_ser_schema(_refuse)
        )

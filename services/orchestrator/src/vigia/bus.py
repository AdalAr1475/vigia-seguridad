"""NATS JetStream streams (CLAUDE.md §2.1): alerts.raw, alerts.typed, findings, actions.

Stream names cannot contain dots, so each logical stream `x.y` is the JetStream stream `X_Y` capturing `x.y.>`.
"""

from __future__ import annotations

from dataclasses import dataclass

import structlog
from nats.js import JetStreamContext
from nats.js.api import DiscardPolicy, StorageType, StreamConfig
from nats.js.errors import BadRequestError, NotFoundError

DAY_S = 24 * 3600.0
log = structlog.get_logger("vigia.bus")


@dataclass(frozen=True, slots=True)
class StreamSpec:
    name: str
    subjects: tuple[str, ...]
    max_age_s: float


STREAMS: tuple[StreamSpec, ...] = (
    StreamSpec("ALERTS_RAW", ("alerts.raw.>",), 7 * DAY_S),
    StreamSpec("ALERTS_TYPED", ("alerts.typed.>",), 30 * DAY_S),
    StreamSpec("FINDINGS", ("findings.>",), 30 * DAY_S),
    StreamSpec("ACTIONS", ("actions.>",), 30 * DAY_S),
)


def _config(spec: StreamSpec) -> StreamConfig:
    return StreamConfig(
        name=spec.name,
        subjects=list(spec.subjects),
        max_age=spec.max_age_s,
        storage=StorageType.FILE,
        discard=DiscardPolicy.OLD,
        duplicate_window=120.0,
    )


async def ensure_streams(js: JetStreamContext) -> None:
    """Create the streams, or update them in place if they already exist (idempotent)."""
    for spec in STREAMS:
        try:
            await js.stream_info(spec.name)
        except NotFoundError:
            await js.add_stream(_config(spec))
            continue
        try:
            await js.update_stream(_config(spec))
        except BadRequestError as exc:  # immutable property changed: keep the existing stream and its data
            log.warning("stream_update_refused", stream=spec.name, error=str(exc))

"""Time left in the current specialist run, for tools that wait on slow back ends.

run_specialist sets a deadline (monotonic seconds) for its own thread; a tool reads `seconds_left()` to size its own
wait (an EDR telemetry query that polls, for example) so it never runs the specialist past its wall clock. The
jarvis-tools server shares one adapter client across concurrent specialist runs, so this state can't live on the
client: a ContextVar keeps it per run (each run is its own worker thread, and anyio copies the context into it).
Outside a specialist run `seconds_left()` is None, and a tool falls back to its own fixed budget.
"""

from __future__ import annotations

import time
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Iterator

_deadline: ContextVar[float | None] = ContextVar("jarvis_specialist_deadline", default=None)


@contextmanager
def deadline_in(seconds: float) -> Iterator[None]:
    token = _deadline.set(time.monotonic() + seconds)
    try:
        yield
    finally:
        _deadline.reset(token)


def seconds_left() -> float | None:
    d = _deadline.get()
    return None if d is None else d - time.monotonic()

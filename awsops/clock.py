"""Time and sleep as injected dependencies.

Cooldowns, rate limits and backoff are the whole safety story of this system, so
they need tests that assert real durations. Tests that assert on time either
inject a clock or sleep for real; the second kind gets deleted the first time CI
is slow.
"""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from typing import Protocol


class Clock(Protocol):
    def now(self) -> datetime:
        """Current time, always timezone-aware UTC."""

    def sleep(self, seconds: float) -> None: ...


class SystemClock:
    """Production clock."""

    def now(self) -> datetime:
        return datetime.now(timezone.utc)

    def sleep(self, seconds: float) -> None:
        time.sleep(seconds)


class FakeClock:
    """Test clock: `sleep` advances time instead of spending it.

    Also records every sleep so tests can assert on the backoff schedule itself,
    not just on the end state.
    """

    def __init__(self, start: datetime | None = None) -> None:
        self._now = start or datetime(2026, 8, 18, 10, 0, 0, tzinfo=timezone.utc)
        self.slept: list[float] = []

    def now(self) -> datetime:
        return self._now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.advance(seconds)

    def advance(self, seconds: float) -> None:
        self._now += timedelta(seconds=seconds)

    @property
    def total_slept(self) -> float:
        return sum(self.slept)

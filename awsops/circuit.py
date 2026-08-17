"""A circuit breaker around remediation targets.

Retries protect against a flaky call. They do nothing about a target that is
comprehensively broken — there, retrying is the problem: the automation hammers
a struggling API while an incident is in progress.

States are the classic three:

    CLOSED  --failures >= threshold-->  OPEN
    OPEN    --reset_timeout elapsed-->  HALF_OPEN
    HALF_OPEN --success--> CLOSED    --failure--> OPEN

HALF_OPEN admits a limited number of trial calls, so recovery is probed rather
than assumed.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .clock import Clock, SystemClock


class State(enum.Enum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class CircuitOpen(RuntimeError):
    def __init__(self, name: str, until: datetime) -> None:
        super().__init__(f"circuit {name!r} is open until {until.isoformat()}")
        self.name = name
        self.until = until


@dataclass(slots=True)
class CircuitBreaker:
    name: str
    failure_threshold: int = 5
    reset_timeout: float = 60.0
    half_open_max_calls: int = 1
    clock: Clock = field(default_factory=SystemClock)

    # Internal state, kept out of __init__ so callers cannot construct a breaker
    # that is already half-tripped.
    _state: State = field(default=State.CLOSED, init=False)
    _failures: int = field(default=0, init=False)
    _opened_at: datetime | None = field(default=None, init=False)
    _half_open_calls: int = field(default=0, init=False)

    @property
    def state(self) -> State:
        self._maybe_half_open()
        return self._state

    def _maybe_half_open(self) -> None:
        if self._state is not State.OPEN or self._opened_at is None:
            return
        if self.clock.now() >= self._opened_at + timedelta(seconds=self.reset_timeout):
            self._state = State.HALF_OPEN
            self._half_open_calls = 0

    def allow(self) -> bool:
        """Whether a call may proceed right now."""
        state = self.state
        if state is State.CLOSED:
            return True
        if state is State.HALF_OPEN:
            return self._half_open_calls < self.half_open_max_calls
        return False

    def guard(self) -> None:
        """Raise :class:`CircuitOpen` instead of letting a doomed call through."""
        if self.allow():
            if self.state is State.HALF_OPEN:
                self._half_open_calls += 1
            return
        opened_at = self._opened_at or self.clock.now()
        raise CircuitOpen(self.name, opened_at + timedelta(seconds=self.reset_timeout))

    def record_success(self) -> None:
        self._state = State.CLOSED
        self._failures = 0
        self._opened_at = None
        self._half_open_calls = 0

    def record_failure(self) -> None:
        # A failure during the trial period re-opens immediately: one probe is
        # all the evidence needed that the target is still unhealthy.
        if self._state is State.HALF_OPEN:
            self._trip()
            return
        self._failures += 1
        if self._failures >= self.failure_threshold:
            self._trip()

    def _trip(self) -> None:
        self._state = State.OPEN
        self._opened_at = self.clock.now()
        self._failures = 0
        self._half_open_calls = 0

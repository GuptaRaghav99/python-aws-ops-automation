"""In-memory adapters.

Used by the test suite and by ``--local`` runs. They are not toys: the state
store reproduces the semantics the DynamoDB adapter depends on — atomic claim,
TTL expiry, per-target and per-playbook history — so a test that passes here is
testing the same contract production uses.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Sequence

from .clock import Clock, SystemClock
from .models import Action, Record, Signal


class FakeAwsError(Exception):
    """Mimics a botocore ``ClientError`` closely enough for retry classification.

    ``awsops.retry`` reads ``response["Error"]["Code"]``, so tests can produce a
    genuine ``ThrottlingException`` (retryable) or ``AccessDeniedException``
    (not) without importing botocore.
    """

    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(message or code)
        self.response = {"Error": {"Code": code, "Message": message or code}}


class InMemoryStateStore:
    def __init__(self, clock: Clock | None = None) -> None:
        self._clock = clock or SystemClock()
        self._claims: dict[str, datetime] = {}
        self._last_action: dict[str, datetime] = {}
        self._playbook_actions: dict[str, list[datetime]] = {}
        self.audit: list[Record] = []

    def claim(self, dedupe_key: str, ttl_seconds: int) -> bool:
        now = self._clock.now()
        expires = self._claims.get(dedupe_key)
        # An expired claim is as good as no claim; without the TTL, a key that
        # once fired would suppress that remediation forever.
        if expires is not None and expires > now:
            return False
        self._claims[dedupe_key] = now + timedelta(seconds=ttl_seconds)
        return True

    def last_action_at(self, target: str) -> datetime | None:
        return self._last_action.get(target)

    def record_action(self, target: str, at: datetime) -> None:
        self._last_action[target] = at

    def actions_since(self, playbook: str, since: datetime) -> int:
        return sum(1 for at in self._playbook_actions.get(playbook, []) if at >= since)

    def record_playbook_action(self, playbook: str, at: datetime) -> None:
        self._playbook_actions.setdefault(playbook, []).append(at)

    def append_audit(self, record: Record) -> None:
        self.audit.append(record)


class RecordingNotifier:
    """Captures notifications instead of sending them."""

    def __init__(self) -> None:
        self.sent: list[Record] = []

    def notify(self, record: Record) -> None:
        self.sent.append(record)


class StaticMetricSource:
    """Replays a fixed list of signals — for local runs against a JSON file."""

    def __init__(self, signals: Sequence[Signal]) -> None:
        self._signals = list(signals)

    def poll(self, since: datetime) -> Sequence[Signal]:
        return [s for s in self._signals if s.at >= since]


class ScriptedTarget:
    """A remediation target with programmable failures.

    ``fail_times`` makes the next N calls raise, which is how the retry and
    circuit-breaker paths get exercised without touching AWS.
    """

    def __init__(
        self,
        *,
        fleet: int = 10,
        fail_times: int = 0,
        error: Exception | None = None,
    ) -> None:
        self.fleet = fleet
        self.remaining_failures = fail_times
        self.error = error or FakeAwsError("ThrottlingException")
        self.calls: list[tuple[Action, Signal]] = []

    def execute(self, action: Action, signal: Signal) -> str:
        self.calls.append((action, signal))
        if self.remaining_failures > 0:
            self.remaining_failures -= 1
            raise self.error
        return f"applied {action.describe()} to {signal.target}"

    def fleet_size(self, signal: Signal) -> int:
        return self.fleet

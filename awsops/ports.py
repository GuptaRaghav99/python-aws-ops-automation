"""The boundary between the engine and AWS.

Everything the engine needs from the outside world is declared here as a
``Protocol``. The consequence worth stating plainly: **no module under
``awsops/`` imports boto3 except ``awsops/aws/``**. The engine, the guards and
the whole test suite run with nothing but the standard library, so the safety
logic can be tested exhaustively and offline — which is the only way it actually
gets tested.
"""

from __future__ import annotations

from datetime import datetime
from typing import Protocol, Sequence

from .models import Action, Record, Signal


class MetricSource(Protocol):
    """Where signals come from — CloudWatch alarms, Logs Insights, a file."""

    def poll(self, since: datetime) -> Sequence[Signal]: ...


class RemediationTarget(Protocol):
    """Performs one action. Implementations must be idempotent where AWS allows
    it, and must raise on failure rather than returning a status string."""

    def execute(self, action: Action, signal: Signal) -> str:
        """Perform the action and return a short human-readable result.

        :raises Exception: on failure; the engine classifies and retries.
        """

    def fleet_size(self, signal: Signal) -> int:
        """Total instances/tasks behind this target, for blast-radius limits.

        Return ``0`` when unknown — the blast-radius guard treats an unknown
        fleet as unconstrained rather than blocking every action, and says so in
        the audit reason.
        """


class StateStore(Protocol):
    """Durable memory across invocations.

    A Lambda has no memory between runs, so cooldowns and rate limits live here.
    ``claim`` must be atomic — a conditional write, not read-then-write — or two
    concurrent invocations will both decide they are the first.
    """

    def claim(self, dedupe_key: str, ttl_seconds: int) -> bool:
        """Atomically claim a key. ``True`` if this caller won the race."""

    def last_action_at(self, target: str) -> datetime | None: ...

    def record_action(self, target: str, at: datetime) -> None: ...

    def actions_since(self, playbook: str, since: datetime) -> int: ...

    def record_playbook_action(self, playbook: str, at: datetime) -> None: ...

    def append_audit(self, record: Record) -> None: ...


class Notifier(Protocol):
    """Where humans find out what the automation did."""

    def notify(self, record: Record) -> None: ...

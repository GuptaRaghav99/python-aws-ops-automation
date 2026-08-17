"""Core domain types.

Everything here is a frozen dataclass or an enum: decisions made by the engine
become part of an audit trail, and an audit record you can mutate after the fact
is not an audit record.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Mapping


class Severity(enum.IntEnum):
    """Ordered so comparisons (`>= Severity.HIGH`) read naturally in guards."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, token: str) -> "Severity":
        try:
            return cls[token.strip().upper()]
        except KeyError:
            raise ValueError(
                f"unknown severity {token!r}; expected one of "
                f"{', '.join(s.name.lower() for s in cls)}"
            ) from None


class ActionKind(enum.Enum):
    """What a playbook is allowed to do.

    Closed set on purpose. Auto-remediation that can run arbitrary commands is a
    remote-code-execution feature with a friendly name; every kind here maps to
    one reviewed adapter method.
    """

    RESTART_SERVICE = "restart_service"
    SCALE_OUT = "scale_out"
    DRAIN_INSTANCE = "drain_instance"
    PURGE_QUEUE = "purge_queue"
    ROTATE_CREDENTIALS = "rotate_credentials"
    NOTIFY_ONLY = "notify_only"

    @classmethod
    def parse(cls, token: str) -> "ActionKind":
        for kind in cls:
            if kind.value == token.strip().lower():
                return kind
        raise ValueError(
            f"unknown action kind {token!r}; expected one of "
            f"{', '.join(k.value for k in cls)}"
        )


class Outcome(enum.Enum):
    EXECUTED = "executed"
    DRY_RUN = "dry_run"
    SUPPRESSED = "suppressed"
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class Signal:
    """A breached threshold — a CloudWatch alarm, a Logs Insights count, an
    incident emitted by the triage engine.

    `target` is the thing that would be remediated (an ECS service, an ASG, an
    instance id), which is not always the thing that reported the problem.
    """

    metric: str
    service: str
    target: str
    value: float
    threshold: float
    severity: Severity
    at: datetime
    dimensions: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.at.tzinfo is None:
            raise ValueError("Signal.at must be timezone-aware")


@dataclass(frozen=True, slots=True)
class Action:
    kind: ActionKind
    params: Mapping[str, Any] = field(default_factory=dict)

    def describe(self) -> str:
        if not self.params:
            return self.kind.value
        rendered = ", ".join(f"{k}={v}" for k, v in sorted(self.params.items()))
        return f"{self.kind.value}({rendered})"


@dataclass(frozen=True, slots=True)
class Decision:
    """A proposed remediation, before guards have had their say."""

    playbook: str
    signal: Signal
    action: Action
    dedupe_key: str


@dataclass(frozen=True, slots=True)
class Record:
    """The audit row. One per decision, including the suppressed ones — the
    times automation chose *not* to act are exactly what you need when
    explaining an outage afterwards.
    """

    decision: Decision
    outcome: Outcome
    reason: str
    attempts: int
    at: datetime
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "playbook": self.decision.playbook,
            "target": self.decision.signal.target,
            "service": self.decision.signal.service,
            "metric": self.decision.signal.metric,
            "value": self.decision.signal.value,
            "severity": self.decision.signal.severity.name,
            "action": self.decision.action.describe(),
            "dedupe_key": self.decision.dedupe_key,
            "outcome": self.outcome.value,
            "reason": self.reason,
            "attempts": self.attempts,
            "detail": self.detail,
            "at": self.at.isoformat(),
        }

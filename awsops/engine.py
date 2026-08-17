"""The remediation engine.

    signals ─► match playbooks ─► guards ─► circuit breaker ─► retry ─► execute
                                    │                                     │
                                    └──────────── audit ◄─────────────────┘

One pass over the signals produces exactly one audit record per decision,
whatever happened — executed, dry-run, suppressed or failed. Nothing takes an
action without leaving a row behind, including the actions it declined to take.
"""

from __future__ import annotations

import logging
import random
from dataclasses import dataclass, field
from typing import Sequence

from .circuit import CircuitBreaker, CircuitOpen
from .clock import Clock, SystemClock
from .guards import GuardChain
from .models import ActionKind, Decision, Outcome, Record, Signal
from .playbook import Playbook
from .ports import Notifier, RemediationTarget, StateStore
from .retry import RetryExhausted, RetryPolicy, call_with_retry

log = logging.getLogger("awsops.engine")


@dataclass(slots=True)
class EngineConfig:
    dry_run: bool = True
    """Default-on. An operator opting *in* to mutating production is a
    deliberate act; an operator who forgot to opt out is an incident."""

    retry: RetryPolicy = field(default_factory=RetryPolicy)
    circuit_failure_threshold: int = 3
    circuit_reset_seconds: float = 300.0
    notify_on_suppressed: bool = False


class RemediationEngine:
    def __init__(
        self,
        *,
        playbooks: Sequence[Playbook],
        target: RemediationTarget,
        store: StateStore,
        notifier: Notifier,
        clock: Clock | None = None,
        config: EngineConfig | None = None,
        rng: random.Random | None = None,
    ) -> None:
        self.playbooks = list(playbooks)
        self.target = target
        self.store = store
        self.notifier = notifier
        self.clock = clock or SystemClock()
        self.config = config or EngineConfig()
        self.rng = rng or random.Random()
        self.guards = GuardChain.standard(store, self.clock)
        # One breaker per playbook: a broken ECS API should stop ECS restarts
        # without also stopping unrelated ASG scale-outs.
        self._breakers: dict[str, CircuitBreaker] = {}

    def handle(self, signals: Sequence[Signal]) -> list[Record]:
        records: list[Record] = []
        for signal in signals:
            for playbook in self.playbooks:
                if not playbook.matches(signal):
                    continue
                records.append(self._apply(playbook, signal))
        return records

    def _apply(self, playbook: Playbook, signal: Signal) -> Record:
        decision = Decision(
            playbook=playbook.name,
            signal=signal,
            action=playbook.action,
            dedupe_key=playbook.dedupe_key(signal),
        )

        verdict = self.guards.evaluate(decision, playbook)
        if not verdict.allowed:
            return self._finish(
                decision, Outcome.SUPPRESSED, verdict.reason, attempts=0
            )

        if decision.action.kind is ActionKind.NOTIFY_ONLY:
            return self._finish(
                decision, Outcome.EXECUTED, "notify-only playbook", attempts=0
            )

        if self.config.dry_run:
            # Guards have already run, so a dry run reports precisely what a
            # live run would have done — which is the only way a dry run is
            # worth anything.
            return self._finish(
                decision,
                Outcome.DRY_RUN,
                "dry run: no AWS mutation performed",
                attempts=0,
                detail=f"would {decision.action.describe()} on {signal.target}",
            )

        return self._execute(decision, playbook)

    def _execute(self, decision: Decision, playbook: Playbook) -> Record:
        breaker = self._breaker_for(playbook)
        try:
            breaker.guard()
        except CircuitOpen as error:
            return self._finish(decision, Outcome.SUPPRESSED, str(error), attempts=0)

        def operation() -> str:
            return self.target.execute(decision.action, decision.signal)

        try:
            detail, attempts = call_with_retry(
                operation,
                policy=self.config.retry,
                clock=self.clock,
                rng=self.rng,
                on_retry=lambda attempt, error, delay: log.warning(
                    "retry %d for %s after %s, sleeping %.2fs",
                    attempt,
                    decision.dedupe_key,
                    error,
                    delay,
                ),
            )
        except RetryExhausted as error:
            breaker.record_failure()
            return self._finish(
                decision,
                Outcome.FAILED,
                f"retries exhausted: {error.last_error}",
                attempts=error.attempts,
            )
        except Exception as error:  # noqa: BLE001 - non-retryable, recorded and re-raised as a record
            breaker.record_failure()
            return self._finish(
                decision,
                Outcome.FAILED,
                f"non-retryable failure: {type(error).__name__}: {error}",
                attempts=1,
            )

        breaker.record_success()
        now = self.clock.now()
        # Only successful actions arm the cooldown and consume rate-limit budget.
        # Charging a failed attempt would let a broken target lock out the
        # remediation that might have fixed it.
        self.store.record_action(decision.signal.target, now)
        self.store.record_playbook_action(playbook.name, now)
        return self._finish(
            decision, Outcome.EXECUTED, "remediation applied", attempts=attempts, detail=detail
        )

    def _breaker_for(self, playbook: Playbook) -> CircuitBreaker:
        breaker = self._breakers.get(playbook.name)
        if breaker is None:
            breaker = CircuitBreaker(
                name=playbook.name,
                failure_threshold=self.config.circuit_failure_threshold,
                reset_timeout=self.config.circuit_reset_seconds,
                clock=self.clock,
            )
            self._breakers[playbook.name] = breaker
        return breaker

    def _finish(
        self,
        decision: Decision,
        outcome: Outcome,
        reason: str,
        *,
        attempts: int,
        detail: str = "",
    ) -> Record:
        record = Record(
            decision=decision,
            outcome=outcome,
            reason=reason,
            attempts=attempts,
            at=self.clock.now(),
            detail=detail,
        )
        self.store.append_audit(record)
        if outcome is not Outcome.SUPPRESSED or self.config.notify_on_suppressed:
            self.notifier.notify(record)
        log.info(
            "%s %s target=%s reason=%s",
            outcome.value,
            decision.playbook,
            decision.signal.target,
            reason,
        )
        return record


def summarise(records: Sequence[Record]) -> dict[str, int]:
    """Outcome tally — what the CLI prints and the Lambda returns."""
    summary = {outcome.value: 0 for outcome in Outcome}
    for record in records:
        summary[record.outcome.value] += 1
    return summary

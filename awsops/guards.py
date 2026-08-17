"""The safety layer.

This is the part of an auto-remediation system that earns its keep. Deciding
*what* to do is the easy half; the hard half is refusing to do it — because the
same alarm already fired, because the target was restarted 40 seconds ago,
because this would take down a third of the fleet, or because a human said this
particular action always needs a human.

Guards run in order and the first refusal wins. Order is not cosmetic: cheap
local checks run before anything that costs an API call or claims a lock.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
from typing import Protocol, Sequence

from .clock import Clock
from .models import ActionKind, Decision
from .playbook import Playbook
from .ports import StateStore


@dataclass(frozen=True, slots=True)
class Verdict:
    allowed: bool
    reason: str

    @staticmethod
    def allow(reason: str = "all guards passed") -> "Verdict":
        return Verdict(True, reason)

    @staticmethod
    def deny(reason: str) -> "Verdict":
        return Verdict(False, reason)


class Guard(Protocol):
    def check(self, decision: Decision, playbook: Playbook) -> Verdict: ...


@dataclass(frozen=True, slots=True)
class ApprovalGuard:
    """Some actions never run unattended.

    Credential rotation and queue purges are destructive and hard to undo; the
    playbook marks them ``requires_approval`` and this turns them into a page
    with a proposed action attached, which is what a human actually wants.
    """

    always_manual: frozenset[ActionKind] = frozenset(
        {ActionKind.ROTATE_CREDENTIALS, ActionKind.PURGE_QUEUE}
    )

    def check(self, decision: Decision, playbook: Playbook) -> Verdict:
        if playbook.guards.requires_approval:
            return Verdict.deny("playbook requires human approval")
        if decision.action.kind in self.always_manual:
            return Verdict.deny(
                f"action {decision.action.kind.value!r} is always manual"
            )
        return Verdict.allow()


@dataclass(frozen=True, slots=True)
class CooldownGuard:
    """Refuses to touch a target again too soon.

    Remediation takes time to show up in metrics. Without a cooldown the alarm
    is still firing on the next poll, the automation acts again, and a
    restart-loop is indistinguishable from the outage it was meant to fix.
    """

    store: StateStore
    clock: Clock

    def check(self, decision: Decision, playbook: Playbook) -> Verdict:
        last = self.store.last_action_at(decision.signal.target)
        if last is None:
            return Verdict.allow()
        elapsed = (self.clock.now() - last).total_seconds()
        cooldown = playbook.guards.cooldown_seconds
        if elapsed < cooldown:
            return Verdict.deny(
                f"cooling down: acted on {decision.signal.target} "
                f"{elapsed:.0f}s ago, cooldown is {cooldown}s"
            )
        return Verdict.allow()


@dataclass(frozen=True, slots=True)
class RateLimitGuard:
    """Caps how often a playbook may act at all.

    Per-playbook rather than per-target, because the failure mode this stops is
    a bad rule firing across the fleet, not one target being unlucky.
    """

    store: StateStore
    clock: Clock

    def check(self, decision: Decision, playbook: Playbook) -> Verdict:
        since = self.clock.now() - timedelta(hours=1)
        used = self.store.actions_since(playbook.name, since)
        allowed = playbook.guards.max_actions_per_hour
        if used >= allowed:
            return Verdict.deny(
                f"rate limit: {used}/{allowed} actions already taken this hour"
            )
        return Verdict.allow()


@dataclass(frozen=True, slots=True)
class BlastRadiusGuard:
    """Stops automation from taking out more of the fleet than an outage would.

    An unknown fleet size (``0``) is treated as unconstrained and says so in the
    reason — blocking every action because a describe call returned nothing
    would make the system fail closed in exactly the moment it is needed.
    """

    def check(self, decision: Decision, playbook: Playbook) -> Verdict:
        fleet = decision.signal.dimensions.get("fleet_size")
        if fleet is None:
            return Verdict.allow("fleet size unknown, blast radius unconstrained")
        try:
            fleet_size = int(fleet)
        except (TypeError, ValueError):
            return Verdict.allow("fleet size unparseable, blast radius unconstrained")
        if fleet_size <= 0:
            return Verdict.allow("fleet size unknown, blast radius unconstrained")

        impact = int(decision.action.params.get("impacts", 1))
        fraction = impact / fleet_size
        limit = playbook.guards.max_fleet_fraction
        if fraction > limit:
            return Verdict.deny(
                f"blast radius: would affect {impact}/{fleet_size} "
                f"({fraction:.0%}) of the fleet, limit is {limit:.0%}"
            )
        return Verdict.allow()


@dataclass(frozen=True, slots=True)
class IdempotencyGuard:
    """Claims the episode so a concurrent invocation cannot act twice.

    Runs last of the read-only guards because it has a side effect: winning the
    claim consumes it. Putting it earlier would burn the claim on a decision
    that a later guard was going to refuse anyway, and the real remediation
    would then be suppressed as a duplicate.
    """

    store: StateStore

    def check(self, decision: Decision, playbook: Playbook) -> Verdict:
        if self.store.claim(decision.dedupe_key, playbook.guards.dedupe_ttl_seconds):
            return Verdict.allow()
        return Verdict.deny(
            f"duplicate: {decision.dedupe_key} already handled within "
            f"{playbook.guards.dedupe_ttl_seconds}s"
        )


@dataclass(frozen=True, slots=True)
class GuardChain:
    guards: Sequence[Guard]

    def evaluate(self, decision: Decision, playbook: Playbook) -> Verdict:
        for guard in self.guards:
            verdict = guard.check(decision, playbook)
            if not verdict.allowed:
                return verdict
        return Verdict.allow()

    @staticmethod
    def standard(store: StateStore, clock: Clock) -> "GuardChain":
        """Cheap and local first, side-effecting last."""
        return GuardChain(
            [
                ApprovalGuard(),
                BlastRadiusGuard(),
                CooldownGuard(store, clock),
                RateLimitGuard(store, clock),
                IdempotencyGuard(store),
            ]
        )

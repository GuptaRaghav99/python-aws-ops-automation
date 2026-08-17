"""The safety layer and the end-to-end decision path.

Every test here corresponds to a way auto-remediation goes wrong in production:
acting twice on one alarm, restart-looping a target, a bad rule sweeping the
fleet, or hammering an API that is already down.
"""

from __future__ import annotations

import random
import unittest
from datetime import datetime, timedelta, timezone

from awsops.clock import FakeClock
from awsops.engine import EngineConfig, RemediationEngine, summarise
from awsops.guards import GuardChain
from awsops.memory import (
    FakeAwsError,
    InMemoryStateStore,
    RecordingNotifier,
    ScriptedTarget,
)
from awsops.models import Action, ActionKind, Outcome, Severity, Signal
from awsops.playbook import Guards, Playbook

T0 = datetime(2026, 8, 18, 10, 0, 0, tzinfo=timezone.utc)


def signal(**overrides) -> Signal:
    defaults = dict(
        metric="DatabaseConnectionsPct",
        service="payments-api",
        target="payments-api-asg",
        value=97.0,
        threshold=90.0,
        severity=Severity.HIGH,
        at=T0,
        dimensions={"fleet_size": "12"},
    )
    defaults.update(overrides)
    return Signal(**defaults)


def playbook(**overrides) -> Playbook:
    defaults = dict(
        name="payments-pool-exhaustion",
        description="",
        metric="DatabaseConnectionsPct",
        service="payments-api",
        comparison=">=",
        threshold=90.0,
        min_severity=Severity.HIGH,
        action=Action(ActionKind.SCALE_OUT, {"asg": "payments-api-asg", "by": 2, "impacts": 2}),
        guards=Guards(),
    )
    defaults.update(overrides)
    return Playbook(**defaults)


def build(
    *,
    playbooks=None,
    target=None,
    dry_run=False,
    clock=None,
    config=None,
):
    clock = clock or FakeClock(T0)
    store = InMemoryStateStore(clock)
    notifier = RecordingNotifier()
    engine = RemediationEngine(
        playbooks=playbooks or [playbook()],
        target=target or ScriptedTarget(fleet=12),
        store=store,
        notifier=notifier,
        clock=clock,
        config=config or EngineConfig(dry_run=dry_run),
        rng=random.Random(1),
    )
    return engine, store, notifier, clock


class MatchingTest(unittest.TestCase):
    def test_matches_only_on_metric_service_severity_and_threshold(self):
        book = playbook()

        self.assertTrue(book.matches(signal()))
        self.assertFalse(book.matches(signal(metric="CPUUtilization")))
        self.assertFalse(book.matches(signal(service="gateway")))
        self.assertFalse(book.matches(signal(value=42.0)), "below threshold")
        self.assertFalse(book.matches(signal(severity=Severity.LOW)), "below min severity")

    def test_wildcard_service_matches_anything(self):
        self.assertTrue(playbook(service="*").matches(signal(service="anything")))

    def test_dedupe_key_ignores_time_and_value(self):
        """The same alarm re-firing is the same episode, not a new one."""
        book = playbook()
        first = book.dedupe_key(signal(value=91.0, at=T0))
        later = book.dedupe_key(signal(value=99.0, at=T0 + timedelta(minutes=5)))

        self.assertEqual(first, later)


class GuardTest(unittest.TestCase):
    def test_idempotency_stops_the_second_identical_signal(self):
        # Cooldown disabled so the dedupe guard is the one under test — with the
        # default cooldown the second signal would be refused a step earlier.
        book = playbook(guards=Guards(cooldown_seconds=0))
        engine, store, _, _ = build(playbooks=[book])

        records = engine.handle([signal(), signal(at=T0 + timedelta(seconds=30))])

        self.assertEqual(Outcome.EXECUTED, records[0].outcome)
        self.assertEqual(Outcome.SUPPRESSED, records[1].outcome)
        self.assertIn("duplicate", records[1].reason)
        self.assertEqual(2, len(store.audit), "suppressed decisions are still audited")

    def test_cooldown_blocks_a_second_action_on_the_same_target(self):
        clock = FakeClock(T0)
        # Short dedupe TTL, long cooldown: this isolates the cooldown guard by
        # letting the episode expire while the target is still protected.
        book = playbook(guards=Guards(dedupe_ttl_seconds=60, cooldown_seconds=900))
        engine, _, _, _ = build(playbooks=[book], clock=clock)

        first = engine.handle([signal()])[0]
        self.assertEqual(Outcome.EXECUTED, first.outcome)

        clock.advance(61)
        second = engine.handle([signal(at=clock.now())])[0]

        self.assertEqual(Outcome.SUPPRESSED, second.outcome)
        self.assertIn("cooling down", second.reason)

    def test_cooldown_expires(self):
        clock = FakeClock(T0)
        engine, _, _, _ = build(clock=clock)

        engine.handle([signal()])
        clock.advance(1000)  # past both the dedupe TTL and the 900s cooldown

        second = engine.handle([signal(at=clock.now())])[0]
        self.assertEqual(Outcome.EXECUTED, second.outcome)

    def test_rate_limit_caps_a_playbook_regardless_of_target(self):
        clock = FakeClock(T0)
        book = playbook(guards=Guards(cooldown_seconds=0, max_actions_per_hour=2))
        engine, _, _, _ = build(playbooks=[book], clock=clock)

        outcomes = []
        for index in range(4):
            clock.advance(60)
            outcomes.append(
                engine.handle([signal(target=f"asg-{index}", at=clock.now())])[0].outcome
            )

        self.assertEqual(
            [Outcome.EXECUTED, Outcome.EXECUTED, Outcome.SUPPRESSED, Outcome.SUPPRESSED],
            outcomes,
        )

    def test_blast_radius_blocks_an_action_that_would_take_out_too_much(self):
        book = playbook(
            action=Action(ActionKind.DRAIN_INSTANCE, {"impacts": 2}),
            guards=Guards(max_fleet_fraction=0.20),
        )
        engine, _, _, _ = build(playbooks=[book])

        record = engine.handle([signal(dimensions={"fleet_size": "3"})])[0]

        self.assertEqual(Outcome.SUPPRESSED, record.outcome)
        self.assertIn("blast radius", record.reason)

    def test_unknown_fleet_size_does_not_fail_closed(self):
        """Failing closed here would disable remediation exactly when a describe
        call is failing — which is during an incident."""
        engine, _, _, _ = build()

        record = engine.handle([signal(dimensions={})])[0]

        self.assertEqual(Outcome.EXECUTED, record.outcome)

    def test_destructive_actions_are_never_automatic(self):
        book = playbook(
            action=Action(ActionKind.ROTATE_CREDENTIALS, {"secret_id": "prod/db"}),
        )
        engine, _, notifier, _ = build(playbooks=[book])

        record = engine.handle([signal()])[0]

        self.assertEqual(Outcome.SUPPRESSED, record.outcome)
        self.assertIn("always manual", record.reason)

    def test_requires_approval_turns_a_playbook_into_a_page(self):
        book = playbook(guards=Guards(requires_approval=True))
        engine, _, _, _ = build(playbooks=[book])

        record = engine.handle([signal()])[0]

        self.assertEqual(Outcome.SUPPRESSED, record.outcome)
        self.assertIn("approval", record.reason)

    def test_idempotency_claim_is_not_burned_by_an_earlier_refusal(self):
        """A guard that refuses must not consume the dedupe claim, or the real
        remediation would later be suppressed as a duplicate."""
        clock = FakeClock(T0)
        book = playbook(guards=Guards(requires_approval=True))
        store = InMemoryStateStore(clock)
        chain = GuardChain.standard(store, clock)

        from awsops.models import Decision

        decision = Decision(book.name, signal(), book.action, book.dedupe_key(signal()))
        self.assertFalse(chain.evaluate(decision, book).allowed)

        # The claim is still available afterwards.
        self.assertTrue(store.claim(decision.dedupe_key, 900))


class ExecutionTest(unittest.TestCase):
    def test_dry_run_is_the_default_and_mutates_nothing(self):
        target = ScriptedTarget(fleet=12)
        engine, _, _, _ = build(target=target, config=EngineConfig())

        record = engine.handle([signal()])[0]

        self.assertEqual(Outcome.DRY_RUN, record.outcome)
        self.assertEqual([], target.calls, "dry run must not reach the target")
        self.assertIn("would scale_out", record.detail)

    def test_dry_run_still_runs_the_guards(self):
        """A dry run that skipped the guards would report actions a live run
        would refuse — worse than useless."""
        book = playbook(guards=Guards(requires_approval=True))
        engine, _, _, _ = build(playbooks=[book], config=EngineConfig(dry_run=True))

        self.assertEqual(Outcome.SUPPRESSED, engine.handle([signal()])[0].outcome)

    def test_transient_failures_are_retried_then_succeed(self):
        target = ScriptedTarget(fleet=12, fail_times=2)
        engine, _, _, clock = build(target=target)

        record = engine.handle([signal()])[0]

        self.assertEqual(Outcome.EXECUTED, record.outcome)
        self.assertEqual(3, record.attempts)
        self.assertEqual(3, len(target.calls))

    def test_permanent_failures_are_recorded_not_retried(self):
        target = ScriptedTarget(fleet=12, fail_times=99, error=FakeAwsError("AccessDeniedException"))
        engine, store, _, _ = build(target=target)

        record = engine.handle([signal()])[0]

        self.assertEqual(Outcome.FAILED, record.outcome)
        self.assertEqual(1, len(target.calls), "IAM failures must not be retried")
        self.assertIn("non-retryable", record.reason)

    def test_a_failed_action_does_not_arm_the_cooldown(self):
        """Charging a failure to the cooldown would lock out the retry that
        might have worked."""
        clock = FakeClock(T0)
        target = ScriptedTarget(fleet=12, fail_times=99, error=FakeAwsError("AccessDeniedException"))
        engine, store, _, _ = build(target=target, clock=clock)

        engine.handle([signal()])

        self.assertIsNone(store.last_action_at("payments-api-asg"))

    def test_circuit_opens_after_repeated_failures_and_stops_calling(self):
        clock = FakeClock(T0)
        target = ScriptedTarget(fleet=12, fail_times=999)
        book = playbook(guards=Guards(cooldown_seconds=0, max_actions_per_hour=99))
        engine, _, _, _ = build(
            playbooks=[book],
            target=target,
            clock=clock,
            config=EngineConfig(
                dry_run=False,
                circuit_failure_threshold=2,
                circuit_reset_seconds=300,
            ),
        )

        outcomes = []
        for index in range(4):
            clock.advance(60)
            outcomes.append(
                engine.handle([signal(target=f"asg-{index}", at=clock.now())])[0]
            )

        self.assertEqual([Outcome.FAILED, Outcome.FAILED], [r.outcome for r in outcomes[:2]])
        self.assertEqual(Outcome.SUPPRESSED, outcomes[2].outcome)
        self.assertIn("circuit", outcomes[3].reason)

        calls_before_trip = len(target.calls)
        clock.advance(10)
        engine.handle([signal(target="asg-late", at=clock.now())])
        self.assertEqual(
            calls_before_trip, len(target.calls), "an open circuit must issue no calls"
        )

    def test_notify_only_playbooks_page_without_touching_aws(self):
        target = ScriptedTarget(fleet=12)
        book = playbook(action=Action(ActionKind.NOTIFY_ONLY))
        engine, _, notifier, _ = build(playbooks=[book], target=target)

        record = engine.handle([signal()])[0]

        self.assertEqual(Outcome.EXECUTED, record.outcome)
        self.assertEqual([], target.calls)
        self.assertEqual(1, len(notifier.sent))

    def test_every_decision_lands_in_the_audit_trail(self):
        engine, store, _, _ = build()

        engine.handle([signal(), signal(at=T0 + timedelta(seconds=5))])

        self.assertEqual(2, len(store.audit))
        self.assertEqual({"executed": 1, "dry_run": 0, "suppressed": 1, "failed": 0},
                         summarise(store.audit))

    def test_audit_records_serialise_for_storage(self):
        engine, store, _, _ = build()
        engine.handle([signal()])

        payload = store.audit[0].to_dict()

        self.assertEqual("payments-pool-exhaustion", payload["playbook"])
        self.assertEqual("executed", payload["outcome"])
        self.assertIn("scale_out", payload["action"])
        self.assertTrue(payload["at"].startswith("2026-08-18"))


if __name__ == "__main__":
    unittest.main()

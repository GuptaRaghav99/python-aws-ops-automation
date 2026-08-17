"""Backoff and circuit-breaker behaviour.

These use a FakeClock, so the whole file runs in milliseconds while still
asserting on real delays and real elapsed time.
"""

from __future__ import annotations

import random
import unittest

from awsops.circuit import CircuitBreaker, CircuitOpen, State
from awsops.clock import FakeClock
from awsops.memory import FakeAwsError
from awsops.retry import RetryExhausted, RetryPolicy, call_with_retry, error_code, is_retryable


class RetryTest(unittest.TestCase):
    def test_returns_immediately_when_the_call_succeeds(self):
        clock = FakeClock()
        result, attempts = call_with_retry(lambda: "ok", clock=clock)

        self.assertEqual("ok", result)
        self.assertEqual(1, attempts)
        self.assertEqual([], clock.slept, "a successful call must not sleep")

    def test_retries_throttling_and_reports_the_attempt_count(self):
        clock = FakeClock()
        calls = {"n": 0}

        def flaky() -> str:
            calls["n"] += 1
            if calls["n"] < 3:
                raise FakeAwsError("ThrottlingException")
            return "ok"

        result, attempts = call_with_retry(
            flaky, policy=RetryPolicy(attempts=5), clock=clock, rng=random.Random(7)
        )

        self.assertEqual("ok", result)
        self.assertEqual(3, attempts)
        self.assertEqual(2, len(clock.slept), "two failures means two backoff sleeps")

    def test_non_retryable_errors_fail_fast_and_unchanged(self):
        clock = FakeClock()

        with self.assertRaises(FakeAwsError) as caught:
            call_with_retry(
                lambda: (_ for _ in ()).throw(FakeAwsError("AccessDeniedException")),
                clock=clock,
            )

        # The original error propagates, not a wrapper: an IAM problem should
        # look like an IAM problem in the logs.
        self.assertEqual("AccessDeniedException", error_code(caught.exception))
        self.assertEqual([], clock.slept, "a permissions error must not be retried")

    def test_exhaustion_carries_the_history(self):
        clock = FakeClock()
        policy = RetryPolicy(attempts=3, base_delay=1.0, max_delay=10.0)

        with self.assertRaises(RetryExhausted) as caught:
            call_with_retry(
                lambda: (_ for _ in ()).throw(FakeAwsError("ThrottlingException")),
                policy=policy,
                clock=clock,
                rng=random.Random(1),
            )

        self.assertEqual(3, caught.exception.attempts)
        self.assertEqual(2, len(clock.slept), "N attempts means N-1 sleeps")
        self.assertAlmostEqual(clock.total_slept, caught.exception.waited, places=6)

    def test_full_jitter_stays_within_the_exponential_cap(self):
        policy = RetryPolicy(attempts=8, base_delay=0.5, max_delay=8.0)
        rng = random.Random(99)

        for attempt in range(8):
            cap = min(8.0, 0.5 * (2**attempt))
            for _ in range(200):
                delay = policy.backoff(attempt, rng)
                self.assertGreaterEqual(delay, 0.0)
                self.assertLessEqual(delay, cap)

    def test_jitter_actually_spreads_retries_out(self):
        """The point of full jitter is that two clients do not resynchronise."""
        policy = RetryPolicy(base_delay=1.0, max_delay=30.0)
        # Two clients with independent RNG streams, as two Lambdas would have.
        client_a = random.Random(1)
        client_b = random.Random(2)
        a = [policy.backoff(3, client_a) for _ in range(50)]
        b = [policy.backoff(3, client_b) for _ in range(50)]

        self.assertNotEqual(a, b, "two clients must not pick the same schedule")
        self.assertGreater(len(set(a)), 40, "delays must not cluster on one value")

    def test_error_classification_reads_botocore_shape_and_class_name(self):
        self.assertTrue(is_retryable(FakeAwsError("SlowDown"), RetryPolicy().retryable_codes))
        self.assertFalse(
            is_retryable(FakeAwsError("ValidationException"), RetryPolicy().retryable_codes)
        )
        # No response attribute: fall back to the class name.
        self.assertEqual("ValueError", error_code(ValueError("nope")))


class CircuitBreakerTest(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.breaker = CircuitBreaker(
            name="ecs", failure_threshold=3, reset_timeout=60.0, clock=self.clock
        )

    def test_stays_closed_below_the_threshold(self):
        self.breaker.record_failure()
        self.breaker.record_failure()

        self.assertIs(State.CLOSED, self.breaker.state)
        self.assertTrue(self.breaker.allow())

    def test_trips_open_and_blocks_calls(self):
        for _ in range(3):
            self.breaker.record_failure()

        self.assertIs(State.OPEN, self.breaker.state)
        self.assertFalse(self.breaker.allow())
        with self.assertRaises(CircuitOpen):
            self.breaker.guard()

    def test_success_resets_the_failure_count(self):
        self.breaker.record_failure()
        self.breaker.record_failure()
        self.breaker.record_success()
        self.breaker.record_failure()
        self.breaker.record_failure()

        # Without the reset, these four failures would have tripped it.
        self.assertIs(State.CLOSED, self.breaker.state)

    def test_half_opens_after_the_reset_timeout_and_probes_once(self):
        for _ in range(3):
            self.breaker.record_failure()
        self.clock.advance(61)

        self.assertIs(State.HALF_OPEN, self.breaker.state)
        self.breaker.guard()                       # the single trial call
        self.assertFalse(self.breaker.allow(), "half-open admits one probe only")

        self.breaker.record_success()
        self.assertIs(State.CLOSED, self.breaker.state)

    def test_a_failed_probe_reopens_immediately(self):
        for _ in range(3):
            self.breaker.record_failure()
        self.clock.advance(61)
        self.breaker.guard()
        self.breaker.record_failure()

        # One failed probe is enough evidence; it does not need three more.
        self.assertIs(State.OPEN, self.breaker.state)
        self.clock.advance(59)
        self.assertIs(State.OPEN, self.breaker.state, "the reset window restarts")


if __name__ == "__main__":
    unittest.main()

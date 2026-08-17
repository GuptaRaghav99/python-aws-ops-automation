"""Retry with exponential backoff and full jitter.

Two decisions that matter more than the code:

**Full jitter, not "exponential plus a little noise".** Every Lambda in a fleet
reacts to the same throttle at the same instant; deterministic backoff
resynchronises them into a thundering herd on every retry round. Sleeping a
uniform random amount in ``[0, cap]`` spreads the retries out. This is the
strategy AWS's own architecture blog recommends, and the difference is visible
in throttle counts.

**Only retry what can succeed on a retry.** ``ThrottlingException`` and a 500
are worth retrying; ``AccessDenied`` and ``ValidationException`` are not, and
retrying them turns a fast, clear failure into a slow, confusing one.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Callable, Iterable, TypeVar

from .clock import Clock, SystemClock

T = TypeVar("T")

#: Error codes worth a second attempt. Matched against ``botocore`` error codes
#: and against exception class names, so this works with or without boto3.
RETRYABLE_AWS_CODES = frozenset(
    {
        "ThrottlingException",
        "Throttling",
        "TooManyRequestsException",
        "RequestLimitExceeded",
        "ProvisionedThroughputExceededException",
        "TransactionInProgressException",
        "ServiceUnavailable",
        "InternalError",
        "InternalFailure",
        "RequestTimeout",
        "RequestTimeoutException",
        "SlowDown",
        "LimitExceededException",
    }
)


class RetryExhausted(RuntimeError):
    """Raised when every attempt failed. Carries the history for the audit log."""

    def __init__(self, attempts: int, last_error: BaseException, waited: float) -> None:
        super().__init__(
            f"gave up after {attempts} attempt(s) and {waited:.2f}s of backoff: "
            f"{type(last_error).__name__}: {last_error}"
        )
        self.attempts = attempts
        self.last_error = last_error
        self.waited = waited


@dataclass(frozen=True, slots=True)
class RetryPolicy:
    attempts: int = 4
    base_delay: float = 0.25
    max_delay: float = 20.0
    retryable_codes: frozenset[str] = RETRYABLE_AWS_CODES

    def __post_init__(self) -> None:
        if self.attempts < 1:
            raise ValueError("attempts must be >= 1")
        if self.base_delay <= 0 or self.max_delay < self.base_delay:
            raise ValueError("require 0 < base_delay <= max_delay")

    def backoff(self, attempt: int, rng: random.Random) -> float:
        """Full jitter: uniform over ``[0, min(max_delay, base * 2**attempt)]``.

        `attempt` is zero-based, so the first retry is capped at ``base_delay``.
        """
        cap = min(self.max_delay, self.base_delay * (2**attempt))
        return rng.uniform(0.0, cap)


def error_code(error: BaseException) -> str:
    """Best-effort extraction of an AWS error code.

    botocore puts it in ``response["Error"]["Code"]``; anything else falls back
    to the exception class name so the same policy covers both worlds.
    """
    response = getattr(error, "response", None)
    if isinstance(response, dict):
        code = response.get("Error", {}).get("Code")
        if code:
            return str(code)
    return type(error).__name__


def is_retryable(error: BaseException, codes: Iterable[str]) -> bool:
    return error_code(error) in set(codes)


def call_with_retry(
    operation: Callable[[], T],
    *,
    policy: RetryPolicy | None = None,
    clock: Clock | None = None,
    rng: random.Random | None = None,
    on_retry: Callable[[int, BaseException, float], None] | None = None,
) -> tuple[T, int]:
    """Run ``operation``, retrying transient failures.

    Returns ``(result, attempts_used)`` so callers can record how hard the call
    had to work — a remediation that succeeded on attempt 4 is a signal in its
    own right.

    Raises the original exception unchanged when it is not retryable, and
    :class:`RetryExhausted` when retries ran out.
    """
    policy = policy or RetryPolicy()
    clock = clock or SystemClock()
    rng = rng or random.Random()

    waited = 0.0
    last_error: BaseException | None = None

    for attempt in range(policy.attempts):
        try:
            return operation(), attempt + 1
        except Exception as error:  # noqa: BLE001 - classified immediately below
            if not is_retryable(error, policy.retryable_codes):
                raise
            last_error = error
            if attempt == policy.attempts - 1:
                break
            delay = policy.backoff(attempt, rng)
            waited += delay
            if on_retry is not None:
                on_retry(attempt + 1, error, delay)
            clock.sleep(delay)

    assert last_error is not None  # only reachable via the retryable branch
    raise RetryExhausted(policy.attempts, last_error, waited)

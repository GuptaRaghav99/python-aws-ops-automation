"""boto3 session and client construction — the only place boto3 is imported.

Two things worth calling out:

* **Adaptive retry mode, ``max_attempts=2``.** botocore already retries; layering
  our own retry on top of its default 3 attempts silently turns 4 tries into 12
  and blows the Lambda timeout. Ours is the outer loop with the jitter and the
  circuit breaker, so botocore's is deliberately shallow.
* **Clients are cached per (service, region).** Client construction parses
  service JSON and costs tens of milliseconds — on a Lambda cold path that is
  real money, and there is no reason to pay it twice.
"""

from __future__ import annotations

import functools
import os
from typing import Any

DEFAULT_REGION = os.environ.get("AWS_REGION", "us-east-1")


def _require_boto3() -> Any:
    try:
        import boto3  # noqa: PLC0415 - deliberately lazy
    except ImportError as error:  # pragma: no cover - depends on install extras
        raise RuntimeError(
            "boto3 is required for AWS adapters. Install it with:\n"
            "    pip install -e '.[aws]'\n"
            "The engine itself needs no dependencies — run with --local to use "
            "the in-memory adapters."
        ) from error
    return boto3


@functools.lru_cache(maxsize=None)
def client(service: str, region: str | None = None) -> Any:
    """Cached boto3 client with retry settings tuned for this engine."""
    boto3 = _require_boto3()
    from botocore.config import Config  # noqa: PLC0415 - lazy with boto3

    return boto3.client(
        service,
        region_name=region or DEFAULT_REGION,
        config=Config(
            retries={"max_attempts": 2, "mode": "adaptive"},
            connect_timeout=5,
            read_timeout=15,
            user_agent_extra="awsops-remediation/1.0",
        ),
    )


@functools.lru_cache(maxsize=None)
def resource(service: str, region: str | None = None) -> Any:
    boto3 = _require_boto3()
    return boto3.resource(service, region_name=region or DEFAULT_REGION)

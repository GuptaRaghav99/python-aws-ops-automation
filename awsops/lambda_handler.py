"""AWS Lambda entry point.

Handles both invocation shapes a remediation function actually receives:

* an **EventBridge alarm state-change event** (fast path — one alarm, arrives
  seconds after the transition), and
* a **scheduled sweep** (safety net — catches alarms missed because the
  function was throttled, erroring, or deployed mid-transition).

Module-level construction is deliberate: playbooks are parsed and clients built
once per execution environment rather than once per invocation, which is the
whole point of Lambda's warm container.
"""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timedelta, timezone
from typing import Any

from .clock import SystemClock
from .engine import EngineConfig, RemediationEngine, summarise
from .models import Severity, Signal
from .playbook import load_playbooks

log = logging.getLogger()
log.setLevel(os.environ.get("LOG_LEVEL", "INFO"))

PLAYBOOK_PATH = os.environ.get("PLAYBOOK_PATH", "playbooks/production.toml")
STATE_TABLE = os.environ.get("STATE_TABLE", "")
TOPIC_ARN = os.environ.get("TOPIC_ARN", "")
ALARM_PREFIX = os.environ.get("ALARM_PREFIX", "")
DRY_RUN = os.environ.get("DRY_RUN", "true").lower() != "false"
SWEEP_MINUTES = int(os.environ.get("SWEEP_MINUTES", "15"))

_engine: RemediationEngine | None = None
_source: Any = None


def _bootstrap() -> tuple[RemediationEngine, Any]:
    """Builds the engine once per execution environment."""
    global _engine, _source
    if _engine is not None and _source is not None:
        return _engine, _source

    from .aws.cloudwatch import CloudWatchAlarmSource
    from .aws.dynamodb import DynamoStateStore
    from .aws.remediation import AwsRemediationTarget
    from .aws.sns import SnsNotifier

    if not STATE_TABLE:
        raise RuntimeError("STATE_TABLE environment variable is required")

    _source = CloudWatchAlarmSource(alarm_prefix=ALARM_PREFIX)
    _engine = RemediationEngine(
        playbooks=load_playbooks(PLAYBOOK_PATH),
        target=AwsRemediationTarget(),
        store=DynamoStateStore(STATE_TABLE),
        notifier=SnsNotifier(TOPIC_ARN),
        clock=SystemClock(),
        config=EngineConfig(dry_run=DRY_RUN),
    )
    return _engine, _source


def handler(event: dict[str, Any], context: Any = None) -> dict[str, Any]:
    engine, source = _bootstrap()

    signal = _signal_from_alarm_event(event)
    if signal is not None:
        signals = [signal]
        mode = "alarm"
    else:
        since = datetime.now(timezone.utc) - timedelta(minutes=SWEEP_MINUTES)
        signals = list(source.poll(since))
        mode = "sweep"

    records = engine.handle(signals)
    summary = summarise(records)

    # One structured line per invocation: CloudWatch Logs Insights can chart
    # suppression and failure rates straight off this without a metric filter
    # per outcome.
    log.info(
        json.dumps(
            {
                "mode": mode,
                "dry_run": DRY_RUN,
                "signals": len(signals),
                "decisions": len(records),
                **summary,
            }
        )
    )
    return {
        "mode": mode,
        "dryRun": DRY_RUN,
        "signals": len(signals),
        "summary": summary,
        "records": [r.to_dict() for r in records],
    }


def _signal_from_alarm_event(event: dict[str, Any]) -> Signal | None:
    """Converts an EventBridge ``CloudWatch Alarm State Change`` event.

    Returns ``None`` for anything else — including alarms transitioning *out*
    of ALARM, which must not trigger remediation.
    """
    if event.get("detail-type") != "CloudWatch Alarm State Change":
        return None
    detail = event.get("detail", {})
    if detail.get("state", {}).get("value") != "ALARM":
        return None

    configuration = detail.get("configuration", {})
    metrics = configuration.get("metrics") or [{}]
    metric_stat = metrics[0].get("metricStat", {}).get("metric", {})
    dimensions = {k: str(v) for k, v in (metric_stat.get("dimensions") or {}).items()}

    target = (
        dimensions.get("ServiceName")
        or dimensions.get("AutoScalingGroupName")
        or dimensions.get("InstanceId")
        or detail.get("alarmName", "unknown")
    )
    at = detail.get("state", {}).get("timestamp")
    return Signal(
        metric=metric_stat.get("name", detail.get("alarmName", "unknown")),
        service=dimensions.get("Service", target),
        target=target,
        value=float(_reason_value(detail) or 0.0),
        threshold=0.0,
        severity=_severity_from_alarm_name(detail.get("alarmName", "")),
        at=_parse(at),
        dimensions=dimensions,
    )


def _reason_value(detail: dict[str, Any]) -> float | None:
    raw = detail.get("state", {}).get("reasonData")
    if not raw:
        return None
    try:
        points = json.loads(raw).get("recentDatapoints") or []
        return float(points[-1]) if points else None
    except (TypeError, ValueError):
        return None


def _severity_from_alarm_name(name: str) -> Severity:
    from .aws.cloudwatch import _severity_of

    return _severity_of(name)


def _parse(value: str | None) -> datetime:
    if not value:
        return datetime.now(timezone.utc)
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return datetime.now(timezone.utc)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)

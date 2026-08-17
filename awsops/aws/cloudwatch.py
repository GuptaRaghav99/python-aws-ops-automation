"""CloudWatch as a signal source.

Reads alarms rather than raw metrics on purpose: alarm state already encodes the
evaluation periods, datapoints-to-alarm and treat-missing-data policy that the
team agreed on. Re-deriving "is this bad?" from raw datapoints means maintaining
a second, subtly different opinion about the same thing.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Sequence

from ..models import Severity, Signal
from .clients import client

#: Alarm-name suffix to severity. Teams already encode urgency in alarm naming
#: conventions; this reads that convention rather than inventing a new one.
_SEVERITY_SUFFIXES = {
    "-p1": Severity.CRITICAL,
    "-p2": Severity.HIGH,
    "-p3": Severity.MEDIUM,
    "-p4": Severity.LOW,
    "-critical": Severity.CRITICAL,
    "-high": Severity.HIGH,
    "-medium": Severity.MEDIUM,
    "-low": Severity.LOW,
}


class CloudWatchAlarmSource:
    """Polls alarms currently in ALARM state and converts them to signals."""

    def __init__(self, *, alarm_prefix: str = "", region: str | None = None) -> None:
        self._alarm_prefix = alarm_prefix
        self._region = region

    def poll(self, since: datetime) -> Sequence[Signal]:
        cloudwatch = client("cloudwatch", self._region)
        paginator = cloudwatch.get_paginator("describe_alarms")

        kwargs: dict[str, Any] = {"StateValue": "ALARM", "AlarmTypes": ["MetricAlarm"]}
        if self._alarm_prefix:
            kwargs["AlarmNamePrefix"] = self._alarm_prefix

        signals: list[Signal] = []
        for page in paginator.paginate(**kwargs):
            for alarm in page.get("MetricAlarms", []):
                signal = self._to_signal(alarm)
                if signal is not None and signal.at >= since:
                    signals.append(signal)
        return signals

    def _to_signal(self, alarm: dict[str, Any]) -> Signal | None:
        name = alarm.get("AlarmName", "")
        dimensions = {d["Name"]: d["Value"] for d in alarm.get("Dimensions", [])}

        target = (
            dimensions.get("ServiceName")
            or dimensions.get("AutoScalingGroupName")
            or dimensions.get("InstanceId")
            or dimensions.get("QueueName")
            or name
        )
        service = dimensions.get("Service") or dimensions.get("ServiceName") or target

        # The alarm reason string carries the observed value; parsing it is
        # unreliable, so fall back to the threshold. A signal without a usable
        # value is still actionable — the alarm itself is the evidence.
        value = _observed_value(alarm)
        threshold = float(alarm.get("Threshold", 0.0))

        updated = alarm.get("StateUpdatedTimestamp")
        at = updated if isinstance(updated, datetime) else datetime.now(timezone.utc)
        if at.tzinfo is None:
            at = at.replace(tzinfo=timezone.utc)

        return Signal(
            metric=alarm.get("MetricName", name),
            service=service,
            target=target,
            value=value if value is not None else threshold,
            threshold=threshold,
            severity=_severity_of(name),
            at=at,
            dimensions=dimensions,
        )


def _severity_of(alarm_name: str) -> Severity:
    lowered = alarm_name.lower()
    for suffix, severity in _SEVERITY_SUFFIXES.items():
        if lowered.endswith(suffix):
            return severity
    return Severity.MEDIUM


def _observed_value(alarm: dict[str, Any]) -> float | None:
    """Pulls the datapoint out of the alarm's state reason JSON when present."""
    import json  # noqa: PLC0415 - only needed on this path

    raw = alarm.get("StateReasonData")
    if not raw:
        return None
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return None
    datapoints = data.get("recentDatapoints") or []
    return float(datapoints[-1]) if datapoints else None

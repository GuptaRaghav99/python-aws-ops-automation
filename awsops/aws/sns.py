"""SNS notifier.

Message attributes carry outcome, severity and playbook so subscribers can
filter server-side. Without them every subscriber receives every notification
and the "critical only" pager topic becomes a firehose people mute.
"""

from __future__ import annotations

import json

from ..models import Outcome, Record
from .clients import client

_EMOJI = {
    Outcome.EXECUTED: "✅",
    Outcome.DRY_RUN: "🔍",
    Outcome.SUPPRESSED: "🚫",
    Outcome.FAILED: "🔥",
}


class SnsNotifier:
    def __init__(self, topic_arn: str, region: str | None = None) -> None:
        self.topic_arn = topic_arn
        self._region = region

    def notify(self, record: Record) -> None:
        signal = record.decision.signal
        client("sns", self._region).publish(
            TopicArn=self.topic_arn,
            Subject=self._subject(record),
            Message=self._body(record),
            MessageAttributes={
                "outcome": {"DataType": "String", "StringValue": record.outcome.value},
                "severity": {"DataType": "String", "StringValue": signal.severity.name},
                "playbook": {"DataType": "String", "StringValue": record.decision.playbook},
                "service": {"DataType": "String", "StringValue": signal.service},
            },
        )

    @staticmethod
    def _subject(record: Record) -> str:
        signal = record.decision.signal
        # SNS rejects subjects over 100 characters, so truncate rather than fail
        # to notify — a clipped subject beats a silent remediation.
        subject = (
            f"{_EMOJI[record.outcome]} [{signal.severity.name}] "
            f"{record.decision.playbook} on {signal.target}"
        )
        return subject[:100]

    @staticmethod
    def _body(record: Record) -> str:
        signal = record.decision.signal
        lines = [
            f"Outcome:   {record.outcome.value}",
            f"Reason:    {record.reason}",
            f"Playbook:  {record.decision.playbook}",
            f"Action:    {record.decision.action.describe()}",
            f"Service:   {signal.service}",
            f"Target:    {signal.target}",
            f"Metric:    {signal.metric} = {signal.value} (threshold {signal.threshold})",
            f"Attempts:  {record.attempts}",
            f"At:        {record.at.isoformat()}",
        ]
        if record.detail:
            lines.append(f"Detail:    {record.detail}")
        lines.append("")
        lines.append(json.dumps(record.to_dict(), indent=2, sort_keys=True))
        return "\n".join(lines)

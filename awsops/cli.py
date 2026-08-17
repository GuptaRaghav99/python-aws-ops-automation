"""Command-line entry point.

    python -m awsops --playbooks playbooks/production.toml --signals signals.json
    python -m awsops --playbooks playbooks/production.toml --apply

``--local`` (implied by ``--signals``) wires the in-memory adapters, so the full
decision path — matching, guards, retries, circuit breaker, audit — can be
exercised on a laptop with no AWS account and no boto3 installed.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Sequence

from .clock import SystemClock
from .engine import EngineConfig, RemediationEngine, summarise
from .memory import InMemoryStateStore, RecordingNotifier, ScriptedTarget, StaticMetricSource
from .models import Outcome, Record, Severity, Signal
from .playbook import PlaybookError, load_playbooks

EXIT_OK = 0
EXIT_FAILURES = 1
EXIT_USAGE = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="awsops",
        description="Guard-railed auto-remediation for AWS workloads.",
    )
    parser.add_argument("--playbooks", required=True, help="path to a playbook TOML file")
    parser.add_argument("--signals", help="JSON file of signals; implies --local")
    parser.add_argument(
        "--apply",
        action="store_true",
        help="actually perform remediations (default is a dry run)",
    )
    parser.add_argument("--region", help="AWS region (defaults to AWS_REGION)")
    parser.add_argument("--table", help="DynamoDB state table (AWS mode)")
    parser.add_argument("--topic", help="SNS topic ARN for notifications (AWS mode)")
    parser.add_argument("--alarm-prefix", default="", help="only poll alarms with this prefix")
    parser.add_argument(
        "--since-minutes", type=int, default=15, help="how far back to look for signals"
    )
    parser.add_argument("--json", action="store_true", help="emit records as JSON")
    parser.add_argument("--verbose", "-v", action="store_true")
    return parser


def load_signals(path: str | Path) -> list[Signal]:
    """Reads signals from JSON — the shape CloudWatch adapters produce."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    signals = []
    for index, entry in enumerate(raw):
        try:
            signals.append(
                Signal(
                    metric=entry["metric"],
                    service=entry["service"],
                    target=entry["target"],
                    value=float(entry["value"]),
                    threshold=float(entry.get("threshold", 0.0)),
                    severity=Severity.parse(entry.get("severity", "medium")),
                    at=_parse_time(entry.get("at")),
                    dimensions={k: str(v) for k, v in entry.get("dimensions", {}).items()},
                )
            )
        except (KeyError, ValueError) as error:
            raise SystemExit(f"{path}: signal[{index}]: {error}")
    return signals


def _parse_time(value: str | None) -> datetime:
    if not value:
        return datetime.now(timezone.utc)
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(levelname)-8s %(name)s %(message)s",
    )

    try:
        playbooks = load_playbooks(args.playbooks)
    except PlaybookError as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_USAGE

    clock = SystemClock()
    since = clock.now() - timedelta(minutes=args.since_minutes)
    local = bool(args.signals)

    if local:
        # A signals file is explicit input, not a poll of live state, so the
        # lookback window does not apply to it.
        since = datetime.fromtimestamp(0, timezone.utc)
        source = StaticMetricSource(load_signals(args.signals))
        target = ScriptedTarget()
        store = InMemoryStateStore(clock)
        notifier = RecordingNotifier()
    else:
        # Imported here so the local path never touches boto3.
        from .aws.cloudwatch import CloudWatchAlarmSource
        from .aws.dynamodb import DynamoStateStore
        from .aws.remediation import AwsRemediationTarget
        from .aws.sns import SnsNotifier

        if not args.table:
            print("error: --table is required in AWS mode", file=sys.stderr)
            return EXIT_USAGE
        source = CloudWatchAlarmSource(alarm_prefix=args.alarm_prefix, region=args.region)
        target = AwsRemediationTarget(region=args.region)
        store = DynamoStateStore(args.table, region=args.region)
        notifier = SnsNotifier(args.topic, region=args.region) if args.topic else RecordingNotifier()

    engine = RemediationEngine(
        playbooks=playbooks,
        target=target,
        store=store,
        notifier=notifier,
        clock=clock,
        config=EngineConfig(dry_run=not args.apply),
    )

    signals = list(source.poll(since))
    records = engine.handle(signals)
    _render(records, signals, playbooks_count=len(playbooks), as_json=args.json)

    failed = sum(1 for r in records if r.outcome is Outcome.FAILED)
    return EXIT_FAILURES if failed else EXIT_OK


def _render(
    records: Sequence[Record], signals: Sequence[Signal], *, playbooks_count: int, as_json: bool
) -> None:
    if as_json:
        print(json.dumps([r.to_dict() for r in records], indent=2))
        return

    print(f"\nsignals: {len(signals)}   playbooks: {playbooks_count}   decisions: {len(records)}")
    print("-" * 100)
    for record in records:
        signal = record.decision.signal
        print(
            f"{record.outcome.value.upper():<10} "
            f"{record.decision.playbook:<32} "
            f"{signal.target:<24} {record.reason}"
        )
        if record.detail:
            print(f"{'':<10} └─ {record.detail}")
    print("-" * 100)
    tally = summarise(records)
    print("  ".join(f"{name}={count}" for name, count in tally.items()))


if __name__ == "__main__":
    raise SystemExit(main())

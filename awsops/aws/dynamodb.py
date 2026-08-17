"""DynamoDB state store.

The single most important line in this file is the ``ConditionExpression`` in
:meth:`claim`. Two Lambda invocations can process the same alarm concurrently —
scheduled poll and EventBridge alarm transition, or simply a retried invocation.
A read-then-write "have we handled this?" check has a window between the read
and the write in which both invocations decide they are the first, and the
service gets restarted twice. A conditional write closes that window in the
database, which is the only place it can be closed.

Table design::

    pk (S)                       sk (S)          attributes
    CLAIM#<dedupe_key>           CLAIM           expires_at (N, TTL)
    TARGET#<target>              LAST_ACTION     at (S)
    PLAYBOOK#<playbook>          ACTION#<iso>    at (S), expires_at (N, TTL)
    AUDIT#<yyyy-mm-dd>           <iso>#<uuid>    full record JSON

Single table, one partition per concern, DynamoDB TTL doing the housekeeping so
nothing needs a cleanup job.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Any

from ..models import Record
from .clients import client

_AUDIT_RETENTION_DAYS = 90


class DynamoStateStore:
    def __init__(self, table_name: str, region: str | None = None) -> None:
        self.table_name = table_name
        self._region = region

    @property
    def _ddb(self) -> Any:
        return client("dynamodb", self._region)

    def claim(self, dedupe_key: str, ttl_seconds: int) -> bool:
        """Atomically claim ``dedupe_key`` for ``ttl_seconds``.

        Succeeds when the item does not exist *or* its ``expires_at`` is in the
        past — the second clause matters because DynamoDB TTL deletion is
        eventual (up to 48h), so an expired claim must be treated as free
        rather than waiting for the reaper.
        """
        now = int(datetime.now(timezone.utc).timestamp())
        try:
            self._ddb.put_item(
                TableName=self.table_name,
                Item={
                    "pk": {"S": f"CLAIM#{dedupe_key}"},
                    "sk": {"S": "CLAIM"},
                    "expires_at": {"N": str(now + ttl_seconds)},
                },
                ConditionExpression="attribute_not_exists(pk) OR expires_at < :now",
                ExpressionAttributeValues={":now": {"N": str(now)}},
            )
            return True
        except self._ddb.exceptions.ConditionalCheckFailedException:
            return False

    def last_action_at(self, target: str) -> datetime | None:
        response = self._ddb.get_item(
            TableName=self.table_name,
            Key={"pk": {"S": f"TARGET#{target}"}, "sk": {"S": "LAST_ACTION"}},
            # Strongly consistent: a cooldown check that reads a stale replica
            # is a cooldown that does not exist.
            ConsistentRead=True,
        )
        item = response.get("Item")
        if not item:
            return None
        return datetime.fromisoformat(item["at"]["S"])

    def record_action(self, target: str, at: datetime) -> None:
        self._ddb.put_item(
            TableName=self.table_name,
            Item={
                "pk": {"S": f"TARGET#{target}"},
                "sk": {"S": "LAST_ACTION"},
                "at": {"S": at.isoformat()},
            },
        )

    def record_playbook_action(self, playbook: str, at: datetime) -> None:
        expires = int((at + timedelta(days=2)).timestamp())
        self._ddb.put_item(
            TableName=self.table_name,
            Item={
                "pk": {"S": f"PLAYBOOK#{playbook}"},
                "sk": {"S": f"ACTION#{at.isoformat()}"},
                "at": {"S": at.isoformat()},
                "expires_at": {"N": str(expires)},
            },
        )

    def actions_since(self, playbook: str, since: datetime) -> int:
        """Counts recent actions with a bounded, key-only query.

        The sort key is ``ACTION#<iso timestamp>``, so lexicographic ordering is
        chronological ordering and the range condition is served by the index —
        no scan, and the read cost does not grow with history.
        """
        response = self._ddb.query(
            TableName=self.table_name,
            KeyConditionExpression="pk = :pk AND sk >= :since",
            ExpressionAttributeValues={
                ":pk": {"S": f"PLAYBOOK#{playbook}"},
                ":since": {"S": f"ACTION#{since.isoformat()}"},
            },
            Select="COUNT",
            ConsistentRead=True,
        )
        return int(response.get("Count", 0))

    def append_audit(self, record: Record) -> None:
        payload = record.to_dict()
        expires = int(
            (record.at + timedelta(days=_AUDIT_RETENTION_DAYS)).timestamp()
        )
        self._ddb.put_item(
            TableName=self.table_name,
            Item={
                "pk": {"S": f"AUDIT#{record.at.date().isoformat()}"},
                "sk": {"S": f"{record.at.isoformat()}#{uuid.uuid4().hex[:8]}"},
                "outcome": {"S": record.outcome.value},
                "playbook": {"S": record.decision.playbook},
                "target": {"S": record.decision.signal.target},
                "payload": {"S": json.dumps(payload, default=_json_default)},
                "expires_at": {"N": str(expires)},
            },
        )


def _json_default(value: Any) -> Any:
    if isinstance(value, Decimal):
        return float(value)
    if isinstance(value, datetime):
        return value.isoformat()
    raise TypeError(f"cannot serialise {type(value).__name__}")

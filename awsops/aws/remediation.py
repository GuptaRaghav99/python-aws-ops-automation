"""The adapters that actually change something in AWS.

Every method here is one reviewed operation with explicit bounds. In particular
``scale_out`` refuses to exceed the ASG's own ``MaxSize`` rather than letting a
runaway alarm scale a group into a cost incident, and ``drain_instance`` uses
``ShouldDecrementDesiredCapacity=False`` so the group replaces the instance
instead of quietly shrinking.
"""

from __future__ import annotations

from typing import Any

from ..models import Action, ActionKind, Signal
from .clients import client


class AwsRemediationTarget:
    """Dispatches an :class:`Action` to the right AWS API."""

    def __init__(self, region: str | None = None) -> None:
        self._region = region

    def execute(self, action: Action, signal: Signal) -> str:
        handlers = {
            ActionKind.RESTART_SERVICE: self._restart_service,
            ActionKind.SCALE_OUT: self._scale_out,
            ActionKind.DRAIN_INSTANCE: self._drain_instance,
            ActionKind.PURGE_QUEUE: self._purge_queue,
            ActionKind.ROTATE_CREDENTIALS: self._rotate_credentials,
            ActionKind.NOTIFY_ONLY: lambda a, s: "notify-only",
        }
        handler = handlers.get(action.kind)
        if handler is None:  # pragma: no cover - ActionKind is a closed enum
            raise ValueError(f"no adapter for action kind {action.kind}")
        return handler(action, signal)

    def fleet_size(self, signal: Signal) -> int:
        """Best-effort fleet size for the blast-radius guard.

        Returns ``0`` when it cannot be determined — the guard treats that as
        unconstrained and records the fact, rather than failing closed while an
        incident is in progress.
        """
        asg_name = signal.dimensions.get("AutoScalingGroupName")
        if asg_name:
            groups = client("autoscaling", self._region).describe_auto_scaling_groups(
                AutoScalingGroupNames=[asg_name]
            )["AutoScalingGroups"]
            return len(groups[0]["Instances"]) if groups else 0

        cluster = signal.dimensions.get("ClusterName")
        service = signal.dimensions.get("ServiceName")
        if cluster and service:
            services = client("ecs", self._region).describe_services(
                cluster=cluster, services=[service]
            )["services"]
            return int(services[0]["desiredCount"]) if services else 0
        return 0

    # -- individual actions --------------------------------------------------

    def _restart_service(self, action: Action, signal: Signal) -> str:
        cluster = _required(action, "cluster")
        service = action.params.get("service", signal.target)
        client("ecs", self._region).update_service(
            cluster=cluster, service=service, forceNewDeployment=True
        )
        return f"forced new deployment of ecs://{cluster}/{service}"

    def _scale_out(self, action: Action, signal: Signal) -> str:
        asg_name = action.params.get("asg", signal.target)
        by = int(action.params.get("by", 1))
        autoscaling = client("autoscaling", self._region)

        groups = autoscaling.describe_auto_scaling_groups(
            AutoScalingGroupNames=[asg_name]
        )["AutoScalingGroups"]
        if not groups:
            raise ValueError(f"auto scaling group {asg_name!r} not found")
        group = groups[0]

        current = int(group["DesiredCapacity"])
        # Honour the group's own ceiling, and the playbook's if it set a lower one.
        ceiling = min(int(group["MaxSize"]), int(action.params.get("max_capacity", 10**9)))
        desired = min(current + by, ceiling)
        if desired == current:
            return f"{asg_name} already at ceiling {ceiling}, no change"

        autoscaling.set_desired_capacity(
            AutoScalingGroupName=asg_name, DesiredCapacity=desired, HonorCooldown=True
        )
        return f"scaled {asg_name} {current} -> {desired} (ceiling {ceiling})"

    def _drain_instance(self, action: Action, signal: Signal) -> str:
        instance_id = action.params.get("instance_id", signal.target)
        asg_name = action.params.get("asg") or signal.dimensions.get("AutoScalingGroupName")
        if not asg_name:
            raise ValueError("drain_instance needs an 'asg' parameter or dimension")

        client("autoscaling", self._region).detach_instances(
            InstanceIds=[instance_id],
            AutoScalingGroupName=asg_name,
            # False: let the group launch a replacement. Decrementing would
            # shrink capacity during an incident, which is the opposite of help.
            ShouldDecrementDesiredCapacity=False,
        )
        return f"detached {instance_id} from {asg_name} for replacement"

    def _purge_queue(self, action: Action, signal: Signal) -> str:
        queue_url = _required(action, "queue_url")
        client("sqs", self._region).purge_queue(QueueUrl=queue_url)
        return f"purged {queue_url}"

    def _rotate_credentials(self, action: Action, signal: Signal) -> str:
        secret_id = _required(action, "secret_id")
        response = client("secretsmanager", self._region).rotate_secret(SecretId=secret_id)
        return f"rotation started for {secret_id} (version {response.get('VersionId', '?')})"


def _required(action: Action, key: str) -> Any:
    value = action.params.get(key)
    if value in (None, ""):
        raise ValueError(f"action {action.kind.value!r} requires param {key!r}")
    return value

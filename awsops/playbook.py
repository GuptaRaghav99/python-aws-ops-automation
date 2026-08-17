"""Playbook definitions: what to watch for, what to do, and what limits apply.

TOML via the standard library's ``tomllib`` — no dependency, and unlike YAML
there is no significant indentation to get wrong at 03:00. Validation is strict
and errors name the offending playbook: a config mistake here means automation
either does nothing or does the wrong thing to production, so silently accepting
an unknown key is not an option.
"""

from __future__ import annotations

import operator
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from .models import Action, ActionKind, Severity, Signal

_COMPARISONS: Mapping[str, Callable[[float, float], bool]] = {
    ">": operator.gt,
    ">=": operator.ge,
    "<": operator.lt,
    "<=": operator.le,
}

_MATCH_KEYS = {"metric", "service", "comparison", "threshold", "min_severity"}
_ACTION_KEYS = {"kind", "params"}
_GUARD_KEYS = {
    "cooldown_seconds",
    "max_actions_per_hour",
    "max_fleet_fraction",
    "requires_approval",
    "dedupe_ttl_seconds",
}


class PlaybookError(ValueError):
    """Configuration is wrong. Always names the playbook and the field."""


@dataclass(frozen=True, slots=True)
class Guards:
    """Per-playbook safety limits.

    Defaults are deliberately conservative: a playbook that specifies no guards
    still gets a 15-minute cooldown, a cap of three actions an hour, and a
    third-of-the-fleet blast radius.
    """

    cooldown_seconds: int = 900
    max_actions_per_hour: int = 3
    max_fleet_fraction: float = 0.34
    requires_approval: bool = False
    dedupe_ttl_seconds: int = 900

    def __post_init__(self) -> None:
        if self.cooldown_seconds < 0:
            raise PlaybookError("cooldown_seconds must be >= 0")
        if self.max_actions_per_hour < 1:
            raise PlaybookError("max_actions_per_hour must be >= 1")
        if not 0 < self.max_fleet_fraction <= 1:
            raise PlaybookError("max_fleet_fraction must be in (0, 1]")
        if self.dedupe_ttl_seconds < 1:
            raise PlaybookError("dedupe_ttl_seconds must be >= 1")


@dataclass(frozen=True, slots=True)
class Playbook:
    name: str
    description: str
    metric: str
    service: str
    comparison: str
    threshold: float
    min_severity: Severity
    action: Action
    guards: Guards = field(default_factory=Guards)

    def matches(self, signal: Signal) -> bool:
        """Whether this playbook applies to ``signal``.

        Service matching is exact rather than a regex: a typo'd pattern that
        matches everything would let one playbook restart the entire estate.
        ``"*"`` is the explicit way to say "any service".
        """
        if self.metric != signal.metric:
            return False
        if self.service not in ("*", signal.service):
            return False
        if signal.severity < self.min_severity:
            return False
        return _COMPARISONS[self.comparison](signal.value, self.threshold)

    def dedupe_key(self, signal: Signal) -> str:
        """Identity of "this remediation, for this target, for this episode".

        Deliberately excludes the timestamp and the metric value: the same alarm
        re-firing 30 seconds later with a slightly different value is the same
        episode, and must not trigger a second restart.
        """
        return f"{self.name}#{signal.service}#{signal.target}"


def load_playbooks(path: str | Path) -> list[Playbook]:
    path = Path(path)
    try:
        with path.open("rb") as handle:
            document = tomllib.load(handle)
    except tomllib.TOMLDecodeError as error:
        raise PlaybookError(f"{path}: invalid TOML: {error}") from error
    except FileNotFoundError:
        raise PlaybookError(f"{path}: no such playbook file") from None

    raw = document.get("playbook")
    if not raw:
        raise PlaybookError(f"{path}: no [[playbook]] entries defined")

    playbooks = [_build(entry, path) for entry in raw]

    duplicates = _duplicates(p.name for p in playbooks)
    if duplicates:
        raise PlaybookError(f"{path}: duplicate playbook name(s): {', '.join(duplicates)}")
    return playbooks


def _build(entry: Mapping[str, Any], path: Path) -> Playbook:
    name = entry.get("name")
    if not name:
        raise PlaybookError(f"{path}: every [[playbook]] needs a name")

    match = _section(entry, "match", name, path, _MATCH_KEYS)
    action_config = _section(entry, "action", name, path, _ACTION_KEYS)
    guard_config = _section(entry, "guards", name, path, _GUARD_KEYS, required=False)

    comparison = str(match.get("comparison", ">="))
    if comparison not in _COMPARISONS:
        raise PlaybookError(
            f"{path}: playbook {name!r}: comparison must be one of "
            f"{', '.join(_COMPARISONS)}, got {comparison!r}"
        )

    try:
        threshold = float(match["threshold"])
    except KeyError:
        raise PlaybookError(f"{path}: playbook {name!r}: match.threshold is required") from None
    except (TypeError, ValueError):
        raise PlaybookError(
            f"{path}: playbook {name!r}: match.threshold must be a number"
        ) from None

    try:
        kind = ActionKind.parse(str(action_config["kind"]))
        severity = Severity.parse(str(match.get("min_severity", "medium")))
    except KeyError:
        raise PlaybookError(f"{path}: playbook {name!r}: action.kind is required") from None
    except ValueError as error:
        raise PlaybookError(f"{path}: playbook {name!r}: {error}") from None

    params = action_config.get("params", {})
    if not isinstance(params, Mapping):
        raise PlaybookError(f"{path}: playbook {name!r}: action.params must be a table")

    try:
        guards = Guards(**guard_config)
    except PlaybookError as error:
        raise PlaybookError(f"{path}: playbook {name!r}: {error}") from None
    except TypeError as error:
        raise PlaybookError(f"{path}: playbook {name!r}: bad guards: {error}") from None

    return Playbook(
        name=str(name),
        description=str(entry.get("description", "")),
        metric=str(match.get("metric", "")),
        service=str(match.get("service", "*")),
        comparison=comparison,
        threshold=threshold,
        min_severity=severity,
        action=Action(kind=kind, params=dict(params)),
        guards=guards,
    )


def _section(
    entry: Mapping[str, Any],
    key: str,
    name: str,
    path: Path,
    allowed: set[str],
    *,
    required: bool = True,
) -> dict[str, Any]:
    section = entry.get(key, {})
    if not section and required:
        raise PlaybookError(f"{path}: playbook {name!r}: [{key}] section is required")
    if not isinstance(section, Mapping):
        raise PlaybookError(f"{path}: playbook {name!r}: [{key}] must be a table")

    # Unknown keys are an error, not a warning. A typo'd `cooldown_second`
    # silently reverts to the default and the operator never finds out.
    unknown = set(section) - allowed
    if unknown:
        raise PlaybookError(
            f"{path}: playbook {name!r}: unknown key(s) in [{key}]: "
            f"{', '.join(sorted(unknown))}"
        )
    return dict(section)


def _duplicates(names: "Sequence[str] | Any") -> list[str]:
    seen: set[str] = set()
    duplicates: set[str] = set()
    for name in names:
        if name in seen:
            duplicates.add(name)
        seen.add(name)
    return sorted(duplicates)

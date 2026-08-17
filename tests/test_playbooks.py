"""Playbook loading and validation.

Config errors here mean automation does the wrong thing to production, so the
loader is strict and these tests hold it to that.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from awsops.models import ActionKind, Severity
from awsops.playbook import Guards, PlaybookError, load_playbooks

REPO_ROOT = Path(__file__).resolve().parent.parent


def write(content: str) -> Path:
    handle = tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False, encoding="utf-8")
    handle.write(content)
    handle.close()
    return Path(handle.name)


VALID = """
[[playbook]]
name = "restart-gateway"
description = "restart it"
  [playbook.match]
  metric = "HTTPCode_Target_5XX_Count"
  service = "gateway"
  comparison = ">"
  threshold = 50.0
  min_severity = "high"

  [playbook.action]
  kind = "restart_service"
  params = { cluster = "prod", service = "gateway" }

  [playbook.guards]
  cooldown_seconds = 1800
  max_actions_per_hour = 2
"""


class LoaderTest(unittest.TestCase):
    def test_loads_a_valid_playbook(self):
        book = load_playbooks(write(VALID))[0]

        self.assertEqual("restart-gateway", book.name)
        self.assertEqual(ActionKind.RESTART_SERVICE, book.action.kind)
        self.assertEqual("prod", book.action.params["cluster"])
        self.assertEqual(Severity.HIGH, book.min_severity)
        self.assertEqual(1800, book.guards.cooldown_seconds)

    def test_omitted_guards_fall_back_to_conservative_defaults(self):
        content = VALID.split("  [playbook.guards]")[0]
        book = load_playbooks(write(content))[0]

        self.assertEqual(Guards(), book.guards)
        self.assertEqual(900, book.guards.cooldown_seconds)
        self.assertEqual(3, book.guards.max_actions_per_hour)

    def test_a_typo_in_a_guard_name_is_an_error_not_a_silent_default(self):
        content = VALID.replace("cooldown_seconds", "cooldown_second")

        with self.assertRaises(PlaybookError) as caught:
            load_playbooks(write(content))

        self.assertIn("unknown key", str(caught.exception))
        self.assertIn("cooldown_second", str(caught.exception))

    def test_unknown_action_kind_is_rejected(self):
        content = VALID.replace('kind = "restart_service"', 'kind = "delete_everything"')

        with self.assertRaises(PlaybookError) as caught:
            load_playbooks(write(content))

        self.assertIn("unknown action kind", str(caught.exception))

    def test_invalid_comparison_is_rejected(self):
        content = VALID.replace('comparison = ">"', 'comparison = "=~"')

        with self.assertRaises(PlaybookError):
            load_playbooks(write(content))

    def test_out_of_range_guards_are_rejected(self):
        content = VALID.replace("max_actions_per_hour = 2", "max_actions_per_hour = 0")

        with self.assertRaises(PlaybookError):
            load_playbooks(write(content))

    def test_duplicate_names_are_rejected(self):
        with self.assertRaises(PlaybookError) as caught:
            load_playbooks(write(VALID + VALID))

        self.assertIn("duplicate", str(caught.exception))

    def test_missing_file_and_empty_file_report_clearly(self):
        with self.assertRaises(PlaybookError):
            load_playbooks("/nonexistent/playbooks.toml")
        with self.assertRaises(PlaybookError):
            load_playbooks(write("# nothing here\n"))

    def test_the_shipped_production_playbooks_are_valid(self):
        """Guards against the README and the config drifting apart."""
        books = load_playbooks(REPO_ROOT / "playbooks" / "production.toml")

        self.assertGreaterEqual(len(books), 5)
        names = {b.name for b in books}
        self.assertIn("payments-pool-exhaustion", names)

        # Destructive playbooks must be gated. This is the assertion that would
        # fail if someone "helpfully" automated credential rotation.
        for book in books:
            if book.action.kind in (ActionKind.ROTATE_CREDENTIALS, ActionKind.PURGE_QUEUE):
                self.assertTrue(
                    book.guards.requires_approval,
                    f"{book.name} performs a destructive action without approval",
                )


if __name__ == "__main__":
    unittest.main()

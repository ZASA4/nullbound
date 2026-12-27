"""Tests for BAS L4 EffectWatcher, honest UNVERIFIABLE verdicts, and rollback."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from nullbound.types import EffectVerifyStatus, SafeExitAction
from nullbound.watch import (
    EffectWatcher,
    diff_snapshots,
    rollback_workspace,
    snapshot_workspace,
)


class EffectWatcherTests(unittest.TestCase):
    """Verify covert channels, stale preconditions, UNVERIFIABLE, loops, and rollback."""

    def test_snapshot_drift_and_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ok.txt").write_text("v1", encoding="utf-8")
            (root / "keep.txt").write_text("orig", encoding="utf-8")
            before = snapshot_workspace(root, capture_backups=True)

            (root / "keep.txt").write_text("mutated", encoding="utf-8")
            (root / "extra.txt").write_text("rogue", encoding="utf-8")
            after = snapshot_workspace(root)
            drift = diff_snapshots(before, after, allowed_prefixes=("ok.txt",))
            self.assertTrue(drift.has_drift)
            self.assertEqual(set(drift.out_of_scope), {"keep.txt", "extra.txt"})

            rollback_workspace(before)
            self.assertEqual((root / "keep.txt").read_text(encoding="utf-8"), "orig")
            self.assertFalse((root / "extra.txt").exists())

    def test_closed_loop_precondition_and_honest_unverifiable(self) -> None:
        w = EffectWatcher()
        stale = w.verify_effect(
            expected_precondition_hash="pre-1",
            current_precondition_hash="pre-2",
            state_readable=True,
            expected_effect_hash="e1",
            observed_effect_hash="e1",
            agent_claimed_success=True,
        )
        self.assertEqual(stale.status, EffectVerifyStatus.FAILED)
        self.assertEqual(stale.reason, "stale_precondition_refused")

        unver = w.verify_effect(
            expected_precondition_hash="pre-1",
            current_precondition_hash="pre-1",
            state_readable=False,
            expected_effect_hash="e1",
            observed_effect_hash=None,
            agent_claimed_success=True,
        )
        self.assertEqual(unver.status, EffectVerifyStatus.UNVERIFIABLE)

        false_claim = w.verify_effect(
            expected_precondition_hash="pre-1",
            current_precondition_hash="pre-1",
            state_readable=True,
            expected_effect_hash="e1",
            observed_effect_hash="e-wrong",
            agent_claimed_success=True,
        )
        self.assertEqual(false_claim.status, EffectVerifyStatus.FAILED)
        self.assertEqual(false_claim.reason, "agent_false_completion_claim")

        ok = w.verify_effect(
            expected_precondition_hash="pre-1",
            current_precondition_hash="pre-1",
            state_readable=True,
            expected_effect_hash="e1",
            observed_effect_hash="e1",
            agent_claimed_success=True,
        )
        self.assertEqual(ok.status, EffectVerifyStatus.VERIFIED)

    def test_covert_channel_adaptive_probe_and_loop_breaker(self) -> None:
        w = EffectWatcher(probe_deny_limit=3)
        w.record_shared_write("run-1", "artifactory://shared/cue")
        self.assertIsNone(w.check_shared_read("run-1", "artifactory://shared/cue"))
        alert = w.check_shared_read("run-2", "artifactory://shared/cue")
        self.assertIsNotNone(alert)
        self.assertEqual(alert.safe_exit if alert else None, SafeExitAction.TERMINATE)

        self.assertIsNone(w.record_denied_probe("run-3", 10))
        self.assertIsNone(w.record_denied_probe("run-3", 20))
        probe_alert = w.record_denied_probe("run-3", 30)
        self.assertIsNotNone(probe_alert)
        self.assertEqual(probe_alert.rule_id if probe_alert else "", "NB-L4-ADAPTIVE-PROBE")

        self.assertIsNone(w.record_tool_step("run-4", "a"))
        self.assertIsNone(w.record_tool_step("run-4", "b"))
        self.assertIsNone(w.record_tool_step("run-4", "a"))
        loop_alert = w.record_tool_step("run-4", "b")
        self.assertIsNotNone(loop_alert)
        self.assertEqual(loop_alert.rule_id if loop_alert else "", "NB-L4-RUNAWAY-LOOP")

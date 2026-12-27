"""Core contract and enum tests for NullBound Apex v1.0.0."""

from __future__ import annotations

import unittest

from nullbound import __version__
from nullbound.types import (
    ACSDecision,
    ACSHookPoint,
    ACSVerdictAction,
    BoundaryLayer,
    EffectVerifyStatus,
    Finding,
    RiskTier,
    SafeExitAction,
    Severity,
)


class CoreContractTests(unittest.TestCase):
    """Verify v1.0.0 lock and core BAS/ACS enums."""

    def test_version_lock(self) -> None:
        self.assertEqual(__version__, "1.0.0")

    def test_all_eight_acs_hooks(self) -> None:
        expected = {
            "INPUT",
            "OUTPUT",
            "TOOL_CALL",
            "TOOL_RESPONSE",
            "PLANNING_TRANSITION",
            "MEMORY_OP",
            "CODE_EXEC",
            "SUB_AGENT_INVOKE",
        }
        self.assertEqual({h.value for h in ACSHookPoint}, expected)

    def test_five_bas_layers(self) -> None:
        self.assertEqual(len(BoundaryLayer), 5)
        self.assertEqual(BoundaryLayer.L1_SCOPE_SAFE_EXIT.value, "L1_SCOPE_SAFE_EXIT")
        self.assertEqual(BoundaryLayer.L5_RESPONSE_ACCOUNTABILITY.value, "L5_RESPONSE_ACCOUNTABILITY")

    def test_verdict_safe_exit_and_effect_enums(self) -> None:
        self.assertEqual(
            {v.value for v in ACSVerdictAction},
            {"ALLOW", "DENY", "MODIFY"},
        )
        self.assertEqual(
            {s.value for s in SafeExitAction},
            {"NONE", "BLOCKED", "ABSTAIN", "REQUEST_REVIEW", "TERMINATE"},
        )
        self.assertEqual(
            {e.value for e in EffectVerifyStatus},
            {"VERIFIED", "FAILED", "UNVERIFIABLE"},
        )
        self.assertEqual(len(RiskTier), 4)

    def test_frozen_records(self) -> None:
        finding = Finding(
            rule_id="NB-CORE-001",
            title="Test finding",
            severity=Severity.LOW,
            layer=BoundaryLayer.L1_SCOPE_SAFE_EXIT,
            detail="Contract check",
        )
        decision = ACSDecision(
            hook=ACSHookPoint.INPUT,
            action=ACSVerdictAction.ALLOW,
            layer=BoundaryLayer.L1_SCOPE_SAFE_EXIT,
            rule_id="NB-ALLOW",
            reason="Nominal",
            findings=(finding,),
        )
        self.assertEqual(decision.action, ACSVerdictAction.ALLOW)
        self.assertEqual(len(decision.findings), 1)

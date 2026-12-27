"""Tests for BAS L2 NIST 10-Tenet Agent Identity Engine."""

from __future__ import annotations

import dataclasses
import time
import unittest

from nullbound.identity import (
    AgentIdentityProfile,
    AgentRuntimeState,
    evaluate_nist_tenets,
)
from nullbound.scope import ScopeContract
from nullbound.types import RiskTier


def _contract() -> ScopeContract:
    return ScopeContract(
        agent_id="agent-01",
        human_owner="alice@example.org",
        risk_tier=RiskTier.T2_WORKSPACE_WRITE,
        allowed_tools=frozenset({"search"}),
        allowed_domains=frozenset(),
        allowed_workspace_roots=("/work",),
        allowed_a2a_peers=frozenset(),
        allowed_package_mirrors=frozenset(),
        max_calls=10,
        max_usd=1.0,
        max_reasoning_tokens=4096,
        max_parallel_agents=2,
        expiry_ts=int(time.time()) + 600,
    )


def _compliant() -> AgentIdentityProfile:
    return AgentIdentityProfile(
        agent_id="agent-01",
        human_owner_id="alice@example.org",
        service_account_id="svc-worker-01",
        workload_sha256="a" * 64,
        registered_in_inventory=True,
        zero_standing_privilege=True,
        token_ttl_seconds=120,
        static_api_keys_present=False,
        roles=frozenset({"requester"}),
        hitl_triggers=frozenset({"external_exec", "fund_transfer"}),
        signed_intent_mandate=True,
        policy_separated_from_reasoning=True,
        continuous_monitoring_enabled=True,
        immutable_ledger_enabled=True,
        pubkey_hex="b" * 64,
    )


class NISTTenetTests(unittest.TestCase):
    """Verify compliant 10/10 score and targeted detection of every tenet T01..T10."""

    def test_compliant_profile_scores_100(self) -> None:
        res = evaluate_nist_tenets(_compliant(), _contract())
        self.assertEqual(res.passed_count, 10)
        self.assertEqual(res.score_pct, 100.0)
        self.assertEqual(res.findings, ())

    def test_each_tenet_violation_detected(self) -> None:
        c = _contract()
        p = _compliant()
        cases: list[tuple[str, AgentIdentityProfile, AgentRuntimeState]] = [
            ("T01", dataclasses.replace(p, registered_in_inventory=False), AgentRuntimeState()),
            ("T01", p, AgentRuntimeState(unregistered_subagents=("shadow-9",))),
            ("T02", dataclasses.replace(p, human_owner_id="other@example.org"), AgentRuntimeState()),
            ("T03", dataclasses.replace(p, workload_sha256="bad"), AgentRuntimeState()),
            ("T04", dataclasses.replace(p, static_api_keys_present=True), AgentRuntimeState()),
            ("T05", dataclasses.replace(p, token_ttl_seconds=3600), AgentRuntimeState()),
            ("T06", dataclasses.replace(p, roles=frozenset({"requester", "approver"})), AgentRuntimeState()),
            ("T07", dataclasses.replace(p, hitl_triggers=frozenset()), AgentRuntimeState()),
            ("T08", p, AgentRuntimeState(reasoning_tokens_used=99999)),
            ("T08", p, AgentRuntimeState(parallel_agents_active=9)),
            ("T09", dataclasses.replace(p, policy_separated_from_reasoning=False), AgentRuntimeState()),
            ("T10", dataclasses.replace(p, immutable_ledger_enabled=False), AgentRuntimeState()),
        ]
        for expected_tenet, bad_profile, state in cases:
            res = evaluate_nist_tenets(bad_profile, c, state)
            failed = {chk.tenet_id for chk in res.checks if not chk.passed}
            self.assertIn(expected_tenet, failed)

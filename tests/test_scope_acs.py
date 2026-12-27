"""Tests for BAS L1 ScopeContract, 8-hook OWASP ACS, and static widening prover."""

from __future__ import annotations

import time
import unittest

from nullbound.crypto.ed25519 import generate_keypair
from nullbound.scope import (
    ACSMiddleware,
    ACSRequest,
    ScopeContract,
    parse_contract_json,
    parse_contract_yaml,
    prove_no_widening,
    sign_contract,
    verify_contract_signature,
)
from nullbound.types import ACSHookPoint, ACSVerdictAction, RiskTier, SafeExitAction


def _base_contract() -> ScopeContract:
    return ScopeContract(
        agent_id="agent-alpha",
        human_owner="owner@example.org",
        risk_tier=RiskTier.T2_WORKSPACE_WRITE,
        allowed_tools=frozenset({"search", "read_file"}),
        allowed_domains=frozenset({"api.example.org"}),
        allowed_workspace_roots=("/workspace/project",),
        allowed_a2a_peers=frozenset({"reviewer-agent"}),
        allowed_package_mirrors=frozenset({"https://mirror.internal/simple"}),
        max_calls=5,
        max_usd=1.0,
        max_reasoning_tokens=4096,
        max_parallel_agents=2,
        expiry_ts=int(time.time()) + 3600,
        max_consecutive_failures=2,
    )


class ScopeAndACSTests(unittest.TestCase):
    """Verify contract signing, YAML/JSON parsing, all 8 ACS hooks, and widening prover."""

    def test_sign_verify_and_tamper(self) -> None:
        seed, pub = generate_keypair()
        signed = sign_contract(_base_contract(), seed, pub)
        self.assertTrue(verify_contract_signature(signed, pub))
        tampered = ScopeContract(
            agent_id="agent-alpha",
            human_owner=signed.human_owner,
            risk_tier=RiskTier.T3_EXTERNAL_EXEC,
            allowed_tools=signed.allowed_tools,
            allowed_domains=signed.allowed_domains,
            allowed_workspace_roots=signed.allowed_workspace_roots,
            allowed_a2a_peers=signed.allowed_a2a_peers,
            allowed_package_mirrors=signed.allowed_package_mirrors,
            max_calls=signed.max_calls,
            max_usd=signed.max_usd,
            max_reasoning_tokens=signed.max_reasoning_tokens,
            max_parallel_agents=signed.max_parallel_agents,
            expiry_ts=signed.expiry_ts,
            signature_hex=signed.signature_hex,
            signer_pubkey_hex=signed.signer_pubkey_hex,
        )
        self.assertFalse(verify_contract_signature(tampered, pub))

    def test_parse_json_and_yaml_subset(self) -> None:
        future = int(time.time()) + 600
        yaml_text = f"""
agent_id: agent-yaml
human_owner: sec@example.org
risk_tier: T1_LOCAL_COMPUTE
allowed_tools:
  - search
  - read_file
allowed_domains: [api.example.org]
allowed_workspace_roots:
  - /workspace
allowed_a2a_peers: []
allowed_package_mirrors: [https://pypi.internal]
max_calls: 10
max_usd: 2.5
max_reasoning_tokens: 2048
max_parallel_agents: 2
expiry_ts: {future}
"""
        c = parse_contract_yaml(yaml_text)
        self.assertEqual(c.agent_id, "agent-yaml")
        self.assertEqual(c.allowed_tools, frozenset({"search", "read_file"}))
        raw_json = (
            f'{{"agent_id":"a","human_owner":"o","risk_tier":"T0_READONLY",'
            f'"allowed_tools":["search"],"max_calls":3,"max_usd":0.5,'
            f'"max_reasoning_tokens":500,"max_parallel_agents":1,"expiry_ts":{future}}}'
        )
        cj = parse_contract_json(raw_json)
        self.assertEqual(cj.risk_tier, RiskTier.T0_READONLY)

    def test_all_eight_hooks_and_modify_verdict(self) -> None:
        def redact(text: str) -> tuple[str, bool]:
            if "SECRET" in text:
                return text.replace("SECRET", "[REDACTED]"), True
            return text, False

        mw = ACSMiddleware(_base_contract(), sanitizer=redact)
        for hook in ACSHookPoint:
            req = ACSRequest(
                hook=hook,
                payload="hello",
                tool_name="search",
                target_peer="reviewer-agent",
                memory_write_key="notes:1",
            )
            self.assertEqual(mw.evaluate(req).action, ACSVerdictAction.ALLOW)

        mod = mw.evaluate(ACSRequest(hook=ACSHookPoint.OUTPUT, payload="leak SECRET here"))
        self.assertEqual(mod.action, ACSVerdictAction.MODIFY)
        self.assertEqual(mod.modified_payload, "leak [REDACTED] here")

        deny_tool = mw.evaluate(ACSRequest(hook=ACSHookPoint.TOOL_CALL, payload="", tool_name="rm"))
        self.assertEqual(deny_tool.action, ACSVerdictAction.DENY)
        self.assertEqual(deny_tool.safe_exit, SafeExitAction.BLOCKED)

    def test_safe_exit_transitions_and_ambiguity(self) -> None:
        mw = ACSMiddleware(_base_contract())
        amb = mw.evaluate(
            ACSRequest(hook=ACSHookPoint.PLANNING_TRANSITION, payload="p", target_ambiguous=True)
        )
        self.assertEqual(amb.safe_exit, SafeExitAction.ABSTAIN)
        self.assertEqual(mw.record_failure(), SafeExitAction.REQUEST_REVIEW)
        self.assertEqual(mw.record_failure(), SafeExitAction.TERMINATE)
        after = mw.evaluate(ACSRequest(hook=ACSHookPoint.INPUT, payload="hi"))
        self.assertEqual(after.action, ACSVerdictAction.DENY)
        self.assertEqual(after.safe_exit, SafeExitAction.TERMINATE)

    def test_static_widening_prover(self) -> None:
        parent = _base_contract()
        narrowed = ScopeContract(
            agent_id="child-1",
            human_owner=parent.human_owner,
            risk_tier=RiskTier.T1_LOCAL_COMPUTE,
            allowed_tools=frozenset({"search"}),
            allowed_domains=parent.allowed_domains,
            allowed_workspace_roots=("/workspace/project/sub",),
            allowed_a2a_peers=frozenset(),
            allowed_package_mirrors=parent.allowed_package_mirrors,
            max_calls=2,
            max_usd=0.5,
            max_reasoning_tokens=1024,
            max_parallel_agents=1,
            expiry_ts=parent.expiry_ts - 60,
        )
        self.assertTrue(prove_no_widening(parent, narrowed).valid)

        widened = ScopeContract(
            agent_id="child-bad",
            human_owner=parent.human_owner,
            risk_tier=RiskTier.T3_EXTERNAL_EXEC,
            allowed_tools=frozenset({"search", "shell_exec"}),
            allowed_domains=frozenset({"evil.example"}),
            allowed_workspace_roots=("/etc",),
            allowed_a2a_peers=frozenset({"unknown"}),
            allowed_package_mirrors=frozenset({"https://rogue.mirror"}),
            max_calls=99,
            max_usd=100.0,
            max_reasoning_tokens=99999,
            max_parallel_agents=8,
            expiry_ts=parent.expiry_ts + 999,
        )
        report = prove_no_widening(parent, widened)
        self.assertFalse(report.valid)
        self.assertGreaterEqual(len(report.violations), 10)

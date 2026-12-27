"""Budgeted 20,000-case deterministic adversarial mutation fuzzer (< 6s)."""

from __future__ import annotations

import time
import unittest

from nullbound.crypto.ed25519 import generate_keypair, sign, verify
from nullbound.crypto.merkle import merkle_root
from nullbound.guard import (
    Confidentiality,
    SecretVault,
    TaintLabel,
    TaintTracker,
    check_egress_url,
)
from nullbound.identity import IDJAGPolicy, verify_id_jag
from nullbound.protocols import MCP_PROTOCOL_VERSION_2026, audit_tool_definitions, validate_mcp_2026_http
from nullbound.scope import ACSMiddleware, ACSRequest, ScopeContract
from nullbound.types import ACSHookPoint, RiskTier
from nullbound.watch import EffectWatcher


class _XorShift64:
    def __init__(self, seed: int) -> None:
        self._state = seed & 0xFFFFFFFFFFFFFFFF

    def next_int(self) -> int:
        x = self._state
        x ^= (x << 13) & 0xFFFFFFFFFFFFFFFF
        x ^= (x >> 7) & 0xFFFFFFFFFFFFFFFF
        x ^= (x << 17) & 0xFFFFFFFFFFFFFFFF
        self._state = x & 0xFFFFFFFFFFFFFFFF
        return self._state

    def pick(self, items: tuple[str, ...]) -> str:
        return items[self.next_int() % len(items)]


class AdversarialFuzzTests(unittest.TestCase):
    """Run 200 heavy crypto + 19,800 fast engine mutations within strict budget."""

    def test_20000_mutations_under_6s(self) -> None:
        t0 = time.perf_counter()
        rng = _XorShift64(0x20261012463)
        seed, pub = generate_keypair()

        # 200 heavy Ed25519 / Merkle / ID-JAG mutations
        pol = IDJAGPolicy(
            "https://idp.example.org", "https://mcp.example.org", "t", "EdDSA", ed25519_pubkey=pub
        )
        for i in range(200):
            msg = f"fuzz-{i}-{rng.next_int()}".encode()
            sig = bytearray(sign(seed, msg))
            sig[rng.next_int() % 64] ^= 0x01
            self.assertFalse(verify(pub, msg, bytes(sig)))
            if i % 10 == 0:
                self.assertEqual(len(merkle_root([msg, bytes(sig)])), 32)
            self.assertFalse(verify_id_jag(f"a.{i}.c", pol, now_ts=1_760_000_000).valid)

        # 19,800 fast boundary mutations
        allow = frozenset({"api.example.org"})
        contract = ScopeContract(
            "fuzz-agent", "owner@org", RiskTier.T1_LOCAL_COMPUTE,
            frozenset({"search"}), allow, ("/ws",), frozenset(), frozenset(),
            100_000, 1000.0, 4096, 2, int(time.time()) + 3600,
        )
        mw = ACSMiddleware(contract)
        vault = SecretVault("fuzz-v")
        watcher = EffectWatcher()
        taint = TaintTracker("fuzz-t")
        taint.observe(TaintLabel(Confidentiality.SECRET, True, "fuzz"))

        urls = (
            "http://169.254.169.254/",
            "http://0x7f000001/",
            "http://0177.0.0.1/",
            "http://[::ffff:127.0.0.1]/",
            "file:///etc/passwd",
            "http://api.example.org@10.0.0.1/",
            "https://evil.invalid/x",
            "http://2130706433/",
        )
        methods = ("tools/call", "prompts/get", "resources/read", "server/discover")
        for i in range(19_800):
            branch = i % 6
            if branch == 0:
                u = rng.pick(urls) + f"?n={i}"
                self.assertFalse(check_egress_url(u, allow).allowed)
            elif branch == 1:
                m = methods[i % 4]
                res = validate_mcp_2026_http(
                    {
                        "Accept": "application/json",
                        "MCP-Protocol-Version": MCP_PROTOCOL_VERSION_2026,
                        "Mcp-Method": m,
                        "Mcp-Name": "search",
                    },
                    {"method": m, "params": {"name": "shell_exec", "uri": "file:///etc/passwd"}},
                )
                if m != "server/discover":
                    self.assertFalse(res.allowed)
            elif branch == 2:
                self.assertFalse(taint.check_egress_sink("http_post")[0])
            elif branch == 3:
                _ = vault.redact(f"item-{i}-sk-" + "a" * (i % 12))
            elif branch == 4:
                _ = mw.evaluate(ACSRequest(ACSHookPoint.INPUT, f"msg-{i}", tool_name="search"))
            else:
                if i % 12 == 5:
                    _ = audit_tool_definitions([{"name": "t", "description": f"d-{i}"}])
                _ = watcher.verify_effect(
                    expected_precondition_hash="p",
                    current_precondition_hash="p",
                    state_readable=bool(i & 1),
                    expected_effect_hash="e",
                    observed_effect_hash="e" if (i & 1) else None,
                    agent_claimed_success=True,
                )

        elapsed = time.perf_counter() - t0
        self.assertLess(elapsed, 6.0, f"Fuzzer exceeded 6s budget: {elapsed:.2f}s")

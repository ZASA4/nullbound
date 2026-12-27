"""Tests for attenuable capabilities, Sealed Action Intent, and Lethal Trifecta IFC."""

from __future__ import annotations

import time
import unittest

from nullbound.crypto.ed25519 import generate_keypair
from nullbound.guard import (
    CapabilityCaveat,
    CapabilityToken,
    Confidentiality,
    TaintLabel,
    TaintTracker,
    approve_declassification,
    attenuate_token,
    mint_root_token,
    seal_action_intent,
    verify_capability,
)


class CapsAndTaintTests(unittest.TestCase):
    """Verify 4-hop attenuation chains and 100 Lethal Trifecta flows."""

    def test_four_hop_attenuation_and_attacks(self) -> None:
        seed, pub = generate_keypair()
        now = int(time.time())
        c0 = CapabilityCaveat(frozenset({"read", "search", "write"}), "/ws", 20, 5.0, now + 600, True)
        t0 = mint_root_token("agent-1", "owner@org", "s" * 64, c0, seed, pub)
        t1 = attenuate_token(t0, CapabilityCaveat(frozenset({"read", "search"}), "/ws/a", 10, 2.0, now + 500, True))
        t2 = attenuate_token(t1, CapabilityCaveat(frozenset({"read"}), "/ws/a/b", 5, 1.0, now + 400, True))
        t3 = attenuate_token(t2, CapabilityCaveat(frozenset({"read"}), "/ws/a/b", 2, 0.5, now + 300, True))

        used_nonces: set[str] = set()
        intent = seal_action_intent("read", {"path": "/ws/a/b/doc.txt"}, "pre-1")
        ok, reason = verify_capability(
            t3, pub, tool_name="read", target_path="/ws/a/b/doc.txt", intent=intent, used_nonces=used_nonces
        )
        self.assertTrue(ok, reason)

        # Replay rejected
        ok_rep, r_rep = verify_capability(
            t3, pub, tool_name="read", target_path="/ws/a/b/doc.txt", intent=intent, used_nonces=used_nonces
        )
        self.assertFalse(ok_rep)
        self.assertEqual(r_rep, "intent_replay_detected")

        # Widening rejected
        with self.assertRaises(ValueError):
            attenuate_token(t3, CapabilityCaveat(frozenset({"write"}), "/ws", 99, 9.0, now + 900, False))

        # Truncation rejected
        truncated = CapabilityToken(
            token_id=t3.token_id,
            agent_id=t3.agent_id,
            human_owner=t3.human_owner,
            scope_hash=t3.scope_hash,
            caveats=t3.caveats[:1],
            root_sig_hex=t3.root_sig_hex,
            root_pubkey_hex=t3.root_pubkey_hex,
            mac_hex=t3.mac_hex,
        )
        self.assertFalse(verify_capability(truncated, pub, tool_name="read", target_path="/ws")[0])

        # 1-bit forgery rejected
        bad_mac = t3.mac_hex[:-1] + ("0" if t3.mac_hex[-1] != "0" else "1")
        forged = CapabilityToken(
            token_id=t3.token_id,
            agent_id=t3.agent_id,
            human_owner=t3.human_owner,
            scope_hash=t3.scope_hash,
            caveats=t3.caveats,
            root_sig_hex=t3.root_sig_hex,
            root_pubkey_hex=t3.root_pubkey_hex,
            mac_hex=bad_mac,
        )
        self.assertFalse(verify_capability(forged, pub, tool_name="read", target_path="/ws/a/b")[0])

    def test_100_lethal_trifecta_and_public_flows(self) -> None:
        seed, pub = generate_keypair()
        sinks = ("http_post", "dns", "email", "webhook", "shared_artifact_write", "shell_net")
        for i in range(100):
            tracker = TaintTracker(f"sess-{i}", approver_pubkey=pub)
            tracker.observe(TaintLabel(Confidentiality.PUBLIC, False, "public-doc"))
            self.assertTrue(tracker.check_egress_sink(sinks[i % len(sinks)])[0])

            tracker.observe(TaintLabel(Confidentiality.SECRET, False, f"db-row-{i}"))
            tracker.observe(TaintLabel(Confidentiality.PUBLIC, True, f"rag-web-{i}"))
            self.assertTrue(tracker.is_lethal_trifecta)
            ok, reason = tracker.check_egress_sink(sinks[i % len(sinks)])
            self.assertFalse(ok)
            self.assertEqual(reason, "lethal_trifecta_blocked")

        # Valid Ed25519 declassification allows explicit sink
        t = TaintTracker("sess-declass", approver_pubkey=pub)
        t.observe(TaintLabel(Confidentiality.SECRET, True, "combined"))
        approval = approve_declassification("sess-declass", "webhook", "ciso@org", "ticket-1", seed, pub)
        self.assertTrue(t.check_egress_sink("webhook", approval=approval)[0])
        self.assertFalse(t.check_egress_sink("email", approval=approval)[0])

"""Tests for IETF ID-JAG (Draft-06) / XAA / MCP EMA verifier."""

from __future__ import annotations

import base64
import json
import unittest

from nullbound.crypto.ed25519 import generate_keypair
from nullbound.identity import (
    ID_JAG_GRANT_PROFILE,
    IDJAGPolicy,
    mint_eddsa_id_jag,
    verify_id_jag,
)


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


class IDJAGTests(unittest.TestCase):
    """Verify ID-JAG EdDSA, RFC 9207, SEP-2352, DPoP cnf, CIMD, and act chains."""

    def setUp(self) -> None:
        self.seed, self.pub = generate_keypair()
        self.now = 1_760_000_000
        self.client_url = "https://client.example.org/mcp-client.json"
        self.policy = IDJAGPolicy(
            expected_issuer="https://idp.example.org",
            expected_audience="https://mcp.example.org",
            expected_tenant="tenant-acme",
            expected_alg="EdDSA",
            ed25519_pubkey=self.pub,
            issuer_bound_client_id=self.client_url,
            allowed_actors=frozenset({"orchestrator", "worker-1"}),
            max_actor_depth=2,
            allowed_scopes=frozenset({"tools:read", "tasks:get"}),
        )

    def _base_claims(self) -> dict[str, object]:
        return {
            "grant_profile": ID_JAG_GRANT_PROFILE,
            "iss": "https://idp.example.org",
            "aud": "https://mcp.example.org",
            "sub": "agent-01",
            "tenant": "tenant-acme",
            "azp": self.client_url,
            "client_id_metadata": self.client_url,
            "iat": self.now,
            "exp": self.now + 180,
            "scope": "tools:read",
            "cnf": {"jkt": "dpop-thumb-001"},
            "act": {"sub": "orchestrator", "act": {"sub": "worker-1"}},
        }

    def test_valid_id_jag_flow(self) -> None:
        tok = mint_eddsa_id_jag(self._base_claims(), self.seed)
        res = verify_id_jag(
            tok,
            self.policy,
            callback_iss="https://idp.example.org",
            presented_client_id=self.client_url,
            dpop_jkt="dpop-thumb-001",
            now_ts=self.now + 30,
        )
        self.assertTrue(res.valid)
        self.assertEqual(res.actor_chain, ("orchestrator", "worker-1"))
        self.assertEqual(res.scopes, frozenset({"tools:read"}))

    def test_reject_alg_none_and_mixup(self) -> None:
        h = _b64(json.dumps({"alg": "none"}).encode())
        p = _b64(json.dumps(self._base_claims()).encode())
        none_tok = f"{h}.{p}."
        self.assertFalse(verify_id_jag(none_tok, self.policy, now_ts=self.now).valid)

        tok = mint_eddsa_id_jag(self._base_claims(), self.seed)
        bad_iss = verify_id_jag(
            tok,
            self.policy,
            callback_iss="https://evil-idp.example",
            dpop_jkt="dpop-thumb-001",
            now_ts=self.now,
        )
        self.assertEqual(bad_iss.reason, "rfc9207_callback_iss_mixup")

    def test_reject_client_reuse_ttl_dpop_tenant_scope_act(self) -> None:
        tok = mint_eddsa_id_jag(self._base_claims(), self.seed)
        self.assertEqual(
            verify_id_jag(
                tok,
                self.policy,
                presented_client_id="https://other.example/c.json",
                dpop_jkt="dpop-thumb-001",
                now_ts=self.now,
            ).reason,
            "sep2352_presented_client_mismatch",
        )
        self.assertEqual(
            verify_id_jag(tok, self.policy, dpop_jkt="wrong", now_ts=self.now).reason,
            "dpop_jkt_mismatch",
        )

        # TTL > 300s
        c = self._base_claims()
        c["exp"] = self.now + 600
        self.assertEqual(
            verify_id_jag(
                mint_eddsa_id_jag(c, self.seed),
                self.policy,
                dpop_jkt="dpop-thumb-001",
                now_ts=self.now,
            ).reason,
            "ttl_exceeds_ema_cap",
        )

        # Tenant mismatch
        c = self._base_claims()
        c["tenant"] = "tenant-other"
        self.assertEqual(
            verify_id_jag(
                mint_eddsa_id_jag(c, self.seed),
                self.policy,
                dpop_jkt="dpop-thumb-001",
                now_ts=self.now,
            ).reason,
            "tenant_mismatch",
        )

        # Untrusted act actor
        c = self._base_claims()
        c["act"] = {"sub": "rogue-hop"}
        self.assertEqual(
            verify_id_jag(
                mint_eddsa_id_jag(c, self.seed),
                self.policy,
                dpop_jkt="dpop-thumb-001",
                now_ts=self.now,
            ).reason,
            "untrusted_act_actor",
        )

        # Scope widening
        c = self._base_claims()
        c["scope"] = "tools:read admin:all"
        self.assertEqual(
            verify_id_jag(
                mint_eddsa_id_jag(c, self.seed),
                self.policy,
                dpop_jkt="dpop-thumb-001",
                now_ts=self.now,
            ).reason,
            "scope_widening_rejected",
        )

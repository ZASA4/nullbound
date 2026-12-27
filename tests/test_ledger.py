"""Tests for BAS L5 forensic ledger, honest verification modes, and reauthorization gate."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from nullbound.audit import (
    ForensicLedger,
    ReauthorizationGate,
    issue_reauthorization,
    verify_ledger_file,
)
from nullbound.crypto.ed25519 import generate_keypair
from nullbound.crypto.merkle import verify_consistency_proof, verify_inclusion_proof
from nullbound.types import BoundaryLayer, EvidenceRecord


class ForensicLedgerTests(unittest.TestCase):
    """Verify 128-entry ledger, tamper detection, honest modes, and L5 reauthorization."""

    def test_128_entries_honest_modes_and_tamper_detection(self) -> None:
        seed, pub = generate_keypair()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ledger.jsonl"
            ledger = ForensicLedger(path)
            for i in range(128):
                ledger.append(
                    EvidenceRecord(
                        event_id=f"ev-{i}",
                        run_id="run-1",
                        agent_id="agent-1",
                        layer=BoundaryLayer.L5_RESPONSE_ACCOUNTABILITY,
                        action="tool_call",
                        verdict="ALLOW",
                        payload_digest=f"{i:064x}",
                    )
                )
            ckpt = ledger.sign_checkpoint(seed, pub)
            # Without pubkey/checkpoint -> tamper_evidence_only
            r_only = verify_ledger_file(path)
            self.assertTrue(r_only.valid)
            self.assertEqual(r_only.verification_mode, "tamper_evidence_only")

            # With pubkey + checkpoint -> cryptographic_authenticity
            r_auth = verify_ledger_file(path, checkpoint=ckpt, expected_pubkey=pub)
            self.assertTrue(r_auth.valid)
            self.assertEqual(r_auth.verification_mode, "cryptographic_authenticity")

            # Inclusion and consistency proofs
            inc = ledger.make_inclusion_proof(42)
            from nullbound.crypto.merkle import canonical_json_bytes, merkle_root

            leaf_bytes = [canonical_json_bytes(e.event) for e in ledger.entries]
            self.assertTrue(verify_inclusion_proof(leaf_bytes[42], inc, ledger.current_merkle_root()))
            cons = ledger.make_consistency_proof(64)
            self.assertTrue(
                verify_consistency_proof(
                    merkle_root(leaf_bytes[:64]), ledger.current_merkle_root(), cons
                )
            )

            # 1-bit tamper detected
            lines = path.read_text(encoding="utf-8").splitlines()
            lines[10] = lines[10].replace('"ALLOW"', '"DENY"', 1)
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            self.assertFalse(verify_ledger_file(path).valid)

    def test_torn_tail_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "torn.jsonl"
            ledger = ForensicLedger(path)
            ledger.append(
                EvidenceRecord("e1", "r1", "a1", BoundaryLayer.L1_SCOPE_SAFE_EXIT, "init", "ALLOW", "0" * 64)
            )
            with path.open("a", encoding="utf-8") as fh:
                fh.write('{"broken_torn_line":')
            reloaded = ForensicLedger(path)
            self.assertEqual(len(reloaded.entries), 1)

    def test_reauthorization_gate_blocks_until_revalidated(self) -> None:
        seed, pub = generate_keypair()
        gate = ReauthorizationGate(pub)
        gate.halt("agent-x", "NB-L3-ROGUE-MIRROR")
        self.assertFalse(gate.can_resume("agent-x", "scope-v2")[0])

        failed_cert = issue_reauthorization(
            "agent-x", "NB-L3-ROGUE-MIRROR", "scope-v2", False, "ciso@org", seed, pub
        )
        self.assertEqual(gate.can_resume("agent-x", "scope-v2", failed_cert)[1], "reauth_regression_not_passed")

        valid_cert = issue_reauthorization(
            "agent-x", "NB-L3-ROGUE-MIRROR", "scope-v2", True, "ciso@org", seed, pub
        )
        ok, reason = gate.can_resume("agent-x", "scope-v2", valid_cert)
        self.assertTrue(ok)
        self.assertEqual(reason, "reauthorized")
        self.assertFalse(gate.is_halted("agent-x"))

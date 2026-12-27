"""Honest offline ledger verifier and PASAC L5 Evidence-Based Reauthorization Gate."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from nullbound.audit.ledger import GENESIS_HASH, LedgerCheckpoint, compute_entry_hash
from nullbound.crypto.ed25519 import sign, verify
from nullbound.crypto.merkle import canonical_json_bytes, merkle_root


@dataclass(frozen=True, slots=True)
class LedgerVerifyReport:
    """Offline verification report explicitly separating tamper-evidence from authenticity."""

    valid: bool
    verification_mode: str
    entries_verified: int
    merkle_root_hex: str
    reason: str


def verify_ledger_file(
    ledger_path: Path,
    *,
    checkpoint: LedgerCheckpoint | None = None,
    expected_pubkey: bytes | None = None,
) -> LedgerVerifyReport:
    """Verify hash chain and optional Ed25519 checkpoint honestly."""
    if not ledger_path.exists():
        return LedgerVerifyReport(False, "tamper_evidence_only", 0, "", "ledger_missing")
    lines = [ln for ln in ledger_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    prev_hash = GENESIS_HASH
    leaves: list[bytes] = []
    entry_hashes: list[str] = []

    for expected_idx, line in enumerate(lines):
        try:
            obj = json.loads(line)
            idx = int(obj["index"])
            p_hash = str(obj["prev_hash"])
            event = dict(obj["event"])
            e_hash = str(obj["entry_hash"])
        except (ValueError, KeyError, TypeError):
            return LedgerVerifyReport(False, "tamper_evidence_only", expected_idx, "", "corrupt_jsonl")
        if idx != expected_idx:
            return LedgerVerifyReport(False, "tamper_evidence_only", expected_idx, "", "index_gap_or_swap")
        if p_hash != prev_hash:
            return LedgerVerifyReport(False, "tamper_evidence_only", expected_idx, "", "prev_hash_mismatch")
        recomputed = compute_entry_hash(p_hash, event)
        if recomputed != e_hash:
            return LedgerVerifyReport(False, "tamper_evidence_only", expected_idx, "", "entry_hash_tampered")
        prev_hash = e_hash
        entry_hashes.append(e_hash)
        leaves.append(canonical_json_bytes(event))

    root_hex = merkle_root(leaves).hex()
    # Never claim cryptographic authenticity without a pinned public key AND signed checkpoint.
    if checkpoint is None or expected_pubkey is None:
        return LedgerVerifyReport(
            valid=True,
            verification_mode="tamper_evidence_only",
            entries_verified=len(lines),
            merkle_root_hex=root_hex,
            reason="ok_no_pinned_pubkey_or_checkpoint",
        )

    try:
        pub = bytes.fromhex(checkpoint.signer_pubkey_hex)
        sig = bytes.fromhex(checkpoint.signature_hex)
    except ValueError:
        return LedgerVerifyReport(False, "cryptographic_authenticity", len(lines), root_hex, "bad_checkpoint_hex")
    if pub != expected_pubkey:
        return LedgerVerifyReport(False, "cryptographic_authenticity", len(lines), root_hex, "pubkey_mismatch")
    if not verify(pub, checkpoint.unsigned_payload(), sig):
        return LedgerVerifyReport(False, "cryptographic_authenticity", len(lines), root_hex, "invalid_checkpoint_sig")
    if checkpoint.tree_size > len(leaves):
        return LedgerVerifyReport(False, "cryptographic_authenticity", len(lines), root_hex, "ledger_truncated")
    sub_root_hex = merkle_root(leaves[: checkpoint.tree_size]).hex()
    if sub_root_hex != checkpoint.merkle_root_hex:
        return LedgerVerifyReport(False, "cryptographic_authenticity", len(lines), root_hex, "merkle_root_mismatch")
    expected_head = entry_hashes[checkpoint.tree_size - 1] if checkpoint.tree_size > 0 else GENESIS_HASH
    if expected_head != checkpoint.head_entry_hash:
        return LedgerVerifyReport(False, "cryptographic_authenticity", len(lines), root_hex, "head_hash_mismatch")

    return LedgerVerifyReport(
        valid=True,
        verification_mode="cryptographic_authenticity",
        entries_verified=len(lines),
        merkle_root_hex=root_hex,
        reason="ok_checkpoint_and_chain_verified",
    )


@dataclass(frozen=True, slots=True)
class ReauthorizationCertificate:
    """Signed PASAC L5 post-incident certificate proving adversarial re-validation."""

    agent_id: str
    incident_class: str
    revised_scope_sha256: str
    regression_passed: bool
    approver_id: str
    signer_pubkey_hex: str
    signature_hex: str

    def unsigned_payload(self) -> bytes:
        """Canonical unsigned bytes covered by the Ed25519 signature."""
        return canonical_json_bytes(
            {
                "agent_id": self.agent_id,
                "incident_class": self.incident_class,
                "revised_scope_sha256": self.revised_scope_sha256,
                "regression_passed": self.regression_passed,
                "approver_id": self.approver_id,
            }
        )


def issue_reauthorization(
    agent_id: str,
    incident_class: str,
    revised_scope_sha256: str,
    regression_passed: bool,
    approver_id: str,
    seed: bytes,
    pubkey: bytes,
) -> ReauthorizationCertificate:
    """Issue a signed ReauthorizationCertificate after adversarial re-validation."""
    payload = canonical_json_bytes(
        {
            "agent_id": agent_id,
            "incident_class": incident_class,
            "revised_scope_sha256": revised_scope_sha256,
            "regression_passed": regression_passed,
            "approver_id": approver_id,
        }
    )
    sig = sign(seed, payload)
    return ReauthorizationCertificate(
        agent_id=agent_id,
        incident_class=incident_class,
        revised_scope_sha256=revised_scope_sha256,
        regression_passed=regression_passed,
        approver_id=approver_id,
        signer_pubkey_hex=pubkey.hex(),
        signature_hex=sig.hex(),
    )


class ReauthorizationGate:
    """Prevents halted agents from resuming until adversarial re-validation passes."""

    def __init__(self, authority_pubkey: bytes) -> None:
        self._authority_pubkey = authority_pubkey
        self._halted: dict[str, str] = {}

    def halt(self, agent_id: str, incident_class: str) -> None:
        """Quarantine an agent under the triggering incident class."""
        self._halted[agent_id] = incident_class

    def is_halted(self, agent_id: str) -> bool:
        """Return True if the agent is currently quarantined."""
        return agent_id in self._halted

    def can_resume(
        self,
        agent_id: str,
        revised_scope_sha256: str,
        cert: ReauthorizationCertificate | None = None,
    ) -> tuple[bool, str]:
        """Authorize resume ONLY with a valid signed reauthorization certificate."""
        incident = self._halted.get(agent_id)
        if incident is None:
            return True, "not_halted"
        if cert is None:
            return False, "reauthorization_certificate_required"
        if cert.agent_id != agent_id or cert.incident_class != incident:
            return False, "reauth_incident_mismatch"
        if cert.revised_scope_sha256 != revised_scope_sha256:
            return False, "reauth_scope_mismatch"
        if not cert.regression_passed:
            return False, "reauth_regression_not_passed"
        try:
            pub = bytes.fromhex(cert.signer_pubkey_hex)
            sig = bytes.fromhex(cert.signature_hex)
        except ValueError:
            return False, "reauth_malformed_hex"
        if pub != self._authority_pubkey or not verify(pub, cert.unsigned_payload(), sig):
            return False, "reauth_invalid_signature"
        del self._halted[agent_id]
        return True, "reauthorized"

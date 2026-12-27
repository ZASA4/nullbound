"""Append-only JSONL hash-chained and RFC 6962 Merkle forensic ledger."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from nullbound.crypto.ed25519 import sign
from nullbound.crypto.merkle import (
    MerkleConsistencyProof,
    MerkleInclusionProof,
    canonical_json,
    canonical_json_bytes,
    consistency_proof,
    inclusion_proof,
    merkle_root,
    sha256_hex,
)
from nullbound.types import EvidenceRecord, utc_now_iso

GENESIS_HASH = "0" * 64


@dataclass(frozen=True, slots=True)
class LedgerEntry:
    """Single hash-chained entry persisted as one JSONL line."""

    index: int
    prev_hash: str
    event: dict[str, object]
    entry_hash: str

    def to_json_line(self) -> str:
        """Serialize entry deterministically as a JSONL record."""
        return canonical_json(
            {
                "index": self.index,
                "prev_hash": self.prev_hash,
                "event": self.event,
                "entry_hash": self.entry_hash,
            }
        )


@dataclass(frozen=True, slots=True)
class LedgerCheckpoint:
    """Ed25519-signed RFC 6962 Merkle root checkpoint."""

    tree_size: int
    merkle_root_hex: str
    head_entry_hash: str
    issued_at: str
    signer_pubkey_hex: str
    signature_hex: str

    def unsigned_payload(self) -> bytes:
        """Canonical unsigned bytes covered by the Ed25519 checkpoint signature."""
        return canonical_json_bytes(
            {
                "tree_size": self.tree_size,
                "merkle_root_hex": self.merkle_root_hex,
                "head_entry_hash": self.head_entry_hash,
                "issued_at": self.issued_at,
            }
        )


def compute_entry_hash(prev_hash: str, event: dict[str, object]) -> str:
    """Compute SHA-256(prev_hash || canonical_json(event))."""
    return sha256_hex((prev_hash + "|").encode("utf-8") + canonical_json_bytes(event))


class ForensicLedger:
    """Crash-safe append-only forensic ledger with Merkle proofs and checkpoints."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._entries: list[LedgerEntry] = []
        self._path.parent.mkdir(parents=True, exist_ok=True)
        if self._path.exists():
            self._load_recovering_torn_tail()

    @property
    def path(self) -> Path:
        """Filesystem path of the JSONL ledger."""
        return self._path

    @property
    def entries(self) -> tuple[LedgerEntry, ...]:
        """Immutable snapshot of loaded ledger entries."""
        return tuple(self._entries)

    def _load_recovering_torn_tail(self) -> None:
        raw_lines = self._path.read_text(encoding="utf-8", errors="replace").splitlines()
        valid_lines: list[str] = []
        for idx, line in enumerate(raw_lines):
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
                entry = LedgerEntry(
                    index=int(obj["index"]),
                    prev_hash=str(obj["prev_hash"]),
                    event=dict(obj["event"]),
                    entry_hash=str(obj["entry_hash"]),
                )
            except (ValueError, KeyError, TypeError):
                # Recover torn final line only; keep earlier entries intact.
                if idx == len(raw_lines) - 1:
                    self._path.write_text(
                        "\n".join(valid_lines) + ("\n" if valid_lines else ""),
                        encoding="utf-8",
                    )
                    break
                raise
            self._entries.append(entry)
            valid_lines.append(line)

    def append(self, record: EvidenceRecord) -> LedgerEntry:
        """Append an EvidenceRecord to the hash chain and flush to disk."""
        event: dict[str, object] = {
            "event_id": record.event_id,
            "run_id": record.run_id,
            "agent_id": record.agent_id,
            "layer": record.layer.value,
            "action": record.action,
            "verdict": record.verdict,
            "payload_digest": record.payload_digest,
            "timestamp": record.timestamp,
            "metadata": dict(record.metadata),
        }
        prev_hash = self._entries[-1].entry_hash if self._entries else GENESIS_HASH
        entry_hash = compute_entry_hash(prev_hash, event)
        entry = LedgerEntry(
            index=len(self._entries),
            prev_hash=prev_hash,
            event=event,
            entry_hash=entry_hash,
        )
        with self._path.open("a", encoding="utf-8") as fh:
            fh.write(entry.to_json_line() + "\n")
            fh.flush()
        self._entries.append(entry)
        return entry

    def _leaf_bytes(self) -> list[bytes]:
        return [canonical_json_bytes(e.event) for e in self._entries]

    def current_merkle_root(self) -> bytes:
        """Compute RFC 6962 Merkle root over all entries."""
        return merkle_root(self._leaf_bytes())

    def sign_checkpoint(self, seed: bytes, pubkey: bytes) -> LedgerCheckpoint:
        """Issue an Ed25519-signed Merkle checkpoint over the current ledger."""
        root_hex = self.current_merkle_root().hex()
        head_hash = self._entries[-1].entry_hash if self._entries else GENESIS_HASH
        issued_at = utc_now_iso()
        payload = canonical_json_bytes(
            {
                "tree_size": len(self._entries),
                "merkle_root_hex": root_hex,
                "head_entry_hash": head_hash,
                "issued_at": issued_at,
            }
        )
        sig = sign(seed, payload)
        return LedgerCheckpoint(
            tree_size=len(self._entries),
            merkle_root_hex=root_hex,
            head_entry_hash=head_hash,
            issued_at=issued_at,
            signer_pubkey_hex=pubkey.hex(),
            signature_hex=sig.hex(),
        )

    def make_inclusion_proof(self, index: int) -> MerkleInclusionProof:
        """Generate an RFC 6962 inclusion proof for entry `index`."""
        return inclusion_proof(self._leaf_bytes(), index)

    def make_consistency_proof(self, first_size: int) -> MerkleConsistencyProof:
        """Generate an RFC 6962 consistency proof from `first_size` to current size."""
        return consistency_proof(self._leaf_bytes(), first_size)

"""Dynamic Information-Flow Control (IFC) Lethal Trifecta Non-Interference engine."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from nullbound.crypto.ed25519 import sign, verify
from nullbound.crypto.merkle import canonical_json_bytes

EXTERNAL_EGRESS_SINKS: frozenset[str] = frozenset(
    {
        "http_post",
        "http_put",
        "dns",
        "email",
        "webhook",
        "shared_artifact_write",
        "shell_net",
    }
)


class Confidentiality(StrEnum):
    """Information confidentiality lattice."""

    PUBLIC = "PUBLIC"
    INTERNAL = "INTERNAL"
    SECRET = "SECRET"  # noqa: S105


_CONF_RANK: dict[Confidentiality, int] = {
    Confidentiality.PUBLIC: 0,
    Confidentiality.INTERNAL: 1,
    Confidentiality.SECRET: 2,
}


@dataclass(frozen=True, slots=True)
class TaintLabel:
    """IFC label attached to a session artifact, message, or tool output."""

    confidentiality: Confidentiality
    untrusted_origin: bool
    source_id: str


@dataclass(frozen=True, slots=True)
class DeclassificationApproval:
    """Ed25519-signed approval authorizing release from a tainted session."""

    session_id: str
    sink: str
    approver: str
    reason: str
    signer_pubkey_hex: str
    signature_hex: str

    def unsigned_payload(self) -> bytes:
        """Canonical unsigned approval payload."""
        return canonical_json_bytes(
            {
                "session_id": self.session_id,
                "sink": self.sink,
                "approver": self.approver,
                "reason": self.reason,
            }
        )


def approve_declassification(
    session_id: str,
    sink: str,
    approver: str,
    reason: str,
    seed: bytes,
    pubkey: bytes,
) -> DeclassificationApproval:
    """Create an Ed25519-signed declassification approval."""
    payload = canonical_json_bytes(
        {
            "session_id": session_id,
            "sink": sink,
            "approver": approver,
            "reason": reason,
        }
    )
    sig = sign(seed, payload)
    return DeclassificationApproval(
        session_id=session_id,
        sink=sink,
        approver=approver,
        reason=reason,
        signer_pubkey_hex=pubkey.hex(),
        signature_hex=sig.hex(),
    )


class TaintTracker:
    """Tracks session taint labels and enforces Lethal Trifecta Non-Interference."""

    def __init__(self, session_id: str, approver_pubkey: bytes | None = None) -> None:
        self._session_id = session_id
        self._approver_pubkey = approver_pubkey
        self._max_conf = Confidentiality.PUBLIC
        self._has_untrusted = False
        self._sources: set[str] = set()

    def observe(self, label: TaintLabel) -> None:
        """Propagate a new artifact's taint label into the session watermark."""
        if _CONF_RANK[label.confidentiality] > _CONF_RANK[self._max_conf]:
            self._max_conf = label.confidentiality
        if label.untrusted_origin:
            self._has_untrusted = True
        self._sources.add(label.source_id)

    @property
    def is_lethal_trifecta(self) -> bool:
        """True when session holds both SECRET data and untrusted external input."""
        return self._max_conf == Confidentiality.SECRET and self._has_untrusted

    @property
    def max_confidentiality(self) -> Confidentiality:
        """Return current confidentiality high-watermark."""
        return self._max_conf

    def check_egress_sink(
        self,
        sink: str,
        approval: DeclassificationApproval | None = None,
    ) -> tuple[bool, str]:
        """Enforce fail-closed egress denial when Lethal Trifecta holds."""
        if sink not in EXTERNAL_EGRESS_SINKS:
            return True, "internal_sink"
        if not self.is_lethal_trifecta:
            return True, "no_trifecta"
        if approval is not None and self._approver_pubkey is not None:
            try:
                pub = bytes.fromhex(approval.signer_pubkey_hex)
                sig = bytes.fromhex(approval.signature_hex)
            except ValueError:
                return False, "invalid_declassification_hex"
            if (
                pub == self._approver_pubkey
                and approval.session_id == self._session_id
                and approval.sink == sink
                and verify(pub, approval.unsigned_payload(), sig)
            ):
                return True, "declassified_with_signature"
        return False, "lethal_trifecta_blocked"

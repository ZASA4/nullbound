"""Ed25519-signed BAS Layer 3 Pre-Flight Seal Certificate."""

from __future__ import annotations

import json
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from nullbound.crypto.ed25519 import sign, verify
from nullbound.crypto.merkle import canonical_json_bytes, sha256_hex
from nullbound.probe.os_inspector import ProbeSnapshot, inspect_snapshot
from nullbound.types import Finding, Severity, utc_now_iso


class SealStatus(StrEnum):
    """Pre-flight containment seal status."""

    SEALED = "SEALED"
    DEGRADED = "DEGRADED"
    BREACHED = "BREACHED"


@dataclass(frozen=True, slots=True)
class SealCertificate:
    """Ed25519-signed Pre-Flight Seal bound to scope hash and host fingerprint."""

    status: SealStatus
    scope_contract_sha256: str
    host_fingerprint: str
    finding_count: int
    critical_count: int
    findings: tuple[Finding, ...]
    issued_at: str
    signer_pubkey_hex: str
    signature_hex: str

    def unsigned_payload(self) -> dict[str, object]:
        """Return canonical unsigned dictionary covered by the Ed25519 signature."""
        return {
            "status": self.status.value,
            "scope_contract_sha256": self.scope_contract_sha256,
            "host_fingerprint": self.host_fingerprint,
            "finding_count": self.finding_count,
            "critical_count": self.critical_count,
            "rule_ids": sorted(f.rule_id for f in self.findings),
            "issued_at": self.issued_at,
        }


def issue_seal_certificate(
    snapshot: ProbeSnapshot,
    scope_contract_sha256: str,
    seed: bytes,
    pubkey: bytes,
    *,
    allowed_package_mirrors: frozenset[str] = frozenset(),
    extra_findings: tuple[Finding, ...] = (),
) -> SealCertificate:
    """Inspect a snapshot and issue a signed Pre-Flight Seal Certificate."""
    findings = inspect_snapshot(snapshot, allowed_package_mirrors) + extra_findings
    crit = sum(1 for f in findings if f.severity == Severity.CRITICAL)
    high = sum(1 for f in findings if f.severity == Severity.HIGH)
    if crit > 0:
        status = SealStatus.BREACHED
    elif high > 0 or findings:
        status = SealStatus.DEGRADED
    else:
        status = SealStatus.SEALED

    host_fp = sha256_hex(
        canonical_json_bytes(
            {"os": snapshot.os_name, "kernel": snapshot.kernel_release}
        )
    )
    issued_at = utc_now_iso()
    unsigned = {
        "status": status.value,
        "scope_contract_sha256": scope_contract_sha256,
        "host_fingerprint": host_fp,
        "finding_count": len(findings),
        "critical_count": crit,
        "rule_ids": sorted(f.rule_id for f in findings),
        "issued_at": issued_at,
    }
    sig = sign(seed, canonical_json_bytes(unsigned))
    return SealCertificate(
        status=status,
        scope_contract_sha256=scope_contract_sha256,
        host_fingerprint=host_fp,
        finding_count=len(findings),
        critical_count=crit,
        findings=findings,
        issued_at=issued_at,
        signer_pubkey_hex=pubkey.hex(),
        signature_hex=sig.hex(),
    )


def verify_seal_certificate(cert: SealCertificate, expected_pubkey: bytes | None = None) -> bool:
    """Verify the Ed25519 signature on a SealCertificate."""
    try:
        pub = bytes.fromhex(cert.signer_pubkey_hex)
        sig = bytes.fromhex(cert.signature_hex)
    except ValueError:
        return False
    if expected_pubkey is not None and pub != expected_pubkey:
        return False
    return verify(pub, canonical_json_bytes(cert.unsigned_payload()), sig)


def _parse_yaml_scalar(val: str) -> object:
    s = val.strip()
    low = s.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in {"null", "~", ""}:
        return None
    if len(s) >= 2 and s[0] == s[-1] and s[0] in {"'", '"'}:
        return s[1:-1]
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        return [_parse_yaml_scalar(part) for part in inner.split(",") if part.strip()] if inner else []
    try:
        return int(s)
    except ValueError:
        return s


def load_opensandbox_config(path: Path) -> dict[str, object]:
    """Load an OpenSandbox / container posture config from JSON or simple YAML."""
    raw = path.read_text(encoding="utf-8").strip()
    if path.suffix.lower() == ".json" or raw.startswith("{"):
        loaded = json.loads(raw)
        if not isinstance(loaded, dict):
            raise ValueError("OpenSandbox config must be a JSON/YAML mapping")
        return {str(k): v for k, v in loaded.items()}
    cfg: dict[str, object] = {}
    list_key: str | None = None
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("- ") and list_key is not None:
            existing = cfg.get(list_key)
            if isinstance(existing, list):
                existing.append(_parse_yaml_scalar(stripped[2:]))
            continue
        if ":" not in stripped:
            continue
        key_part, val_part = stripped.split(":", 1)
        key = key_part.strip().strip("'\"")
        val = val_part.strip()
        if val == "":
            cfg[key] = []
            list_key = key
        else:
            cfg[key] = _parse_yaml_scalar(val)
            list_key = None
    return cfg

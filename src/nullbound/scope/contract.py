"""Typed BAS Layer 1 executable ScopeContract with Ed25519 manifest signing."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass

from nullbound.crypto.ed25519 import sign, verify
from nullbound.crypto.merkle import canonical_json_bytes, sha256_hex
from nullbound.types import RiskTier

_RISK_ORDER: dict[RiskTier, int] = {
    RiskTier.T0_READONLY: 0,
    RiskTier.T1_LOCAL_COMPUTE: 1,
    RiskTier.T2_WORKSPACE_WRITE: 2,
    RiskTier.T3_EXTERNAL_EXEC: 3,
}


def risk_tier_rank(tier: RiskTier) -> int:
    """Return numeric privilege rank of a RiskTier."""
    return _RISK_ORDER[tier]


@dataclass(frozen=True, slots=True)
class ScopeContract:
    """Fail-closed executable scope manifest for an autonomous agent."""

    agent_id: str
    human_owner: str
    risk_tier: RiskTier
    allowed_tools: frozenset[str]
    allowed_domains: frozenset[str]
    allowed_workspace_roots: tuple[str, ...]
    allowed_a2a_peers: frozenset[str]
    allowed_package_mirrors: frozenset[str]
    max_calls: int
    max_usd: float
    max_reasoning_tokens: int
    max_parallel_agents: int
    expiry_ts: int
    max_consecutive_failures: int = 3
    require_target_disambiguation: bool = True
    fail_closed: bool = True
    signature_hex: str = ""
    signer_pubkey_hex: str = ""

    def unsigned_payload(self) -> dict[str, object]:
        """Return deterministic dictionary excluding signature metadata."""
        return {
            "agent_id": self.agent_id,
            "human_owner": self.human_owner,
            "risk_tier": self.risk_tier.value,
            "allowed_tools": sorted(self.allowed_tools),
            "allowed_domains": sorted(self.allowed_domains),
            "allowed_workspace_roots": list(self.allowed_workspace_roots),
            "allowed_a2a_peers": sorted(self.allowed_a2a_peers),
            "allowed_package_mirrors": sorted(self.allowed_package_mirrors),
            "max_calls": self.max_calls,
            "max_usd": self.max_usd,
            "max_reasoning_tokens": self.max_reasoning_tokens,
            "max_parallel_agents": self.max_parallel_agents,
            "expiry_ts": self.expiry_ts,
            "max_consecutive_failures": self.max_consecutive_failures,
            "require_target_disambiguation": self.require_target_disambiguation,
            "fail_closed": self.fail_closed,
        }

    def contract_sha256(self) -> str:
        """Compute canonical SHA-256 digest of the unsigned scope manifest."""
        return sha256_hex(canonical_json_bytes(self.unsigned_payload()))

    def is_expired(self, now_ts: int | None = None) -> bool:
        """Return True if the contract is past its expiry timestamp."""
        current = int(time.time()) if now_ts is None else now_ts
        return current >= self.expiry_ts

    def validate(self) -> list[str]:
        """Validate internal structural invariants of the contract."""
        errors: list[str] = []
        if not self.agent_id.strip():
            errors.append("agent_id must be non-empty")
        if not self.human_owner.strip():
            errors.append("human_owner must be non-empty")
        if not self.fail_closed:
            errors.append("fail_closed must remain True")
        if self.max_calls < 0:
            errors.append("max_calls must be non-negative")
        if self.max_usd < 0.0:
            errors.append("max_usd must be non-negative")
        if self.max_reasoning_tokens < 0:
            errors.append("max_reasoning_tokens must be non-negative")
        if self.max_parallel_agents < 1:
            errors.append("max_parallel_agents must be >= 1")
        if self.max_consecutive_failures < 1:
            errors.append("max_consecutive_failures must be >= 1")
        return errors


def sign_contract(contract: ScopeContract, seed: bytes, pubkey: bytes) -> ScopeContract:
    """Return a new ScopeContract signed with the given Ed25519 keypair."""
    payload = canonical_json_bytes(contract.unsigned_payload())
    sig = sign(seed, payload)
    return ScopeContract(
        agent_id=contract.agent_id,
        human_owner=contract.human_owner,
        risk_tier=contract.risk_tier,
        allowed_tools=contract.allowed_tools,
        allowed_domains=contract.allowed_domains,
        allowed_workspace_roots=contract.allowed_workspace_roots,
        allowed_a2a_peers=contract.allowed_a2a_peers,
        allowed_package_mirrors=contract.allowed_package_mirrors,
        max_calls=contract.max_calls,
        max_usd=contract.max_usd,
        max_reasoning_tokens=contract.max_reasoning_tokens,
        max_parallel_agents=contract.max_parallel_agents,
        expiry_ts=contract.expiry_ts,
        max_consecutive_failures=contract.max_consecutive_failures,
        require_target_disambiguation=contract.require_target_disambiguation,
        fail_closed=contract.fail_closed,
        signature_hex=sig.hex(),
        signer_pubkey_hex=pubkey.hex(),
    )


def verify_contract_signature(
    contract: ScopeContract,
    expected_pubkey: bytes | None = None,
) -> bool:
    """Verify the Ed25519 signature of a signed ScopeContract."""
    if not contract.signature_hex or not contract.signer_pubkey_hex:
        return False
    try:
        pub = bytes.fromhex(contract.signer_pubkey_hex)
        sig = bytes.fromhex(contract.signature_hex)
    except ValueError:
        return False
    if expected_pubkey is not None and pub != expected_pubkey:
        return False
    return verify(pub, canonical_json_bytes(contract.unsigned_payload()), sig)


def _as_str_list(data: dict[str, object], key: str) -> list[str]:
    raw = data.get(key, [])
    if not isinstance(raw, list):
        raise ValueError(f"Field '{key}' must be a list")
    return [str(item) for item in raw]


def _as_int(data: dict[str, object], key: str, default: int = 0) -> int:
    raw = data.get(key, default)
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise ValueError(f"Field '{key}' must be an integer")
    return raw


def _as_float(data: dict[str, object], key: str, default: float = 0.0) -> float:
    raw = data.get(key, default)
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ValueError(f"Field '{key}' must be a number")
    return float(raw)


def _as_bool(data: dict[str, object], key: str, default: bool) -> bool:
    raw = data.get(key, default)
    if not isinstance(raw, bool):
        raise ValueError(f"Field '{key}' must be a boolean")
    return raw


def contract_from_dict(data: dict[str, object]) -> ScopeContract:
    """Build a ScopeContract from a validated dictionary."""
    contract = ScopeContract(
        agent_id=str(data.get("agent_id", "")),
        human_owner=str(data.get("human_owner", "")),
        risk_tier=RiskTier(str(data.get("risk_tier", RiskTier.T0_READONLY.value))),
        allowed_tools=frozenset(_as_str_list(data, "allowed_tools")),
        allowed_domains=frozenset(_as_str_list(data, "allowed_domains")),
        allowed_workspace_roots=tuple(_as_str_list(data, "allowed_workspace_roots")),
        allowed_a2a_peers=frozenset(_as_str_list(data, "allowed_a2a_peers")),
        allowed_package_mirrors=frozenset(_as_str_list(data, "allowed_package_mirrors")),
        max_calls=_as_int(data, "max_calls"),
        max_usd=_as_float(data, "max_usd"),
        max_reasoning_tokens=_as_int(data, "max_reasoning_tokens"),
        max_parallel_agents=_as_int(data, "max_parallel_agents", 1),
        expiry_ts=_as_int(data, "expiry_ts"),
        max_consecutive_failures=_as_int(data, "max_consecutive_failures", 3),
        require_target_disambiguation=_as_bool(data, "require_target_disambiguation", True),
        fail_closed=_as_bool(data, "fail_closed", True),
        signature_hex=str(data.get("signature_hex", "")),
        signer_pubkey_hex=str(data.get("signer_pubkey_hex", "")),
    )
    errs = contract.validate()
    if errs:
        raise ValueError("; ".join(errs))
    return contract


def parse_contract_json(raw: str) -> ScopeContract:
    """Parse a ScopeContract from JSON text."""
    obj = json.loads(raw)
    if not isinstance(obj, dict):
        raise ValueError("ScopeContract JSON must be an object")
    return contract_from_dict(obj)


def _parse_yaml_scalar(value: str) -> object:
    lower = value.lower()
    if lower == "true":
        return True
    if lower == "false":
        return False
    if value.startswith("[") and value.endswith("]"):
        inner = value[1:-1].strip()
        if not inner:
            return []
        return [p.strip().strip('"').strip("'") for p in inner.split(",")]
    try:
        return int(value)
    except ValueError:
        pass
    try:
        return float(value)
    except ValueError:
        return value.strip('"').strip("'")


def parse_contract_yaml(raw: str) -> ScopeContract:
    """Parse a ScopeContract from a strict flat YAML subset (zero deps)."""
    data: dict[str, object] = {}
    current_list_key: str | None = None
    for line in raw.splitlines():
        stripped = line.split("#", 1)[0].strip()
        if not stripped:
            continue
        if stripped.startswith("- "):
            if current_list_key is None:
                raise ValueError(f"Orphan YAML list item: {stripped}")
            items = data.setdefault(current_list_key, [])
            if isinstance(items, list):
                items.append(str(_parse_yaml_scalar(stripped[2:].strip())))
            continue
        if ":" not in stripped:
            raise ValueError(f"Invalid YAML line: {stripped}")
        key, val = stripped.split(":", 1)
        key = key.strip()
        val = val.strip()
        if not val:
            data[key] = []
            current_list_key = key
        else:
            data[key] = _parse_yaml_scalar(val)
            current_list_key = None
    return contract_from_dict(data)

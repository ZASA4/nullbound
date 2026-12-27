"""Offline-verifiable monotonically attenuable capabilities and Sealed Action Intent."""

from __future__ import annotations

import hashlib
import hmac
import os
import time
from dataclasses import dataclass

from nullbound.crypto.ed25519 import sign, verify
from nullbound.crypto.merkle import canonical_json_bytes, sha256_hex


@dataclass(frozen=True, slots=True)
class CapabilityCaveat:
    """Single monotonic attenuation hop appended to a capability chain."""

    allowed_tools: frozenset[str]
    path_prefix: str
    max_calls: int
    max_usd: float
    expiry_ts: int
    no_egress: bool = True

    def to_dict(self) -> dict[str, object]:
        """Serialize caveat canonically."""
        return {
            "allowed_tools": sorted(self.allowed_tools),
            "path_prefix": self.path_prefix,
            "max_calls": self.max_calls,
            "max_usd": self.max_usd,
            "expiry_ts": self.expiry_ts,
            "no_egress": self.no_egress,
        }


@dataclass(frozen=True, slots=True)
class CapabilityToken:
    """HMAC-chained capability token anchored to an Ed25519 root and human owner."""

    token_id: str
    agent_id: str
    human_owner: str
    scope_hash: str
    caveats: tuple[CapabilityCaveat, ...]
    root_sig_hex: str
    root_pubkey_hex: str
    mac_hex: str


@dataclass(frozen=True, slots=True)
class SealedActionIntent:
    """Single-use sealed action intent binding tool, canonical params, and precondition."""

    nonce: str
    tool_name: str
    params_sha256: str
    precondition_hash: str
    digest_sha256: str


def seal_action_intent(
    tool_name: str,
    params: dict[str, object],
    precondition_hash: str,
    nonce: str | None = None,
) -> SealedActionIntent:
    """Create a single-use SealedActionIntent binding tool call to preconditions."""
    actual_nonce = os.urandom(16).hex() if nonce is None else nonce
    params_sha = sha256_hex(canonical_json_bytes(params))
    digest = sha256_hex(
        canonical_json_bytes(
            {
                "nonce": actual_nonce,
                "tool": tool_name,
                "params_sha256": params_sha,
                "precondition_hash": precondition_hash,
            }
        )
    )
    return SealedActionIntent(
        nonce=actual_nonce,
        tool_name=tool_name,
        params_sha256=params_sha,
        precondition_hash=precondition_hash,
        digest_sha256=digest,
    )


def _root_payload(
    token_id: str,
    agent_id: str,
    human_owner: str,
    scope_hash: str,
    root_caveat: CapabilityCaveat,
) -> bytes:
    return canonical_json_bytes(
        {
            "token_id": token_id,
            "agent_id": agent_id,
            "human_owner": human_owner,
            "scope_hash": scope_hash,
            "root_caveat": root_caveat.to_dict(),
        }
    )


def _chain_step(prev_mac: bytes, caveat: CapabilityCaveat) -> bytes:
    return hmac.new(prev_mac, canonical_json_bytes(caveat.to_dict()), hashlib.sha256).digest()


def _initial_mac(root_sig: bytes) -> bytes:
    return hashlib.sha256(b"nb-cap-v1:" + root_sig).digest()


def mint_root_token(
    agent_id: str,
    human_owner: str,
    scope_hash: str,
    root_caveat: CapabilityCaveat,
    seed: bytes,
    pubkey: bytes,
    *,
    token_id: str | None = None,
) -> CapabilityToken:
    """Mint an Ed25519-anchored root capability token."""
    tid = os.urandom(12).hex() if token_id is None else token_id
    payload = _root_payload(tid, agent_id, human_owner, scope_hash, root_caveat)
    root_sig = sign(seed, payload)
    mac = _chain_step(_initial_mac(root_sig), root_caveat)
    return CapabilityToken(
        token_id=tid,
        agent_id=agent_id,
        human_owner=human_owner,
        scope_hash=scope_hash,
        caveats=(root_caveat,),
        root_sig_hex=root_sig.hex(),
        root_pubkey_hex=pubkey.hex(),
        mac_hex=mac.hex(),
    )


def attenuate_token(token: CapabilityToken, child_caveat: CapabilityCaveat) -> CapabilityToken:
    """Append a strictly attenuated caveat hop (monotonic only)."""
    parent = token.caveats[-1]
    if not _is_monotonic(parent, child_caveat):
        raise ValueError("Capability attenuation attempted to widen parent bounds")
    new_mac = _chain_step(bytes.fromhex(token.mac_hex), child_caveat)
    return CapabilityToken(
        token_id=token.token_id,
        agent_id=token.agent_id,
        human_owner=token.human_owner,
        scope_hash=token.scope_hash,
        caveats=(*token.caveats, child_caveat),
        root_sig_hex=token.root_sig_hex,
        root_pubkey_hex=token.root_pubkey_hex,
        mac_hex=new_mac.hex(),
    )


def _is_monotonic(parent: CapabilityCaveat, child: CapabilityCaveat) -> bool:
    if not child.allowed_tools.issubset(parent.allowed_tools):
        return False
    p_pref = parent.path_prefix.rstrip("/") or "/"
    c_pref = child.path_prefix.rstrip("/") or "/"
    if p_pref != "/" and c_pref != p_pref and not c_pref.startswith(p_pref + "/"):
        return False
    if child.max_calls > parent.max_calls or child.max_usd > parent.max_usd:
        return False
    if child.expiry_ts > parent.expiry_ts:
        return False
    return not (parent.no_egress and not child.no_egress)


def verify_capability(
    token: CapabilityToken,
    expected_root_pubkey: bytes,
    *,
    tool_name: str,
    target_path: str = "/",
    calls_used: int = 0,
    usd_used: float = 0.0,
    requires_egress: bool = False,
    intent: SealedActionIntent | None = None,
    used_nonces: set[str] | None = None,
    now_ts: int | None = None,
) -> tuple[bool, str]:
    """Verify full root signature, HMAC caveat chain, monotonicity, and intent."""
    if not token.caveats:
        return False, "empty_caveat_chain"
    try:
        pub = bytes.fromhex(token.root_pubkey_hex)
        root_sig = bytes.fromhex(token.root_sig_hex)
        presented_mac = bytes.fromhex(token.mac_hex)
    except ValueError:
        return False, "malformed_hex"
    if pub != expected_root_pubkey:
        return False, "root_pubkey_mismatch"
    payload = _root_payload(
        token.token_id,
        token.agent_id,
        token.human_owner,
        token.scope_hash,
        token.caveats[0],
    )
    if not verify(pub, payload, root_sig):
        return False, "invalid_root_signature"

    mac = _initial_mac(root_sig)
    prev: CapabilityCaveat | None = None
    for caveat in token.caveats:
        if prev is not None and not _is_monotonic(prev, caveat):
            return False, "caveat_widening_detected"
        mac = _chain_step(mac, caveat)
        prev = caveat
    if not hmac.compare_digest(mac, presented_mac):
        return False, "mac_chain_mismatch"

    leaf = token.caveats[-1]
    current = int(time.time()) if now_ts is None else now_ts
    if current >= leaf.expiry_ts:
        return False, "token_expired"
    if tool_name not in leaf.allowed_tools:
        return False, "tool_not_permitted"
    pref = leaf.path_prefix.rstrip("/") or "/"
    norm_target = target_path.rstrip("/") or "/"
    if pref != "/" and norm_target != pref and not norm_target.startswith(pref + "/"):
        return False, "path_outside_prefix"
    if calls_used + 1 > leaf.max_calls:
        return False, "call_limit_exceeded"
    if usd_used > leaf.max_usd:
        return False, "usd_limit_exceeded"
    if leaf.no_egress and requires_egress:
        return False, "egress_forbidden"

    if intent is not None:
        if intent.tool_name != tool_name:
            return False, "intent_tool_mismatch"
        if used_nonces is not None:
            if intent.nonce in used_nonces:
                return False, "intent_replay_detected"
            used_nonces.add(intent.nonce)
    return True, "ok"

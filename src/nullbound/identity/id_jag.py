"""IETF ID-JAG (Draft-06) / XAA / MCP EMA assertion verifier."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass

from nullbound.crypto.ed25519 import verify as ed25519_verify

ID_JAG_GRANT_PROFILE = "urn:ietf:params:oauth:grant-profile:id-jag"
MAX_EMA_TTL_SECONDS = 300


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    pad = "=" * ((4 - len(segment) % 4) % 4)
    return base64.urlsafe_b64decode((segment + pad).encode("ascii"))


@dataclass(frozen=True, slots=True)
class IDJAGPolicy:
    """Verification policy for ID-JAG / XAA / MCP EMA assertions."""

    expected_issuer: str
    expected_audience: str
    expected_tenant: str
    expected_alg: str
    ed25519_pubkey: bytes | None = None
    hs256_secret: bytes | None = None
    issuer_bound_client_id: str = ""
    allowed_actors: frozenset[str] = frozenset()
    max_actor_depth: int = 3
    max_ttl_seconds: int = MAX_EMA_TTL_SECONDS
    require_dpop_cnf: bool = True
    require_cimd: bool = True
    allowed_scopes: frozenset[str] = frozenset()


@dataclass(frozen=True, slots=True)
class IDJAGResult:
    """Result of verifying an ID-JAG assertion token."""

    valid: bool
    reason: str
    subject: str = ""
    issuer: str = ""
    actor_chain: tuple[str, ...] = ()
    scopes: frozenset[str] = frozenset()
    jkt: str = ""


def _fail(reason: str) -> IDJAGResult:
    return IDJAGResult(valid=False, reason=reason)


def _extract_actor_chain(claim: object, max_depth: int) -> tuple[str, ...] | None:
    chain: list[str] = []
    cur: object = claim
    while cur is not None:
        if len(chain) >= max_depth:
            return None
        if not isinstance(cur, dict):
            return None
        sub = cur.get("sub")
        if not isinstance(sub, str) or not sub.strip():
            return None
        chain.append(sub)
        cur = cur.get("act")
    return tuple(chain)


def _validate_cimd(cimd_url: str, expected_client_id: str) -> bool:
    if not cimd_url.startswith("https://"):
        return False
    if ".." in cimd_url or "@" in cimd_url:
        return False
    return cimd_url == expected_client_id if expected_client_id else True


def verify_id_jag(
    token: str,
    policy: IDJAGPolicy,
    *,
    callback_iss: str | None = None,
    presented_client_id: str | None = None,
    dpop_jkt: str | None = None,
    now_ts: int | None = None,
) -> IDJAGResult:
    """Verify an IETF ID-JAG JWT strictly enforcing RFC 9207, DPoP, CIMD, and act."""
    parts = token.split(".")
    if len(parts) != 3:
        return _fail("malformed_jwt")
    try:
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
        payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
        sig = _b64url_decode(parts[2])
    except (ValueError, UnicodeDecodeError):
        return _fail("invalid_jwt_encoding")
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return _fail("invalid_jwt_object")

    alg = header.get("alg")
    if not isinstance(alg, str) or alg.lower() == "none" or alg != policy.expected_alg:
        return _fail("alg_rejected_or_mismatch")

    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    if alg == "EdDSA":
        if policy.ed25519_pubkey is None:
            return _fail("missing_ed25519_pubkey")
        if not ed25519_verify(policy.ed25519_pubkey, signing_input, sig):
            return _fail("invalid_ed25519_signature")
    elif alg == "HS256":
        if policy.hs256_secret is None:
            return _fail("missing_hs256_secret")
        expected = hmac.new(policy.hs256_secret, signing_input, hashlib.sha256).digest()
        if not hmac.compare_digest(expected, sig):
            return _fail("invalid_hs256_signature")
    else:
        return _fail("unsupported_alg")

    grant_profile = payload.get("grant_profile")
    if grant_profile is not None and grant_profile != ID_JAG_GRANT_PROFILE:
        return _fail("invalid_grant_profile")

    iss = payload.get("iss")
    if not isinstance(iss, str) or iss != policy.expected_issuer:
        return _fail("rfc9207_iss_mismatch")
    if callback_iss is not None and callback_iss != iss:
        return _fail("rfc9207_callback_iss_mixup")

    if policy.issuer_bound_client_id:
        azp = payload.get("azp", payload.get("client_id"))
        if azp != policy.issuer_bound_client_id:
            return _fail("sep2352_client_issuer_mismatch")
        if presented_client_id is not None and presented_client_id != policy.issuer_bound_client_id:
            return _fail("sep2352_presented_client_mismatch")

    aud = payload.get("aud")
    if isinstance(aud, list):
        if policy.expected_audience not in aud:
            return _fail("aud_mismatch")
    elif aud != policy.expected_audience:
        return _fail("aud_mismatch")

    sub = payload.get("sub")
    if not isinstance(sub, str) or not sub.strip():
        return _fail("missing_sub")
    tenant = payload.get("tenant")
    if tenant != policy.expected_tenant:
        return _fail("tenant_mismatch")

    iat = payload.get("iat")
    exp = payload.get("exp")
    if isinstance(iat, bool) or not isinstance(iat, int) or isinstance(exp, bool) or not isinstance(exp, int):
        return _fail("invalid_iat_exp")
    current = int(time.time()) if now_ts is None else now_ts
    if exp <= iat or (exp - iat) > policy.max_ttl_seconds:
        return _fail("ttl_exceeds_ema_cap")
    if current < iat - 30 or current >= exp:
        return _fail("token_expired_or_not_yet_valid")

    jkt_val = ""
    if policy.require_dpop_cnf:
        cnf = payload.get("cnf")
        if not isinstance(cnf, dict) or not isinstance(cnf.get("jkt"), str) or not cnf["jkt"]:
            return _fail("missing_dpop_cnf")
        jkt_val = cnf["jkt"]
        if dpop_jkt is None or not hmac.compare_digest(jkt_val, dpop_jkt):
            return _fail("dpop_jkt_mismatch")

    if policy.require_cimd:
        cimd = payload.get("client_id_metadata")
        if not isinstance(cimd, str) or not _validate_cimd(cimd, policy.issuer_bound_client_id):
            return _fail("invalid_cimd")

    raw_scope = payload.get("scope", "")
    scopes = frozenset(raw_scope.split()) if isinstance(raw_scope, str) else frozenset()
    if policy.allowed_scopes and not scopes.issubset(policy.allowed_scopes):
        return _fail("scope_widening_rejected")

    actor_chain: tuple[str, ...] = ()
    if "act" in payload:
        parsed_chain = _extract_actor_chain(payload["act"], policy.max_actor_depth)
        if parsed_chain is None:
            return _fail("invalid_or_deep_act_chain")
        if policy.allowed_actors and any(a not in policy.allowed_actors for a in parsed_chain):
            return _fail("untrusted_act_actor")
        actor_chain = parsed_chain

    return IDJAGResult(
        valid=True,
        reason="ok",
        subject=sub,
        issuer=iss,
        actor_chain=actor_chain,
        scopes=scopes,
        jkt=jkt_val,
    )


def mint_eddsa_id_jag(
    claims: dict[str, object],
    seed: bytes,
    *,
    typ: str = "id-jag+jwt",
) -> str:
    """Create an EdDSA-signed ID-JAG JWT using pure-Python Ed25519."""
    from nullbound.crypto.ed25519 import sign as ed25519_sign

    header = {"alg": "EdDSA", "typ": typ}
    h_b64 = _b64url_encode(json.dumps(header, sort_keys=True, separators=(",", ":")).encode())
    p_b64 = _b64url_encode(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode())
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = ed25519_sign(seed, signing_input)
    return f"{h_b64}.{p_b64}.{_b64url_encode(sig)}"

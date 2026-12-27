"""Canonical JSON and RFC 6962 binary Merkle tree proofs."""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass


def canonical_json(obj: object) -> str:
    """Serialize an object to deterministic compact canonical JSON."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical_json_bytes(obj: object) -> bytes:
    """Serialize an object to canonical UTF-8 JSON bytes."""
    return canonical_json(obj).encode("utf-8")


def sha256_bytes(data: bytes) -> bytes:
    """Return raw SHA-256 digest."""
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    """Return lowercase hexadecimal SHA-256 digest."""
    return hashlib.sha256(data).hexdigest()


def _leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def _node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _largest_power_of_2_less_than(n: int) -> int:
    k = 1
    while (k << 1) < n:
        k <<= 1
    return k


def _mth(leaves: list[bytes]) -> bytes:
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return _leaf_hash(leaves[0])
    k = _largest_power_of_2_less_than(n)
    return _node_hash(_mth(leaves[:k]), _mth(leaves[k:]))


def merkle_root(leaves: list[bytes]) -> bytes:
    """Compute the RFC 6962 Merkle Tree Hash (MTH) over raw leaf payloads."""
    return _mth(leaves)


@dataclass(frozen=True, slots=True)
class MerkleInclusionProof:
    """RFC 6962 inclusion proof for a single leaf index."""

    leaf_index: int
    tree_size: int
    audit_path: tuple[bytes, ...]


@dataclass(frozen=True, slots=True)
class MerkleConsistencyProof:
    """RFC 6962 append-only consistency proof between two tree sizes."""

    first_size: int
    second_size: int
    path: tuple[bytes, ...]


def _path(index: int, leaves: list[bytes]) -> list[bytes]:
    n = len(leaves)
    if n <= 1:
        return []
    k = _largest_power_of_2_less_than(n)
    if index < k:
        return [*_path(index, leaves[:k]), _mth(leaves[k:])]
    return [*_path(index - k, leaves[k:]), _mth(leaves[:k])]


def inclusion_proof(leaves: list[bytes], leaf_index: int) -> MerkleInclusionProof:
    """Generate an RFC 6962 inclusion proof for `leaf_index`."""
    n = len(leaves)
    if leaf_index < 0 or leaf_index >= n:
        raise ValueError(f"leaf_index {leaf_index} out of range for size {n}")
    return MerkleInclusionProof(
        leaf_index=leaf_index,
        tree_size=n,
        audit_path=tuple(_path(leaf_index, leaves)),
    )


def verify_inclusion_proof(
    leaf_data: bytes,
    proof: MerkleInclusionProof,
    expected_root: bytes,
) -> bool:
    """Verify an RFC 6962 inclusion proof against `expected_root`."""
    if proof.tree_size <= 0 or proof.leaf_index < 0 or proof.leaf_index >= proof.tree_size:
        return False
    if len(expected_root) != 32:
        return False
    fn = proof.leaf_index
    sn = proof.tree_size - 1
    r = _leaf_hash(leaf_data)
    for p in proof.audit_path:
        if len(p) != 32 or sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            r = _node_hash(p, r)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            r = _node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and hmac.compare_digest(r, expected_root)


def _subproof(m: int, leaves: list[bytes], b: bool) -> list[bytes]:
    n = len(leaves)
    if m == n:
        return [] if b else [_mth(leaves)]
    k = _largest_power_of_2_less_than(n)
    if m <= k:
        return [*_subproof(m, leaves[:k], b), _mth(leaves[k:])]
    return [*_subproof(m - k, leaves[k:], False), _mth(leaves[:k])]


def consistency_proof(leaves: list[bytes], first_size: int) -> MerkleConsistencyProof:
    """Generate an RFC 6962 consistency proof from `first_size` to `len(leaves)`."""
    second_size = len(leaves)
    if first_size < 0 or first_size > second_size:
        raise ValueError("first_size must satisfy 0 <= first_size <= len(leaves)")
    if first_size == 0 or first_size == second_size:
        return MerkleConsistencyProof(first_size=first_size, second_size=second_size, path=())
    return MerkleConsistencyProof(
        first_size=first_size,
        second_size=second_size,
        path=tuple(_subproof(first_size, leaves, True)),
    )


def verify_consistency_proof(
    first_root: bytes,
    second_root: bytes,
    proof: MerkleConsistencyProof,
) -> bool:
    """Verify an RFC 6962 consistency proof between two tree roots."""
    first = proof.first_size
    second = proof.second_size
    if first < 0 or first > second or len(first_root) != 32 or len(second_root) != 32:
        return False
    if first == 0:
        return hmac.compare_digest(first_root, hashlib.sha256(b"").digest())
    if first == second:
        return len(proof.path) == 0 and hmac.compare_digest(first_root, second_root)
    if not proof.path:
        return False
    path = list(proof.path)
    is_pow2 = (first & (first - 1)) == 0
    if is_pow2:
        path = [first_root, *path]
    fn = first - 1
    sn = second - 1
    while (fn & 1) == 1:
        fn >>= 1
        sn >>= 1
    fr = path[0]
    sr = path[0]
    if len(fr) != 32:
        return False
    for c in path[1:]:
        if len(c) != 32 or sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            fr = _node_hash(c, fr)
            sr = _node_hash(c, sr)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = _node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return (
        sn == 0
        and hmac.compare_digest(fr, first_root)
        and hmac.compare_digest(sr, second_root)
    )

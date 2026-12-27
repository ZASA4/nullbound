"""Zero-dependency cryptographic primitives for NullBound."""

from nullbound.crypto.ed25519 import generate_keypair, public_key_from_seed, sign, verify
from nullbound.crypto.merkle import (
    MerkleConsistencyProof,
    MerkleInclusionProof,
    canonical_json,
    canonical_json_bytes,
    consistency_proof,
    inclusion_proof,
    merkle_root,
    sha256_bytes,
    sha256_hex,
    verify_consistency_proof,
    verify_inclusion_proof,
)

__all__ = [
    "MerkleConsistencyProof",
    "MerkleInclusionProof",
    "canonical_json",
    "canonical_json_bytes",
    "consistency_proof",
    "generate_keypair",
    "inclusion_proof",
    "merkle_root",
    "public_key_from_seed",
    "sha256_bytes",
    "sha256_hex",
    "sign",
    "verify",
    "verify_consistency_proof",
    "verify_inclusion_proof",
]

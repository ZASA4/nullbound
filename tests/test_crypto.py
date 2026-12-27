"""Tests for pure-Python RFC 8032 Ed25519 and RFC 6962 Merkle proofs."""

from __future__ import annotations

import unittest

from nullbound.crypto.ed25519 import _L, generate_keypair, public_key_from_seed, sign, verify
from nullbound.crypto.merkle import (
    canonical_json,
    consistency_proof,
    inclusion_proof,
    merkle_root,
    verify_consistency_proof,
    verify_inclusion_proof,
)

# Official RFC 8032 Section 7.1 test vectors (vectors 1, 2, 3)
_VECTORS: tuple[tuple[str, str, str, str], ...] = (
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
)

_TORSION_POINTS: tuple[str, ...] = (
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
)


class CryptoTests(unittest.TestCase):
    """Verify Ed25519 RFC 8032 compliance, malleability rejection, and Merkle proofs."""

    def test_rfc8032_vectors_1_2_3(self) -> None:
        for seed_hex, pub_hex, msg_hex, sig_hex in _VECTORS:
            seed = bytes.fromhex(seed_hex)
            expected_pub = bytes.fromhex(pub_hex)
            msg = bytes.fromhex(msg_hex)
            expected_sig = bytes.fromhex(sig_hex)
            pub = public_key_from_seed(seed)
            self.assertEqual(pub, expected_pub)
            sig = sign(seed, msg)
            self.assertEqual(sig, expected_sig)
            self.assertTrue(verify(pub, msg, sig))

    def test_reject_malleability_and_bit_tamper(self) -> None:
        seed, pub = generate_keypair()
        msg = b"nullbound-attestation"
        sig = sign(seed, msg)
        self.assertTrue(verify(pub, msg, sig))

        # S + L malleability rejection
        s_val = int.from_bytes(sig[32:], "little")
        malleated = sig[:32] + (s_val + _L).to_bytes(32, "little")
        self.assertFalse(verify(pub, msg, malleated))

        # 1-bit flip in message
        self.assertFalse(verify(pub, b"nullbound-attestatioo", sig))
        # 1-bit flip in signature
        bad_sig = bytearray(sig)
        bad_sig[0] ^= 0x01
        self.assertFalse(verify(pub, msg, bytes(bad_sig)))

    def test_reject_small_order_torsion_points(self) -> None:
        for hex_pt in _TORSION_POINTS:
            pt = bytes.fromhex(hex_pt)
            forged = pt + (0).to_bytes(32, "little")
            self.assertFalse(verify(pt, b"x", forged))

    def test_canonical_json_determinism(self) -> None:
        self.assertEqual(
            canonical_json({"b": 2, "a": [1, {"d": 4, "c": 3}]}),
            '{"a":[1,{"c":3,"d":4}],"b":2}',
        )

    def test_merkle_inclusion_and_consistency_64_leaves(self) -> None:
        leaves = [f"leaf-{i}".encode() for i in range(64)]
        root_64 = merkle_root(leaves)
        for idx in (0, 1, 7, 31, 32, 47, 63):
            proof = inclusion_proof(leaves, idx)
            self.assertTrue(verify_inclusion_proof(leaves[idx], proof, root_64))
            self.assertFalse(verify_inclusion_proof(b"tampered", proof, root_64))

        for m in (1, 2, 3, 7, 8, 15, 16, 23, 32, 49, 63, 64):
            first_root = merkle_root(leaves[:m])
            cproof = consistency_proof(leaves, m)
            self.assertTrue(verify_consistency_proof(first_root, root_64, cproof))
            wrong_root = bytes([first_root[0] ^ 0xFF]) + first_root[1:]
            self.assertFalse(verify_consistency_proof(wrong_root, root_64, cproof))

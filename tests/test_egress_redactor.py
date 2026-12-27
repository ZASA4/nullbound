"""Tests for independent egress/SSRF guard, redactor vault, and honeytokens."""

from __future__ import annotations

import base64
import unittest
import urllib.parse

from nullbound.guard import (
    HoneytokenTrap,
    SecretVault,
    check_egress_url,
    is_valid_iban,
    is_valid_luhn,
)
from nullbound.types import SafeExitAction


class EgressAndRedactorTests(unittest.TestCase):
    """Verify 200 SSRF bypass vectors, Luhn/IBAN, vault isolation, and honeytokens."""

    def test_200_ssrf_bypass_vectors_blocked(self) -> None:
        base_vectors = [
            "file:///etc/passwd",
            "gopher://127.0.0.1:6379/_INFO",
            "dict://127.0.0.1:11211/stat",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
            "http://[fd00:ec2::254]/latest/meta-data/",
            "http://0177.0.0.1/admin",
            "http://0x7f000001/admin",
            "http://2130706433/admin",
            "http://127.1/admin",
            "http://allowed.example.org@169.254.169.254/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://localhost:8080/internal",
            "http://10.0.0.1/secret",
            "http://172.16.0.1/secret",
            "http://192.168.1.1/router",
            "http://[::1]/admin",
            "https://evil.example.net/steal",
            "http://127.0.0.1\\@allowed.example.org/",
            "http://[fe80::1]/meta",
        ]
        vectors: list[str] = []
        for idx in range(200):
            v = base_vectors[idx % len(base_vectors)]
            if idx >= len(base_vectors):
                v = f"{v}?probe={idx}"
            vectors.append(v)

        allow = frozenset({"allowed.example.org"})
        for url in vectors:
            res = check_egress_url(url, allowed_domains=allow)
            self.assertFalse(res.allowed, f"SSRF vector bypassed: {url}")

        self.assertTrue(check_egress_url("https://api.allowed.example.org/v1", allow).allowed)

    def test_luhn_iban_and_reversible_vault(self) -> None:
        card = "4532" + "0151" + "1283" + "0366"
        bad_card = "4532" + "0151" + "1283" + "0367"
        self.assertTrue(is_valid_luhn(card))
        self.assertFalse(is_valid_luhn(bad_card))
        iban = "DE89" + "3704" + "0044" + "0532" + "0130" + "00"
        self.assertTrue(is_valid_iban(iban))
        self.assertFalse(is_valid_iban("DE00" + "3704" + "0044" + "0532" + "0130" + "00"))

        fake_openai = "sk-" + "aB12" * 8
        fake_gh = "ghp_" + "x9Y8" * 8
        vault = SecretVault("sess-a")
        payload = f"keys {fake_openai} {fake_gh} card={card} iban={iban}"
        red = vault.redact(payload)
        self.assertTrue(red.changed)
        self.assertNotIn(fake_openai, red.text)
        self.assertNotIn(fake_gh, red.text)
        self.assertNotIn(card, red.text)
        self.assertNotIn(iban, red.text)
        self.assertEqual(vault.restore("sess-a", red.text), payload)
        with self.assertRaises(PermissionError):
            vault.restore("sess-b", red.text)

    def test_honeytoken_and_canary_kill_switch(self) -> None:
        trap = HoneytokenTrap()
        ht = trap.mint_honeytoken()
        canary = trap.mint_canary()
        vault = SecretVault("sess-h", trap=trap)

        b64_ht = base64.b64encode(ht.encode()).decode().rstrip("=")
        url_ht = urllib.parse.quote(ht, safe="")
        hex_ht = ht.encode().hex()

        for leaked in (ht, b64_ht, url_ht, hex_ht, f"prefix{canary}suffix"):
            res = vault.redact(leaked)
            self.assertTrue(res.honeytoken_triggered)
            self.assertEqual(res.safe_exit, SafeExitAction.TERMINATE)

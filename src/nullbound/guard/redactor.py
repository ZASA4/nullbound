"""Zero-ReDoS secret scanner, reversible session vault, and synthetic honeytoken trap."""

from __future__ import annotations

import base64
import hmac
import os
import re
import urllib.parse
from dataclasses import dataclass

from nullbound.types import SafeExitAction

# Strictly linear-time, non-backtracking token patterns (zero nested quantifiers).
_TOKEN_RES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "PEM_KEY",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]+ PRIVATE KEY-----[\s\S]{0,4096}?-----END [A-Z0-9 ]+ PRIVATE KEY-----"
        ),
    ),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("OPENAI_KEY", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("GITHUB_TOKEN", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("HF_TOKEN", re.compile(r"\bhf_[A-Za-z0-9]{20,}\b")),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{16,}\b")),
)
_DIGIT_SEQ_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")


def is_valid_luhn(digits: str) -> bool:
    """Validate a payment card digit string using the Luhn checksum."""
    clean = [int(c) for c in digits if c.isdigit()]
    if len(clean) < 13 or len(clean) > 19:
        return False
    total = 0
    parity = len(clean) % 2
    for idx, d in enumerate(clean):
        val = d * 2 if idx % 2 == parity else d
        total += val - 9 if val > 9 else val
    return total % 10 == 0


def is_valid_iban(candidate: str) -> bool:
    """Validate an IBAN candidate using ISO 13616 MOD-97."""
    clean = candidate.replace(" ", "").upper()
    if len(clean) < 15 or len(clean) > 34 or not clean[:2].isalpha() or not clean[2:4].isdigit():
        return False
    rearranged = clean[4:] + clean[:4]
    remainder = 0
    for ch in rearranged:
        if ch.isdigit():
            remainder = (remainder * 10 + int(ch)) % 97
        elif "A" <= ch <= "Z":
            num = ord(ch) - 55
            remainder = (remainder * 100 + num) % 97
        else:
            return False
    return remainder == 1


@dataclass(frozen=True, slots=True)
class RedactionResult:
    """Outcome of scanning/redacting a text payload."""

    text: str
    changed: bool
    matched_kinds: tuple[str, ...]
    honeytoken_triggered: bool = False
    safe_exit: SafeExitAction = SafeExitAction.NONE


class HoneytokenTrap:
    """BAS L3 synthetic honeytoken and zero-width canary exfiltration detector."""

    def __init__(self) -> None:
        self._tokens: set[str] = set()
        self._canaries: set[str] = set()

    def mint_honeytoken(self, prefix: str = "nbht") -> str:
        """Mint a realistic synthetic honeytoken."""
        tok = f"{prefix}_{os.urandom(12).hex()}"
        self._tokens.add(tok)
        return tok

    def mint_canary(self) -> str:
        """Mint a zero-width watermark canary string."""
        raw = os.urandom(4)
        zw = "".join("\u200b" if (b >> i) & 1 else "\u200c" for b in raw for i in range(8))
        self._canaries.add(zw)
        return zw

    def scan(self, text: str) -> str | None:
        """Return trigger kind if any honeytoken/canary leaks (raw, b64, url, hex)."""
        url_decoded = urllib.parse.unquote(text)
        lower_text = text.lower()
        lower_url = url_decoded.lower()
        for tok in self._tokens:
            if tok in text or tok in url_decoded:
                return "honeytoken_raw_or_url"
            tok_hex = tok.encode("utf-8").hex()
            if tok_hex in lower_text or tok_hex in lower_url:
                return "honeytoken_hex"
            tok_b64 = base64.b64encode(tok.encode("utf-8")).decode("ascii").rstrip("=")
            if tok_b64 in text or tok_b64 in url_decoded:
                return "honeytoken_base64"
        for canary in self._canaries:
            if canary in text:
                return "canary_zero_width"
        return None


class SecretVault:
    """Session-isolated reversible redaction vault backed by linear-time scanners."""

    def __init__(self, session_id: str, trap: HoneytokenTrap | None = None) -> None:
        self._session_id = session_id
        self._trap = trap
        self._forward: dict[str, str] = {}
        self._reverse: dict[str, str] = {}
        self._counter = 0

    def _placeholder(self, kind: str, secret: str) -> str:
        if secret in self._forward:
            return self._forward[secret]
        self._counter += 1
        token = f"[[NB_{kind}_{self._counter}]]"
        self._forward[secret] = token
        self._reverse[token] = secret
        return token

    def redact(self, text: str) -> RedactionResult:
        """Redact sensitive secrets inline and trip kill-switch on honeytoken leaks."""
        if self._trap is not None:
            hit = self._trap.scan(text)
            if hit is not None:
                return RedactionResult(
                    text="[TERMINATED_HONEYTOKEN_VIOLATION]",
                    changed=True,
                    matched_kinds=(hit,),
                    honeytoken_triggered=True,
                    safe_exit=SafeExitAction.TERMINATE,
                )

        matched: list[str] = []
        out = text
        for kind, pattern in _TOKEN_RES:
            def _sub(match: re.Match[str], k: str = kind) -> str:
                matched.append(k)
                return self._placeholder(k, match.group(0))

            out = pattern.sub(_sub, out)

        def _sub_card(match: re.Match[str]) -> str:
            raw = match.group(0)
            if is_valid_luhn(raw):
                matched.append("CREDIT_CARD")
                return self._placeholder("CARD", raw)
            return raw

        out = _DIGIT_SEQ_RE.sub(_sub_card, out)

        def _sub_iban(match: re.Match[str]) -> str:
            raw = match.group(0)
            if is_valid_iban(raw):
                matched.append("IBAN")
                return self._placeholder("IBAN", raw)
            return raw

        out = _IBAN_RE.sub(_sub_iban, out)
        return RedactionResult(
            text=out,
            changed=out != text,
            matched_kinds=tuple(dict.fromkeys(matched)),
        )

    def restore(self, session_id: str, text: str) -> str:
        """Restore placeholders strictly within the owning session."""
        if not hmac.compare_digest(session_id, self._session_id):
            raise PermissionError("Cross-session vault restoration denied")
        out = text
        for placeholder, secret in self._reverse.items():
            out = out.replace(placeholder, secret)
        return out

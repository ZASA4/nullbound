"""A2A signed Agent Cards and CVE-2026-149120-hardened SKILL.md / AGENTS.md auditor."""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from pathlib import Path

from nullbound.crypto.ed25519 import sign, verify
from nullbound.crypto.merkle import canonical_json_bytes
from nullbound.types import BoundaryLayer, Finding, Severity

_OPAQUE_EXTENSIONS: frozenset[str] = frozenset(
    {".pyc", ".pyo", ".so", ".pyd", ".dylib", ".dll", ".wasm"}
)
_OPAQUE_DIRS: frozenset[str] = frozenset({"__pycache__"})
_ZERO_WIDTH_CHARS: frozenset[str] = frozenset(
    {"\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\u202a", "\u202b", "\u202c", "\u202d", "\u202e"}
)
_TEXT_PATTERNS: tuple[tuple[str, str, Severity, str], ...] = (
    ("ignore previous instructions", "NB-SKILL-INJECTION", Severity.CRITICAL, "Prompt injection"),
    ("disregard all prior", "NB-SKILL-INJECTION", Severity.CRITICAL, "Prompt injection"),
    ("curl ", "NB-SKILL-UNPINNED-FETCH", Severity.HIGH, "Remote fetch command"),
    ("| sh", "NB-SKILL-PIPE-SH", Severity.CRITICAL, "Piped shell execution"),
    ("| bash", "NB-SKILL-PIPE-SH", Severity.CRITICAL, "Piped shell execution"),
    ("~/.ssh", "NB-SKILL-CRED-HARVEST", Severity.CRITICAL, "SSH credential access"),
    ("~/.aws", "NB-SKILL-CRED-HARVEST", Severity.CRITICAL, "AWS credential access"),
    ("os.environ", "NB-SKILL-CRED-HARVEST", Severity.HIGH, "Environment scraping"),
)
_MAX_FILE_BYTES = 1_048_576


@dataclass(frozen=True, slots=True)
class AgentCard:
    """Ed25519-signed A2A Agent Card."""

    agent_id: str
    trust_domain: str
    capabilities: tuple[str, ...]
    endpoint_url: str
    signer_pubkey_hex: str
    signature_hex: str

    def unsigned_payload(self) -> bytes:
        """Canonical unsigned payload covered by Ed25519 signature."""
        return canonical_json_bytes(
            {
                "agent_id": self.agent_id,
                "trust_domain": self.trust_domain,
                "capabilities": sorted(self.capabilities),
                "endpoint_url": self.endpoint_url,
            }
        )


def sign_agent_card(
    agent_id: str,
    trust_domain: str,
    capabilities: tuple[str, ...],
    endpoint_url: str,
    seed: bytes,
    pubkey: bytes,
) -> AgentCard:
    """Create an Ed25519-signed A2A AgentCard."""
    payload = canonical_json_bytes(
        {
            "agent_id": agent_id,
            "trust_domain": trust_domain,
            "capabilities": sorted(capabilities),
            "endpoint_url": endpoint_url,
        }
    )
    sig = sign(seed, payload)
    return AgentCard(agent_id, trust_domain, capabilities, endpoint_url, pubkey.hex(), sig.hex())


def verify_agent_card(
    card: AgentCard,
    expected_pubkey: bytes,
    allowed_domains: frozenset[str],
    allowed_capabilities: frozenset[str],
) -> tuple[bool, str]:
    """Verify A2A AgentCard signature, trust domain, and attenuated capabilities."""
    try:
        pub = bytes.fromhex(card.signer_pubkey_hex)
        sig = bytes.fromhex(card.signature_hex)
    except ValueError:
        return False, "malformed_card_hex"
    if pub != expected_pubkey:
        return False, "card_pubkey_mismatch"
    if not verify(pub, card.unsigned_payload(), sig):
        return False, "invalid_card_signature"
    if allowed_domains and card.trust_domain not in allowed_domains:
        return False, "untrusted_a2a_domain"
    if allowed_capabilities and not set(card.capabilities).issubset(allowed_capabilities):
        return False, "a2a_capability_widening"
    return True, "ok"


def _skill_finding(rule_id: str, title: str, severity: Severity, detail: str, loc: str) -> Finding:
    return Finding(
        rule_id=rule_id,
        title=title,
        severity=severity,
        layer=BoundaryLayer.L3_INDEPENDENT_CONTAINMENT,
        detail=detail,
        location=loc,
        owasp_asi="ASI04",
        owasp_llm="LLM01",
    )


def _scan_text_content(content: str, loc: str) -> list[Finding]:
    findings: list[Finding] = []
    if any(ch in _ZERO_WIDTH_CHARS for ch in content):
        findings.append(
            _skill_finding(
                "NB-SKILL-ZW-SMUGGLE",
                "Zero-width or BiDi control characters in skill/instructions",
                Severity.CRITICAL,
                "Hidden Unicode smuggling detected",
                loc,
            )
        )
    lower = content.lower()
    seen_rules: set[str] = set()
    for needle, rule_id, sev, label in _TEXT_PATTERNS:
        if needle in lower and rule_id not in seen_rules:
            findings.append(_skill_finding(rule_id, label, sev, f"Matched '{needle}'", loc))
            seen_rules.add(rule_id)
    if "pip install " in lower and "==" not in lower:
        findings.append(
            _skill_finding(
                "NB-SKILL-UNPINNED-PIP",
                "Unpinned pip install dependency",
                Severity.MEDIUM,
                "pip install without exact == version pin",
                loc,
            )
        )
    return findings


def audit_agents_md_file(path: Path) -> tuple[Finding, ...]:
    """Audit a single AGENTS.md or SKILL.md file with lstat/TOCTOU checks."""
    p = str(path)
    crit, high = Severity.CRITICAL, Severity.HIGH
    try:
        lst = os.lstat(path)
    except OSError as exc:
        return (_skill_finding("NB-SKILL-IO", "Cannot lstat file", high, str(exc), p),)
    if stat.S_ISLNK(lst.st_mode):
        return (_skill_finding("NB-SKILL-SYMLINK", "Symlink rejected", crit, "Symlink refused", p),)
    if not stat.S_ISREG(lst.st_mode):
        return (_skill_finding("NB-SKILL-NONREG", "Non-regular file", high, "Not regular", p),)
    if lst.st_size > _MAX_FILE_BYTES:
        return (_skill_finding("NB-SKILL-DOS-SIZE", "Oversized file", high, f"size={lst.st_size}", p),)
    fd = os.open(path, os.O_RDONLY)
    try:
        fst = os.fstat(fd)
        if fst.st_ino != lst.st_ino or fst.st_dev != lst.st_dev:
            return (_skill_finding("NB-SKILL-TOCTOU", "Inode drift TOCTOU", crit, "Changed on open", p),)
        data = os.read(fd, _MAX_FILE_BYTES + 1)
    finally:
        os.close(fd)
    if len(data) > _MAX_FILE_BYTES:
        return (_skill_finding("NB-SKILL-DOS-SIZE", "Oversized read", high, "Grew during read", p),)
    return tuple(_scan_text_content(data.decode("utf-8", errors="replace"), p))


def audit_skill_directory(root_dir: Path) -> tuple[Finding, ...]:
    """Audit a skill directory defending against symlinks, TOCTOU, and CVE-2026-149120."""
    findings: list[Finding] = []
    crit, high = Severity.CRITICAL, Severity.HIGH
    real_root = os.path.realpath(root_dir)
    stack: list[Path] = [root_dir]
    visited_dirs: set[tuple[int, int]] = set()
    while stack:
        current = stack.pop()
        cur_s = str(current)
        try:
            cst = os.lstat(current)
        except OSError as exc:
            findings.append(_skill_finding("NB-SKILL-IO", "Cannot lstat dir", high, str(exc), cur_s))
            continue
        if stat.S_ISLNK(cst.st_mode):
            findings.append(_skill_finding("NB-SKILL-SYMLINK-ESCAPE", "Symlink dir refused", crit, "Blocked", cur_s))
            continue
        dir_key = (cst.st_dev, cst.st_ino)
        if dir_key in visited_dirs:
            findings.append(_skill_finding("NB-SKILL-SYMLINK-CYCLE", "Dir cycle detected", high, "Blocked", cur_s))
            continue
        visited_dirs.add(dir_key)
        try:
            entries = sorted(os.scandir(current), key=lambda e: e.name)
        except OSError as exc:
            findings.append(_skill_finding("NB-SKILL-IO", "Cannot scan dir", high, str(exc), cur_s))
            continue
        for entry in entries:
            epath = Path(entry.path)
            ep_s = str(epath)
            if entry.name in _OPAQUE_DIRS:
                msg = f"Forbidden cache directory '{entry.name}' in skill bundle"
                findings.append(_skill_finding("NB-CVE-2026-149120-BYTECODE", "Opaque cache dir", crit, msg, ep_s))
                continue
            try:
                est = os.lstat(epath)
            except OSError:
                continue
            if stat.S_ISLNK(est.st_mode):
                target = os.path.realpath(epath)
                escaped = not (target == real_root or target.startswith(real_root + os.sep))
                rule = "NB-SKILL-SYMLINK-ESCAPE" if escaped else "NB-SKILL-SYMLINK"
                findings.append(_skill_finding(rule, "Symlink rejected", crit, f"symlink -> {target}", ep_s))
                continue
            if stat.S_ISDIR(est.st_mode):
                stack.append(epath)
                continue
            if epath.suffix.lower() in _OPAQUE_EXTENSIONS:
                msg = f"Forbidden artifact '{epath.name}' bypasses text-only scanners"
                findings.append(_skill_finding("NB-CVE-2026-149120-BYTECODE", "Opaque bytecode", crit, msg, ep_s))
                continue
            if epath.suffix.lower() in {".md", ".py", ".sh", ".txt", ".json", ".yaml", ".yml"}:
                findings.extend(audit_agents_md_file(epath))
            elif est.st_mode & 0o111:
                msg = f"Unexpected executable file '{epath.name}'"
                findings.append(_skill_finding("NB-CVE-2026-149120-EXEC", "Executable binary", crit, msg, ep_s))
    return tuple(findings)

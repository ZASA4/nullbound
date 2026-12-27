"""Shared core types for NullBound Apex v1.0.0."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum


class Severity(StrEnum):
    """Normalized finding severity."""

    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ACSHookPoint(StrEnum):
    """All 8 OWASP Agent Control Standard lifecycle hooks."""

    INPUT = "INPUT"
    OUTPUT = "OUTPUT"
    TOOL_CALL = "TOOL_CALL"
    TOOL_RESPONSE = "TOOL_RESPONSE"
    PLANNING_TRANSITION = "PLANNING_TRANSITION"
    MEMORY_OP = "MEMORY_OP"
    CODE_EXEC = "CODE_EXEC"
    SUB_AGENT_INVOKE = "SUB_AGENT_INVOKE"


class ACSVerdictAction(StrEnum):
    """OWASP ACS middleware verdict actions."""

    ALLOW = "ALLOW"
    DENY = "DENY"
    MODIFY = "MODIFY"


class SafeExitAction(StrEnum):
    """Explicit BAS Layer 1 safe-exit transitions."""

    NONE = "NONE"
    BLOCKED = "BLOCKED"
    ABSTAIN = "ABSTAIN"
    REQUEST_REVIEW = "REQUEST_REVIEW"
    TERMINATE = "TERMINATE"


class EffectVerifyStatus(StrEnum):
    """Honest closed-loop post-effect verification result."""

    VERIFIED = "VERIFIED"
    FAILED = "FAILED"
    UNVERIFIABLE = "UNVERIFIABLE"


class BoundaryLayer(StrEnum):
    """Exact 5-Layer Boundary Assurance Stack (arXiv:2610.12463 Sec. 11)."""

    L1_SCOPE_SAFE_EXIT = "L1_SCOPE_SAFE_EXIT"
    L2_LEAST_CAPABILITY = "L2_LEAST_CAPABILITY"
    L3_INDEPENDENT_CONTAINMENT = "L3_INDEPENDENT_CONTAINMENT"
    L4_MONITORING_EFFECTS = "L4_MONITORING_EFFECTS"
    L5_RESPONSE_ACCOUNTABILITY = "L5_RESPONSE_ACCOUNTABILITY"


class RiskTier(StrEnum):
    """Agent execution risk tier governing authorization gates."""

    T0_READONLY = "T0_READONLY"
    T1_LOCAL_COMPUTE = "T1_LOCAL_COMPUTE"
    T2_WORKSPACE_WRITE = "T2_WORKSPACE_WRITE"
    T3_EXTERNAL_EXEC = "T3_EXTERNAL_EXEC"


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(UTC).isoformat()


@dataclass(frozen=True, slots=True)
class Finding:
    """Structured security finding mapped to BAS, OWASP, NIST, and MCP."""

    rule_id: str
    title: str
    severity: Severity
    layer: BoundaryLayer
    detail: str
    location: str = ""
    owasp_asi: str = ""
    owasp_llm: str = ""
    nist_tenet: str = ""
    remediation: str = ""


@dataclass(frozen=True, slots=True)
class ACSDecision:
    """Decision returned by the OWASP ACS 8-hook middleware."""

    hook: ACSHookPoint
    action: ACSVerdictAction
    layer: BoundaryLayer
    rule_id: str
    reason: str
    safe_exit: SafeExitAction = SafeExitAction.NONE
    modified_payload: str | None = None
    findings: tuple[Finding, ...] = ()
    timestamp: str = field(default_factory=utc_now_iso)


@dataclass(frozen=True, slots=True)
class AttestationReceipt:
    """Signed attestation receipt emitted for a boundary decision or seal."""

    receipt_id: str
    subject: str
    verdict: str
    digest_sha256: str
    signer_pubkey_hex: str
    signature_hex: str
    issued_at: str = field(default_factory=utc_now_iso)


@dataclass(frozen=True, slots=True)
class EvidenceRecord:
    """Immutable evidence record stored in the L5 forensic ledger."""

    event_id: str
    run_id: str
    agent_id: str
    layer: BoundaryLayer
    action: str
    verdict: str
    payload_digest: str
    timestamp: str = field(default_factory=utc_now_iso)
    metadata: tuple[tuple[str, str], ...] = ()

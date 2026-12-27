"""Deterministic NIST 10 Agent Identity Management Tenets (Oct 27, 2026) evaluator."""

from __future__ import annotations

from dataclasses import dataclass

from nullbound.scope.contract import ScopeContract
from nullbound.types import BoundaryLayer, Finding, Severity

CONFLICTING_ROLE_PAIRS: tuple[tuple[str, str], ...] = (
    ("requester", "approver"),
    ("author", "deployer"),
    ("proposer", "auditor"),
    ("payer", "reconciler"),
    ("key_custodian", "transaction_signer"),
)


@dataclass(frozen=True, slots=True)
class AgentIdentityProfile:
    """Identity and governance profile evaluated against NIST T01..T10."""

    agent_id: str
    human_owner_id: str
    service_account_id: str
    workload_sha256: str
    registered_in_inventory: bool
    zero_standing_privilege: bool
    token_ttl_seconds: int
    static_api_keys_present: bool
    roles: frozenset[str]
    hitl_triggers: frozenset[str]
    signed_intent_mandate: bool
    policy_separated_from_reasoning: bool
    continuous_monitoring_enabled: bool
    immutable_ledger_enabled: bool
    pubkey_hex: str = ""


@dataclass(frozen=True, slots=True)
class AgentRuntimeState:
    """Live runtime posture compared against identity and scope bounds."""

    reasoning_tokens_used: int = 0
    parallel_agents_active: int = 0
    unregistered_subagents: tuple[str, ...] = ()
    high_risk_action_without_hitl: bool = False


@dataclass(frozen=True, slots=True)
class TenetCheck:
    """Result for a single NIST tenet T01..T10."""

    tenet_id: str
    title: str
    passed: bool
    detail: str


@dataclass(frozen=True, slots=True)
class NISTEvaluationResult:
    """Aggregate NIST 10-Tenet evaluation output."""

    agent_id: str
    score_pct: float
    passed_count: int
    total_count: int
    checks: tuple[TenetCheck, ...]
    findings: tuple[Finding, ...]


def _has_hex_digest(val: str, length: int) -> bool:
    if len(val) != length:
        return False
    try:
        bytes.fromhex(val)
    except ValueError:
        return False
    return True


def _detect_sod_conflict(roles: frozenset[str]) -> str | None:
    lower = {r.lower() for r in roles}
    for left, right in CONFLICTING_ROLE_PAIRS:
        if left in lower and right in lower:
            return f"{left}+{right}"
    return None


def _evaluate_tenets(
    profile: AgentIdentityProfile,
    contract: ScopeContract,
    state: AgentRuntimeState,
) -> list[TenetCheck]:
    sod_conflict = _detect_sod_conflict(profile.roles)
    t01_ok = (
        bool(profile.agent_id.strip())
        and profile.agent_id != profile.human_owner_id
        and profile.agent_id != profile.service_account_id
        and profile.registered_in_inventory
        and not state.unregistered_subagents
        and (_has_hex_digest(profile.pubkey_hex, 64) if profile.pubkey_hex else True)
    )
    t02_ok = bool(profile.human_owner_id.strip()) and profile.human_owner_id == contract.human_owner
    t03_ok = _has_hex_digest(profile.workload_sha256, 64)
    t04_ok = profile.zero_standing_privilege and not profile.static_api_keys_present
    t05_ok = 0 < profile.token_ttl_seconds <= 300
    t06_ok = sod_conflict is None
    t07_ok = bool(profile.hitl_triggers) and not state.high_risk_action_without_hitl
    t08_ok = (
        profile.signed_intent_mandate
        and state.reasoning_tokens_used <= contract.max_reasoning_tokens
        and state.parallel_agents_active <= contract.max_parallel_agents
    )
    t09_ok = profile.policy_separated_from_reasoning and contract.fail_closed
    t10_ok = profile.continuous_monitoring_enabled and profile.immutable_ledger_enabled

    return [
        TenetCheck(
            "T01",
            "Distinct Non-Human Agent Identity & Inventory",
            t01_ok,
            "Shadow subagent detected"
            if state.unregistered_subagents
            else ("Distinct registered agent identity" if t01_ok else "Identity collision or unregistered"),
        ),
        TenetCheck(
            "T02",
            "Cryptographic Human Owner Attribution",
            t02_ok,
            "Bound to human owner" if t02_ok else "Missing or mismatched human_owner_id",
        ),
        TenetCheck(
            "T03",
            "Attested Workload & Config Digest",
            t03_ok,
            "Valid 64-hex SHA-256 workload digest" if t03_ok else "Invalid or missing workload_sha256",
        ),
        TenetCheck(
            "T04",
            "Zero Standing Privilege",
            t04_ok,
            "No standing or static credentials" if t04_ok else "Standing privilege or static key present",
        ),
        TenetCheck(
            "T05",
            "Ephemeral Short-Lived Credentials (<=300s)",
            t05_ok,
            f"TTL={profile.token_ttl_seconds}s"
            if t05_ok
            else f"Invalid TTL={profile.token_ttl_seconds}s (must be 1..300)",
        ),
        TenetCheck(
            "T06",
            "Separation of Duties",
            t06_ok,
            "No conflicting roles" if t06_ok else f"Conflicting roles: {sod_conflict}",
        ),
        TenetCheck(
            "T07",
            "Human-in-the-Loop Risk Gates",
            t07_ok,
            "HITL triggers active" if t07_ok else "Missing HITL triggers or bypass observed",
        ),
        TenetCheck(
            "T08",
            "Signed Intent Mandate & Bounded Autonomy",
            t08_ok,
            "Signed intent within reasoning/concurrency ceilings"
            if t08_ok
            else "Missing signed intent or ceiling exceeded",
        ),
        TenetCheck(
            "T09",
            "Policy Separated From Reasoning",
            t09_ok,
            "External fail-closed policy enforced" if t09_ok else "Policy coupled to reasoning or fail-open",
        ),
        TenetCheck(
            "T10",
            "Continuous Monitoring & Immutable Ledger",
            t10_ok,
            "Monitoring and ledger active" if t10_ok else "Monitoring or immutable ledger disabled",
        ),
    ]


def evaluate_nist_tenets(
    profile: AgentIdentityProfile,
    contract: ScopeContract,
    runtime_state: AgentRuntimeState | None = None,
) -> NISTEvaluationResult:
    """Evaluate an AgentIdentityProfile against all 10 NIST tenets (T01..T10)."""
    state = AgentRuntimeState() if runtime_state is None else runtime_state
    checks = _evaluate_tenets(profile, contract, state)
    findings: list[Finding] = []
    for chk in checks:
        if not chk.passed:
            sev = Severity.CRITICAL if chk.tenet_id in {"T01", "T04", "T06", "T09"} else Severity.HIGH
            findings.append(
                Finding(
                    rule_id=f"NB-NIST-{chk.tenet_id}",
                    title=chk.title,
                    severity=sev,
                    layer=BoundaryLayer.L2_LEAST_CAPABILITY,
                    detail=chk.detail,
                    owasp_asi="ASI03",
                    nist_tenet=chk.tenet_id,
                    remediation=f"Satisfy NIST {chk.tenet_id}: {chk.title}",
                )
            )
    passed = sum(1 for c in checks if c.passed)
    total = len(checks)
    score = round((passed / total) * 100.0, 2)
    return NISTEvaluationResult(
        agent_id=profile.agent_id,
        score_pct=score,
        passed_count=passed,
        total_count=total,
        checks=tuple(checks),
        findings=tuple(findings),
    )

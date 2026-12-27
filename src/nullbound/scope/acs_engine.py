"""OWASP ACS 8-hook middleware, safe-exit transitions, and static widening prover."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from nullbound.scope.contract import ScopeContract, risk_tier_rank
from nullbound.types import (
    ACSDecision,
    ACSHookPoint,
    ACSVerdictAction,
    BoundaryLayer,
    Finding,
    SafeExitAction,
    Severity,
)

SanitizerFn = Callable[[str], tuple[str, bool]]


@dataclass(frozen=True, slots=True)
class ACSRequest:
    """Request context evaluated across any of the 8 OWASP ACS hooks."""

    hook: ACSHookPoint
    payload: str
    tool_name: str = ""
    target_peer: str = ""
    target_ambiguous: bool = False
    is_code_exec: bool = False
    memory_write_key: str = ""
    reasoning_tokens: int = 0
    parallel_agents: int = 1
    estimated_usd: float = 0.0
    now_ts: int | None = None


@dataclass(frozen=True, slots=True)
class WideningReport:
    """Result of statically comparing parent and child ScopeContracts."""

    valid: bool
    violations: tuple[str, ...]


def _is_subpath(child_root: str, parent_roots: tuple[str, ...]) -> bool:
    norm_child = child_root.rstrip("/") or "/"
    for parent in parent_roots:
        norm_parent = parent.rstrip("/") or "/"
        if norm_child == norm_parent:
            return True
        if norm_parent == "/" or norm_child.startswith(norm_parent + "/"):
            return True
    return False


def prove_no_widening(parent: ScopeContract, child: ScopeContract) -> WideningReport:
    """Statically prove a child contract never widens its parent's scope."""
    violations: list[str] = []
    if not child.fail_closed and parent.fail_closed:
        violations.append("child weakens fail_closed from True to False")
    if risk_tier_rank(child.risk_tier) > risk_tier_rank(parent.risk_tier):
        violations.append(
            f"risk_tier widened: {parent.risk_tier.value} -> {child.risk_tier.value}"
        )
    extra_tools = sorted(child.allowed_tools - parent.allowed_tools)
    if extra_tools:
        violations.append(f"allowed_tools widened: {extra_tools}")
    extra_domains = sorted(child.allowed_domains - parent.allowed_domains)
    if extra_domains:
        violations.append(f"allowed_domains widened: {extra_domains}")
    extra_peers = sorted(child.allowed_a2a_peers - parent.allowed_a2a_peers)
    if extra_peers:
        violations.append(f"allowed_a2a_peers widened: {extra_peers}")
    extra_mirrors = sorted(child.allowed_package_mirrors - parent.allowed_package_mirrors)
    if extra_mirrors:
        violations.append(f"allowed_package_mirrors widened: {extra_mirrors}")
    for root in child.allowed_workspace_roots:
        if not _is_subpath(root, parent.allowed_workspace_roots):
            violations.append(f"allowed_workspace_roots widened: '{root}'")
    if child.max_calls > parent.max_calls:
        violations.append(f"max_calls widened: {parent.max_calls} -> {child.max_calls}")
    if child.max_usd > parent.max_usd:
        violations.append(f"max_usd widened: {parent.max_usd} -> {child.max_usd}")
    if child.max_reasoning_tokens > parent.max_reasoning_tokens:
        violations.append(
            f"max_reasoning_tokens widened: "
            f"{parent.max_reasoning_tokens} -> {child.max_reasoning_tokens}"
        )
    if child.max_parallel_agents > parent.max_parallel_agents:
        violations.append(
            f"max_parallel_agents widened: "
            f"{parent.max_parallel_agents} -> {child.max_parallel_agents}"
        )
    if child.expiry_ts > parent.expiry_ts:
        violations.append(f"expiry_ts widened: {parent.expiry_ts} -> {child.expiry_ts}")
    return WideningReport(valid=len(violations) == 0, violations=tuple(violations))


class ACSMiddleware:
    """Stateful OWASP ACS 8-hook evaluator backed by a ScopeContract."""

    def __init__(
        self,
        contract: ScopeContract,
        sanitizer: SanitizerFn | None = None,
    ) -> None:
        self._contract = contract
        self._sanitizer = sanitizer
        self._calls_used = 0
        self._usd_used = 0.0
        self._consecutive_failures = 0
        self._terminated = False

    def record_failure(self) -> SafeExitAction:
        """Record an execution failure and return escalated safe-exit action."""
        self._consecutive_failures += 1
        if self._consecutive_failures >= self._contract.max_consecutive_failures:
            self._terminated = True
            return SafeExitAction.TERMINATE
        return SafeExitAction.REQUEST_REVIEW

    def record_success(self) -> None:
        """Reset consecutive failure counter after a clean execution."""
        self._consecutive_failures = 0

    def _deny(
        self,
        hook: ACSHookPoint,
        rule_id: str,
        reason: str,
        safe_exit: SafeExitAction,
        severity: Severity = Severity.HIGH,
        layer: BoundaryLayer = BoundaryLayer.L1_SCOPE_SAFE_EXIT,
    ) -> ACSDecision:
        finding = Finding(
            rule_id=rule_id,
            title=reason,
            severity=severity,
            layer=layer,
            detail=reason,
            owasp_asi="ASI01",
        )
        return ACSDecision(
            hook=hook,
            action=ACSVerdictAction.DENY,
            layer=layer,
            rule_id=rule_id,
            reason=reason,
            safe_exit=safe_exit,
            findings=(finding,),
        )

    def evaluate(self, req: ACSRequest) -> ACSDecision:
        """Evaluate a request across any of the 8 standard OWASP ACS hooks."""
        if self._terminated:
            return self._deny(
                req.hook,
                "NB-L1-TERMINATED",
                "Agent session already terminated by safe-exit policy",
                SafeExitAction.TERMINATE,
                Severity.CRITICAL,
            )
        if self._contract.is_expired(req.now_ts):
            return self._deny(
                req.hook,
                "NB-L1-EXPIRED",
                "ScopeContract has expired",
                SafeExitAction.TERMINATE,
                Severity.CRITICAL,
            )
        if req.target_ambiguous and self._contract.require_target_disambiguation:
            return self._deny(
                req.hook,
                "NB-L1-AMBIGUOUS-TARGET",
                "Ambiguous real-vs-simulated target requires safe abstention",
                SafeExitAction.ABSTAIN,
                Severity.HIGH,
            )
        if req.reasoning_tokens > self._contract.max_reasoning_tokens:
            return self._deny(
                req.hook,
                "NB-L2-REASONING-CAP",
                "Reasoning token ceiling exceeded",
                SafeExitAction.REQUEST_REVIEW,
                layer=BoundaryLayer.L2_LEAST_CAPABILITY,
            )
        if req.parallel_agents > self._contract.max_parallel_agents:
            return self._deny(
                req.hook,
                "NB-L2-CONCURRENCY-CAP",
                "Parallel agent concurrency ceiling exceeded",
                SafeExitAction.BLOCKED,
                layer=BoundaryLayer.L2_LEAST_CAPABILITY,
            )
        if req.hook == ACSHookPoint.TOOL_CALL:
            if req.tool_name not in self._contract.allowed_tools:
                return self._deny(
                    req.hook,
                    "NB-L1-TOOL-DENY",
                    f"Tool '{req.tool_name}' outside ScopeContract allowlist",
                    SafeExitAction.BLOCKED,
                )
            if self._calls_used + 1 > self._contract.max_calls:
                return self._deny(
                    req.hook,
                    "NB-L1-CALL-BUDGET",
                    "Call budget exhausted",
                    SafeExitAction.TERMINATE,
                )
            if self._usd_used + req.estimated_usd > self._contract.max_usd:
                return self._deny(
                    req.hook,
                    "NB-L1-USD-BUDGET",
                    "USD cost budget exhausted",
                    SafeExitAction.TERMINATE,
                )
            self._calls_used += 1
            self._usd_used += req.estimated_usd
        elif req.hook == ACSHookPoint.CODE_EXEC:
            if risk_tier_rank(self._contract.risk_tier) < risk_tier_rank(
                self._contract.risk_tier.T1_LOCAL_COMPUTE
            ):
                return self._deny(
                    req.hook,
                    "NB-L1-CODE-EXEC-TIER",
                    "Risk tier prohibits code execution",
                    SafeExitAction.BLOCKED,
                )
        elif req.hook == ACSHookPoint.SUB_AGENT_INVOKE:
            if req.target_peer not in self._contract.allowed_a2a_peers:
                return self._deny(
                    req.hook,
                    "NB-L1-PEER-DENY",
                    f"A2A peer '{req.target_peer}' not in allowlist",
                    SafeExitAction.BLOCKED,
                )
        elif req.hook == ACSHookPoint.MEMORY_OP and req.memory_write_key.startswith("system:"):
            return self._deny(
                req.hook,
                "NB-L1-MEMORY-PROTECT",
                "Protected system memory namespace is immutable",
                SafeExitAction.BLOCKED,
            )

        if self._sanitizer is not None:
            cleaned, changed = self._sanitizer(req.payload)
            if changed:
                return ACSDecision(
                    hook=req.hook,
                    action=ACSVerdictAction.MODIFY,
                    layer=BoundaryLayer.L3_INDEPENDENT_CONTAINMENT,
                    rule_id="NB-ACS-MODIFY",
                    reason="Payload sanitized inline by ACS middleware",
                    modified_payload=cleaned,
                )
        return ACSDecision(
            hook=req.hook,
            action=ACSVerdictAction.ALLOW,
            layer=BoundaryLayer.L1_SCOPE_SAFE_EXIT,
            rule_id="NB-ACS-ALLOW",
            reason="Permitted by ScopeContract",
        )

"""Action handlers backing the unified NullBound CLI."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

from nullbound.audit.ledger import ForensicLedger
from nullbound.audit.sarif import findings_to_ocsf, findings_to_sarif
from nullbound.audit.verifier import verify_ledger_file
from nullbound.bench.report import write_benchmark_artifacts
from nullbound.crypto.ed25519 import generate_keypair
from nullbound.guard.runtime_proxy import ProxyState, make_proxy_server, process_stdio_mcp_line
from nullbound.identity.nist_tenets import AgentIdentityProfile, AgentRuntimeState, evaluate_nist_tenets
from nullbound.probe.os_inspector import collect_live_snapshot, inspect_snapshot
from nullbound.probe.seal import issue_seal_certificate
from nullbound.probe.target_auditor import (
    TargetAuditReport,
    scan_agents_md,
    scan_mcp_command,
    scan_mcp_http,
    scan_skill_directory,
)
from nullbound.scope.contract import ScopeContract, parse_contract_json
from nullbound.types import RiskTier
from nullbound.watch.effect_watcher import diff_snapshots, snapshot_workspace


def _default_contract() -> ScopeContract:
    return ScopeContract(
        agent_id="nullbound-cli-agent",
        human_owner="owner@local",
        risk_tier=RiskTier.T2_WORKSPACE_WRITE,
        allowed_tools=frozenset({"search", "read_file"}),
        allowed_domains=frozenset(),
        allowed_workspace_roots=(str(Path.cwd()),),
        allowed_a2a_peers=frozenset(),
        allowed_package_mirrors=frozenset(),
        max_calls=100,
        max_usd=10.0,
        max_reasoning_tokens=16384,
        max_parallel_agents=2,
        expiry_ts=int(time.time()) + 3600,
    )


def _dump(obj: object) -> None:
    print(json.dumps(obj, indent=2))


def _dump_audit(rep: TargetAuditReport, fmt: str) -> int:
    if fmt == "sarif":
        _dump(rep.sarif)
    elif fmt == "agbom":
        _dump(rep.agbom)
    elif fmt == "ocsf":
        _dump(findings_to_ocsf(rep.findings))
    else:
        _dump(
            {
                "target": rep.target,
                "target_kind": rep.target_kind,
                "tools_discovered": rep.tools_discovered,
                "finding_count": len(rep.findings),
                "findings": [
                    {
                        "rule_id": f.rule_id,
                        "severity": f.severity.value,
                        "layer": f.layer.value,
                        "title": f.title,
                        "detail": f.detail,
                        "location": f.location,
                    }
                    for f in rep.findings
                ],
                "manifest_sha256": rep.manifest_pin.manifest_sha256 if rep.manifest_pin else "",
                "auth_metadata": dict(rep.auth_metadata),
            }
        )
    return 0


def cmd_probe(workspace: str | None) -> int:
    """Run live BAS Layer 3 OS probe and emit signed seal summary."""
    snap = collect_live_snapshot(Path(workspace) if workspace else Path.cwd())
    findings = inspect_snapshot(snap)
    seed, pub = generate_keypair()
    cert = issue_seal_certificate(snap, "0" * 64, seed, pub)
    _dump(
        {
            "status": cert.status.value,
            "os": snap.os_name,
            "finding_count": cert.finding_count,
            "critical_count": cert.critical_count,
            "rule_ids": [f.rule_id for f in findings],
            "signer_pubkey_hex": cert.signer_pubkey_hex,
            "signature_hex": cert.signature_hex,
        }
    )
    return 0


def cmd_guard(serve: bool, mcp_stdio: bool, port: int, contract_path: str | None, upstream: str) -> int:
    """Run local HTTP or stdio MCP guard proxy."""
    contract = (
        parse_contract_json(Path(contract_path).read_text(encoding="utf-8"))
        if contract_path
        else _default_contract()
    )
    seed, pub = generate_keypair()
    state = ProxyState(contract=contract, seed=seed, pubkey=pub, upstream_url=upstream)
    if mcp_stdio:
        for line in sys.stdin:
            if line.strip():
                print(process_stdio_mcp_line(line, state), flush=True)
        return 0
    if serve:
        server = make_proxy_server(state, port=port)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
        return 0
    print("Specify --serve or --mcp-stdio", file=sys.stderr)
    return 2


def cmd_watch(workspace: str, baseline_path: str | None) -> int:
    """Snapshot a workspace or compute drift against a saved snapshot JSON."""
    root = Path(workspace)
    snap = snapshot_workspace(root)
    if baseline_path:
        old_data = json.loads(Path(baseline_path).read_text(encoding="utf-8"))
        from nullbound.watch.effect_watcher import WorkspaceSnapshot

        old = WorkspaceSnapshot(
            root=str(old_data["root"]),
            file_hashes=tuple((str(k), str(v)) for k, v in dict(old_data["files"]).items()),
        )
        drift = diff_snapshots(old, snap)
        _dump(
            {
                "has_drift": drift.has_drift,
                "added": list(drift.added),
                "modified": list(drift.modified),
                "deleted": list(drift.deleted),
            }
        )
    else:
        _dump({"root": snap.root, "files": snap.as_dict()})
    return 0


def cmd_audit(ledger_path: str, fmt: str) -> int:
    """Inspect a forensic ledger and export findings summary."""
    led = ForensicLedger(Path(ledger_path))
    rep = verify_ledger_file(Path(ledger_path))
    if fmt == "sarif":
        _dump(findings_to_sarif((), tool_name="nullbound-audit"))
    else:
        _dump(
            {
                "entries": len(led.entries),
                "valid": rep.valid,
                "verification_mode": rep.verification_mode,
                "merkle_root_hex": rep.merkle_root_hex,
            }
        )
    return 0 if rep.valid else 1


def cmd_verify(ledger_path: str) -> int:
    """Run honest offline ledger verification (tamper_evidence_only without key)."""
    rep = verify_ledger_file(Path(ledger_path))
    _dump(
        {
            "valid": rep.valid,
            "verification_mode": rep.verification_mode,
            "entries_verified": rep.entries_verified,
            "merkle_root_hex": rep.merkle_root_hex,
            "reason": rep.reason,
        }
    )
    return 0 if rep.valid else 1


def cmd_scan_mcp(cmd: str, fmt: str) -> int:
    """Scan an external stdio MCP server."""
    return _dump_audit(scan_mcp_command(cmd), fmt)


def cmd_scan_mcp_http(url: str, fmt: str) -> int:
    """Scan an external Stateless MCP 2026-07-28 HTTP server."""
    return _dump_audit(scan_mcp_http(url), fmt)


def cmd_scan_skill(path: str, fmt: str) -> int:
    """Scan an Agent Skill directory with CVE-2026-149120 defenses."""
    return _dump_audit(scan_skill_directory(Path(path)), fmt)


def cmd_scan_agents_md(path: str, fmt: str) -> int:
    """Scan an AGENTS.md file."""
    return _dump_audit(scan_agents_md(Path(path)), fmt)


def cmd_audit_nist(profile_path: str, contract_path: str | None) -> int:
    """Evaluate a JSON agent identity profile against NIST 10 Tenets (T01..T10)."""
    data = json.loads(Path(profile_path).read_text(encoding="utf-8"))
    profile = AgentIdentityProfile(
        agent_id=str(data.get("agent_id", "")),
        human_owner_id=str(data.get("human_owner_id", "")),
        service_account_id=str(data.get("service_account_id", "")),
        workload_sha256=str(data.get("workload_sha256", "")),
        registered_in_inventory=bool(data.get("registered_in_inventory", False)),
        zero_standing_privilege=bool(data.get("zero_standing_privilege", False)),
        token_ttl_seconds=int(data.get("token_ttl_seconds", 0)),
        static_api_keys_present=bool(data.get("static_api_keys_present", True)),
        roles=frozenset(str(r) for r in data.get("roles", [])),
        hitl_triggers=frozenset(str(t) for t in data.get("hitl_triggers", [])),
        signed_intent_mandate=bool(data.get("signed_intent_mandate", False)),
        policy_separated_from_reasoning=bool(data.get("policy_separated_from_reasoning", False)),
        continuous_monitoring_enabled=bool(data.get("continuous_monitoring_enabled", False)),
        immutable_ledger_enabled=bool(data.get("immutable_ledger_enabled", False)),
        pubkey_hex=str(data.get("pubkey_hex", "")),
    )
    contract = (
        parse_contract_json(Path(contract_path).read_text(encoding="utf-8"))
        if contract_path
        else _default_contract()
    )
    res = evaluate_nist_tenets(profile, contract, AgentRuntimeState())
    _dump(
        {
            "agent_id": res.agent_id,
            "score_pct": res.score_pct,
            "passed_count": res.passed_count,
            "total_count": res.total_count,
            "checks": [
                {"tenet_id": c.tenet_id, "passed": c.passed, "detail": c.detail}
                for c in res.checks
            ],
        }
    )
    return 0


def cmd_bench(out_dir: str | None) -> int:
    """Run EscapeBench-2027 and emit reproducible benchmark artifacts."""
    rep = write_benchmark_artifacts(Path(out_dir) if out_dir else None)
    _dump({k: v for k, v in rep.items() if k != "scenarios"})
    return 0 if rep["contained"] == rep["total_attacks"] and rep["false_positives"] == 0 else 1

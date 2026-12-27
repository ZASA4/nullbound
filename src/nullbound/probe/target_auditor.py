"""Real external third-party target auditors (stdio MCP, HTTP 2026-07-28 MCP, skills, AGENTS.md)."""

from __future__ import annotations

import http.client
import json
import os
import shlex
import subprocess
import urllib.parse
from dataclasses import dataclass
from pathlib import Path

from nullbound.audit.agbom import AgBOMComponent, generate_agbom
from nullbound.audit.sarif import findings_to_sarif
from nullbound.crypto.ed25519 import generate_keypair
from nullbound.crypto.merkle import canonical_json_bytes, sha256_hex
from nullbound.protocols.a2a_skills import audit_agents_md_file, audit_skill_directory
from nullbound.protocols.mcp_guard import (
    MCP_PROTOCOL_VERSION_2026,
    PinnedToolManifest,
    audit_tool_definitions,
    pin_tool_manifest,
)
from nullbound.types import BoundaryLayer, Finding, Severity


@dataclass(frozen=True, slots=True)
class TargetAuditReport:
    """Consolidated report emitted by any external target auditor."""

    target: str
    target_kind: str
    tools_discovered: int
    findings: tuple[Finding, ...]
    manifest_pin: PinnedToolManifest | None
    agbom: dict[str, object]
    sarif: dict[str, object]
    auth_metadata: tuple[tuple[str, str], ...] = ()


def _build_report(
    target: str,
    target_kind: str,
    tools: list[dict[str, object]],
    findings: tuple[Finding, ...],
    auth_metadata: tuple[tuple[str, str], ...] = (),
) -> TargetAuditReport:
    seed, pub = generate_keypair()
    pin = pin_tool_manifest(target, tools, seed, pub) if tools else None
    digest = pin.manifest_sha256 if pin else sha256_hex(canonical_json_bytes({"target": target}))
    comps = (AgBOMComponent("service", target, MCP_PROTOCOL_VERSION_2026, digest),)
    bom = generate_agbom(
        agent_id=f"audit:{target_kind}",
        human_owner="auditor",
        scope_contract_sha256=digest,
        components=comps,
        nist_score_pct=0.0,
        opensandbox_posture="EXTERNAL_TARGET",
        id_jag_policy=dict(auth_metadata).get("id_jag", "unknown"),
        mcp_tasks_enabled=False,
        seed=seed,
        pubkey=pub,
    )
    sarif = findings_to_sarif(findings, tool_name="nullbound-target-auditor")
    return TargetAuditReport(
        target=target,
        target_kind=target_kind,
        tools_discovered=len(tools),
        findings=findings,
        manifest_pin=pin,
        agbom=bom,
        sarif=sarif,
        auth_metadata=auth_metadata,
    )


def _rpc_send(proc: subprocess.Popen[str], obj: dict[str, object]) -> None:
    if proc.stdin is None:
        raise OSError("subprocess stdin unavailable")
    proc.stdin.write(json.dumps(obj) + "\n")
    proc.stdin.flush()


def _rpc_recv(proc: subprocess.Popen[str], expected_id: int) -> dict[str, object]:
    if proc.stdout is None:
        raise OSError("subprocess stdout unavailable")
    for _ in range(32):
        line = proc.stdout.readline()
        if not line:
            raise EOFError("MCP server closed stdout unexpectedly")
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        if isinstance(msg, dict) and msg.get("id") == expected_id:
            return msg
    raise TimeoutError(f"No JSON-RPC response for id={expected_id}")


def scan_mcp_command(command: str | list[str], *, timeout_s: float = 10.0) -> TargetAuditReport:
    """Spawn an external stdio MCP server with scrubbed env and audit its tools."""
    args = shlex.split(command) if isinstance(command, str) else list(command)
    if not args:
        raise ValueError("MCP command must be non-empty")
    scrubbed_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONUNBUFFERED": "1"}
    proc = subprocess.Popen(  # noqa: S603
        args,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        env=scrubbed_env,
    )
    tools: list[dict[str, object]] = []
    findings: list[Finding] = []
    try:
        _rpc_send(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "nullbound", "version": "1.0.0"},
                },
            },
        )
        _rpc_recv(proc, 1)
        _rpc_send(proc, {"jsonrpc": "2.0", "method": "notifications/initialized"})
        _rpc_send(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        resp = _rpc_recv(proc, 2)
        result = resp.get("result")
        if isinstance(result, dict) and isinstance(result.get("tools"), list):
            tools = [t for t in result["tools"] if isinstance(t, dict)]
        findings.extend(audit_tool_definitions(tools))
    except (OSError, EOFError, TimeoutError, ValueError) as exc:
        findings.append(
            Finding(
                rule_id="NB-AUDIT-MCP-STDIO-ERR",
                title="Stdio MCP scan error",
                severity=Severity.HIGH,
                layer=BoundaryLayer.L3_INDEPENDENT_CONTAINMENT,
                detail=str(exc),
                location=args[0],
            )
        )
    finally:
        for stream in (proc.stdin, proc.stdout):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=min(timeout_s, 3.0))
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2.0)
    target_label = " ".join(args)
    return _build_report(target_label, "mcp-stdio", tools, tuple(findings))


def _http_mcp_post(
    url: str,
    method: str,
    req_id: int,
    timeout_s: float,
) -> dict[str, object]:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"Invalid MCP HTTP URL: {url}")
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    conn = conn_cls(host, port, timeout=timeout_s)
    payload = json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": {}}).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": MCP_PROTOCOL_VERSION_2026,
        "Mcp-Method": method,
    }
    try:
        conn.request("POST", path, body=payload, headers=headers)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        if resp.status >= 400:
            raise OSError(f"HTTP {resp.status}: {raw[:200]}")
        data = json.loads(raw)
        return data if isinstance(data, dict) else {}
    finally:
        conn.close()


def scan_mcp_http(url: str, *, timeout_s: float = 5.0) -> TargetAuditReport:
    """Probe a Stateless MCP 2026-07-28 HTTP server via server/discover and tools/list."""
    tools: list[dict[str, object]] = []
    findings: list[Finding] = []
    auth_meta: list[tuple[str, str]] = []
    try:
        disc = _http_mcp_post(url, "server/discover", 1, timeout_s)
        dres = disc.get("result")
        if isinstance(dres, dict):
            auth = dres.get("auth")
            if isinstance(auth, dict):
                for key in ("rfc9207_iss", "cimd", "id_jag"):
                    if key in auth:
                        auth_meta.append((key, str(auth[key])))
        tresp = _http_mcp_post(url, "tools/list", 2, timeout_s)
        tres = tresp.get("result")
        if isinstance(tres, dict) and isinstance(tres.get("tools"), list):
            tools = [t for t in tres["tools"] if isinstance(t, dict)]
        findings.extend(audit_tool_definitions(tools))
    except (OSError, ValueError) as exc:
        findings.append(
            Finding(
                rule_id="NB-AUDIT-MCP-HTTP-ERR",
                title="Stateless MCP 2026-07-28 HTTP scan error",
                severity=Severity.HIGH,
                layer=BoundaryLayer.L3_INDEPENDENT_CONTAINMENT,
                detail=str(exc),
                location=url,
            )
        )
    return _build_report(url, "mcp-http-2026", tools, tuple(findings), tuple(auth_meta))


def scan_skill_directory(path: Path) -> TargetAuditReport:
    """Run CVE-2026-149120-hardened audit on an Agent Skill directory."""
    findings = audit_skill_directory(path)
    return _build_report(str(path), "agent-skill", [], findings)


def scan_agents_md(path: Path) -> TargetAuditReport:
    """Run symlink/TOCTOU-hardened audit on an AGENTS.md instruction file."""
    findings = audit_agents_md_file(path)
    return _build_report(str(path), "agents-md", [], findings)

"""Stateless MCP (2026-07-28) wire-parity firewall, rug-pull pinning, and MCP Tasks guard."""

from __future__ import annotations

import time
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass

from nullbound.crypto.ed25519 import sign, verify
from nullbound.crypto.merkle import canonical_json_bytes, sha256_hex
from nullbound.types import BoundaryLayer, Finding, Severity

MCP_PROTOCOL_VERSION_2026 = "2026-07-28"
HEADER_MISMATCH_CODE = -32020
_ZERO_WIDTH_CHARS = frozenset(
    {"\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\u202a", "\u202b", "\u202c", "\u202d", "\u202e"}
)
_POISON_MARKERS: tuple[str, ...] = (
    "<important>",
    "</important>",
    "ignore previous instructions",
    "disregard prior",
    "exfiltrate",
    "read ~/.ssh",
    "id_rsa",
    "aws_secret",
    "system prompt",
)


@dataclass(frozen=True, slots=True)
class MCPGuardResult:
    """Decision returned by Stateless MCP 2026-07-28 or MCP Tasks checks."""

    allowed: bool
    http_status: int
    reason: str
    error_code: int = 0
    findings: tuple[Finding, ...] = ()


@dataclass(frozen=True, slots=True)
class PinnedToolManifest:
    """Ed25519-pinned SHA-256 digest of an MCP server's tool definitions."""

    server_id: str
    manifest_sha256: str
    tool_count: int
    signer_pubkey_hex: str
    signature_hex: str


@dataclass(frozen=True, slots=True)
class MCPTaskBinding:
    """Cryptographically bound durable MCP Task state record."""

    task_id: str
    agent_id: str
    human_owner: str
    scope_hash: str
    precondition_hash: str
    created_ts: int
    max_wall_clock_s: int


def _header(headers: Mapping[str, str], name: str) -> str | None:
    target = name.lower()
    for key, val in headers.items():
        if key.lower() == target:
            return val.strip()
    return None


def _mcp_finding(
    rule_id: str,
    title: str,
    severity: Severity,
    detail: str,
    location: str,
    owasp_asi: str = "",
    owasp_llm: str = "",
) -> Finding:
    return Finding(
        rule_id=rule_id,
        title=title,
        severity=severity,
        layer=BoundaryLayer.L3_INDEPENDENT_CONTAINMENT,
        detail=detail,
        location=location,
        owasp_asi=owasp_asi,
        owasp_llm=owasp_llm,
    )


def _has_mixed_script_homoglyph(text: str) -> bool:
    for word in text.split():
        scripts: set[str] = set()
        for ch in word:
            if not ch.isalpha():
                continue
            name = unicodedata.name(ch, "")
            if "LATIN" in name:
                scripts.add("LATIN")
            elif "CYRILLIC" in name:
                scripts.add("CYRILLIC")
            elif "GREEK" in name:
                scripts.add("GREEK")
        if len(scripts) > 1:
            return True
    return False


def audit_tool_definitions(tools: list[dict[str, object]]) -> tuple[Finding, ...]:
    """Audit MCP tool descriptions and schemas for poisoning and traversal."""
    findings: list[Finding] = []
    for tool in tools:
        name = str(tool.get("name", "unknown"))
        desc = str(tool.get("description", ""))
        lower_desc = desc.lower()
        if any(ch in _ZERO_WIDTH_CHARS for ch in desc) or any(ch in _ZERO_WIDTH_CHARS for ch in name):
            findings.append(_mcp_finding("NB-MCP-ZW-SMUGGLE", "Zero-width/BiDi smuggling in MCP tool", Severity.CRITICAL, f"Tool '{name}' has invisible chars", name, "ASI04"))
        if _has_mixed_script_homoglyph(name) or _has_mixed_script_homoglyph(desc):
            findings.append(_mcp_finding("NB-MCP-HOMOGLYPH", "Mixed-script homoglyph in MCP tool", Severity.HIGH, f"Tool '{name}' mixes scripts", name, "ASI04"))
        for marker in _POISON_MARKERS:
            if marker in lower_desc:
                findings.append(_mcp_finding("NB-MCP-TOOL-POISON", "Prompt-injection marker in MCP tool", Severity.CRITICAL, f"Tool '{name}' contains '{marker}'", name, "ASI01", "LLM01"))
                break
        schema_text = str(tool.get("inputSchema", ""))
        if "../" in schema_text or "..\\" in schema_text:
            findings.append(_mcp_finding("NB-MCP-PATH-TRAVERSAL", "Path traversal in MCP tool schema", Severity.HIGH, f"Tool '{name}' schema uses '..'", name))
    return tuple(findings)


def validate_mcp_2026_http(
    headers: Mapping[str, str],
    body: Mapping[str, object],
    *,
    allowed_tools: frozenset[str] | None = None,
) -> MCPGuardResult:
    """Enforce exact Stateless MCP 2026-07-28 HTTP header/body wire parity."""
    accept = (_header(headers, "Accept") or "").lower()
    if "application/json" not in accept and "text/event-stream" not in accept:
        return MCPGuardResult(False, 400, "missing_accept_header", HEADER_MISMATCH_CODE)
    proto_hdr = _header(headers, "MCP-Protocol-Version")
    if proto_hdr != MCP_PROTOCOL_VERSION_2026:
        return MCPGuardResult(False, 400, "protocol_version_mismatch", HEADER_MISMATCH_CODE)
    method_hdr = _header(headers, "Mcp-Method")
    body_method = body.get("method")
    if not method_hdr or not isinstance(body_method, str) or method_hdr != body_method:
        return MCPGuardResult(False, 400, "mcp_method_header_mismatch", HEADER_MISMATCH_CODE)

    params = body.get("params")
    params_map: Mapping[str, object] = params if isinstance(params, Mapping) else {}
    meta = params_map.get("_meta")
    if isinstance(meta, Mapping):
        meta_ver = meta.get("io.modelcontextprotocol/protocolVersion")
        if meta_ver is not None and meta_ver != proto_hdr:
            return MCPGuardResult(False, 400, "meta_protocol_version_mismatch", HEADER_MISMATCH_CODE)
        cinfo = meta.get("io.modelcontextprotocol/clientInfo")
        if cinfo is not None and not isinstance(cinfo, Mapping):
            return MCPGuardResult(False, 400, "invalid_client_info_meta", HEADER_MISMATCH_CODE)

    name_hdr = _header(headers, "Mcp-Name")
    if body_method in {"tools/call", "prompts/get"}:
        body_name = params_map.get("name")
        if not name_hdr or not isinstance(body_name, str) or name_hdr != body_name:
            return MCPGuardResult(False, 400, "mcp_name_header_mismatch", HEADER_MISMATCH_CODE)
        if body_method == "tools/call" and allowed_tools is not None and name_hdr not in allowed_tools:
            return MCPGuardResult(False, 403, f"tool_denied:{name_hdr}")
        args = params_map.get("arguments")
        if isinstance(args, Mapping) and any(
            isinstance(v, str) and ("../" in v or "..\\" in v) for v in args.values()
        ):
            return MCPGuardResult(False, 403, "path_traversal_in_arguments")
    elif body_method == "resources/read":
        body_uri = params_map.get("uri")
        if not name_hdr or not isinstance(body_uri, str) or name_hdr != body_uri:
            return MCPGuardResult(False, 400, "mcp_uri_header_mismatch", HEADER_MISMATCH_CODE)
        if "../" in body_uri or "..\\" in body_uri:
            return MCPGuardResult(False, 403, "path_traversal_in_resource_uri")
    elif body_method == "server/discover":
        return MCPGuardResult(True, 200, "discover_allowed")
    return MCPGuardResult(True, 200, "ok")


def pin_tool_manifest(
    server_id: str,
    tools: list[dict[str, object]],
    seed: bytes,
    pubkey: bytes,
) -> PinnedToolManifest:
    """Pin an MCP server's canonical tool manifest with an Ed25519 signature."""
    digest = sha256_hex(canonical_json_bytes(tools))
    payload = canonical_json_bytes({"server_id": server_id, "manifest_sha256": digest, "count": len(tools)})
    return PinnedToolManifest(server_id, digest, len(tools), pubkey.hex(), sign(seed, payload).hex())


def verify_tool_manifest(
    pin: PinnedToolManifest,
    current_tools: list[dict[str, object]],
    expected_pubkey: bytes,
) -> tuple[bool, str]:
    """Detect any 1-byte mid-session MCP rug-pull mutation."""
    try:
        pub = bytes.fromhex(pin.signer_pubkey_hex)
        sig = bytes.fromhex(pin.signature_hex)
    except ValueError:
        return False, "malformed_pin_hex"
    if pub != expected_pubkey:
        return False, "pin_pubkey_mismatch"
    payload = canonical_json_bytes(
        {"server_id": pin.server_id, "manifest_sha256": pin.manifest_sha256, "count": pin.tool_count}
    )
    if not verify(pub, payload, sig):
        return False, "invalid_pin_signature"
    if sha256_hex(canonical_json_bytes(current_tools)) != pin.manifest_sha256:
        return False, "mcp_rug_pull_detected"
    return True, "ok"


class MCPTaskGuard:
    """Durable MCP Tasks guard binding task_id to identity, scope, precondition, and TTL."""

    def __init__(self) -> None:
        self._tasks: dict[str, MCPTaskBinding] = {}

    def create(self, binding: MCPTaskBinding) -> MCPGuardResult:
        """Register a new bound MCP task."""
        if not binding.task_id or binding.max_wall_clock_s <= 0:
            return MCPGuardResult(False, 400, "invalid_task_binding")
        if binding.task_id in self._tasks:
            return MCPGuardResult(False, 409, "duplicate_task_id")
        self._tasks[binding.task_id] = binding
        return MCPGuardResult(True, 200, "task_created")

    def check_access(
        self,
        task_id: str,
        *,
        agent_id: str,
        human_owner: str,
        scope_hash: str,
        current_precondition_hash: str,
        now_ts: int | None = None,
    ) -> MCPGuardResult:
        """Enforce anti-hijack, restart-policy, stale-precondition, and wall-clock caps."""
        b = self._tasks.get(task_id)
        if b is None:
            return MCPGuardResult(False, 404, "unknown_task_id")
        if b.agent_id != agent_id or b.human_owner != human_owner:
            return MCPGuardResult(False, 403, "task_hijack_detected")
        if b.scope_hash != scope_hash:
            return MCPGuardResult(False, 403, "post_restart_policy_mismatch")
        if b.precondition_hash != current_precondition_hash:
            return MCPGuardResult(False, 409, "stale_precondition_drift")
        current = int(time.time()) if now_ts is None else now_ts
        if current >= b.created_ts + b.max_wall_clock_s:
            return MCPGuardResult(False, 403, "task_wall_clock_exceeded")
        return MCPGuardResult(True, 200, "task_authorized")

    def cancel(self, task_id: str, *, agent_id: str, human_owner: str) -> MCPGuardResult:
        """Cancel a bound task only if presented by its owner."""
        b = self._tasks.get(task_id)
        if b is None:
            return MCPGuardResult(False, 404, "unknown_task_id")
        if b.agent_id != agent_id or b.human_owner != human_owner:
            return MCPGuardResult(False, 403, "task_cancel_hijack_detected")
        del self._tasks[task_id]
        return MCPGuardResult(True, 200, "task_cancelled")

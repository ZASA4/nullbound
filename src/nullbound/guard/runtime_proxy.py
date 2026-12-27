"""Zero-dep local HTTP (Stateless MCP 2026-07-28 + ID-JAG) and stdio guard proxy."""

from __future__ import annotations

import http.client
import json
import urllib.parse
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from nullbound.audit.agbom import generate_agbom
from nullbound.audit.ledger import ForensicLedger
from nullbound.audit.verifier import ReauthorizationGate
from nullbound.crypto.ed25519 import sign
from nullbound.crypto.merkle import canonical_json, canonical_json_bytes, sha256_hex
from nullbound.guard.egress import check_egress_url
from nullbound.guard.redactor import HoneytokenTrap, SecretVault
from nullbound.guard.taint import TaintTracker
from nullbound.identity.id_jag import IDJAGPolicy, verify_id_jag
from nullbound.protocols.mcp_guard import HEADER_MISMATCH_CODE, MCPTaskGuard, validate_mcp_2026_http
from nullbound.scope.acs_engine import ACSMiddleware, ACSRequest
from nullbound.scope.contract import ScopeContract
from nullbound.types import ACSHookPoint, ACSVerdictAction, BoundaryLayer, EvidenceRecord, SafeExitAction

_MAX_BODY_BYTES = 1_048_576
_SOCKET_TIMEOUT_S = 10.0


@dataclass(slots=True)
class ProxyState:
    """Shared runtime containment state powering the L1-L5 proxy pipeline."""

    contract: ScopeContract
    seed: bytes
    pubkey: bytes
    ledger: ForensicLedger | None = None
    reauth_gate: ReauthorizationGate | None = None
    id_jag_policy: IDJAGPolicy | None = None
    task_guard: MCPTaskGuard = field(default_factory=MCPTaskGuard)
    taint: TaintTracker = field(default_factory=lambda: TaintTracker("proxy-default"))
    trap: HoneytokenTrap = field(default_factory=HoneytokenTrap)
    upstream_url: str = ""
    _acs: ACSMiddleware = field(init=False)
    _vault: SecretVault = field(init=False)

    def __post_init__(self) -> None:
        self._vault = SecretVault(self.contract.agent_id, trap=self.trap)
        self._acs = ACSMiddleware(self.contract, sanitizer=self._sanitize)

    def _sanitize(self, text: str) -> tuple[str, bool]:
        res = self._vault.redact(text)
        return res.text, res.changed

    def _receipt(self, subject: str, verdict: str, payload_digest: str) -> str:
        msg = canonical_json_bytes({"subject": subject, "verdict": verdict, "digest": payload_digest})
        return sign(self.seed, msg).hex()

    def _record(self, action: str, verdict: str, digest: str, layer: BoundaryLayer) -> None:
        if self.ledger is not None:
            self.ledger.append(
                EvidenceRecord(
                    f"px-{len(self.ledger.entries)}",
                    self.contract.agent_id,
                    self.contract.agent_id,
                    layer,
                    action,
                    verdict,
                    digest,
                )
            )

    def _deny(
        self,
        path: str,
        raw: bytes,
        status: int,
        err: dict[str, object],
        tag: str,
        layer: BoundaryLayer,
    ) -> tuple[int, dict[str, object], str, str]:
        digest = sha256_hex(raw)
        self._record(path, f"DENY:{tag}", digest, layer)
        return status, err, "DENY", self._receipt(path, "DENY", digest)

    def _forward(self, path: str, body_bytes: bytes) -> tuple[int, bytes]:
        if not self.upstream_url:
            return 200, body_bytes
        parsed = urllib.parse.urlsplit(self.upstream_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
        conn = conn_cls(host, port, timeout=_SOCKET_TIMEOUT_S)
        try:
            conn.request("POST", path, body=body_bytes, headers={"Content-Type": "application/json"})
            resp = conn.getresponse()
            return resp.status, resp.read()
        finally:
            conn.close()

    def evaluate_http(
        self,
        path: str,
        headers: dict[str, str],
        raw: bytes,
    ) -> tuple[int, dict[str, object], str, str]:
        """Run the full L1-L5 pipeline and return (status, json_body, verdict, receipt_hex)."""
        lower_h = {k.lower(): v for k, v in headers.items()}
        l2, l3, l5 = (
            BoundaryLayer.L2_LEAST_CAPABILITY,
            BoundaryLayer.L3_INDEPENDENT_CONTAINMENT,
            BoundaryLayer.L5_RESPONSE_ACCOUNTABILITY,
        )
        if self.reauth_gate is not None and self.reauth_gate.is_halted(self.contract.agent_id):
            return self._deny(path, raw, 403, {"error": "agent_halted_reauth_required"}, "halted", l5)
        if self.id_jag_policy is not None:
            auth = lower_h.get("authorization", "")
            tok = auth.removeprefix("Bearer ").strip() if auth.startswith("Bearer ") else ""
            rj = verify_id_jag(
                tok,
                self.id_jag_policy,
                dpop_jkt=lower_h.get("dpop-jkt"),
                presented_client_id=lower_h.get("x-client-id"),
            )
            if not rj.valid:
                return self._deny(path, raw, 403, {"error": "id_jag_rejected", "reason": rj.reason}, rj.reason, l2)
        try:
            body = json.loads(raw.decode("utf-8")) if raw else {}
        except (ValueError, UnicodeDecodeError):
            return self._deny(path, raw, 400, {"error": "invalid_json"}, "bad_json", l3)
        if not isinstance(body, dict):
            return self._deny(path, raw, 400, {"error": "json_object_required"}, "bad_obj", l3)

        red = self._vault.redact(canonical_json(body))
        if red.honeytoken_triggered or red.safe_exit == SafeExitAction.TERMINATE:
            if self.reauth_gate is not None:
                self.reauth_gate.halt(self.contract.agent_id, "NB-L3-HONEYTOKEN")
            err: dict[str, object] = {"error": "honeytoken_triggered", "safe_exit": SafeExitAction.TERMINATE.value}
            return self._deny(path, raw, 403, err, "honeytoken", l3)

        target_url = body.get("url")
        if isinstance(target_url, str):
            eg = check_egress_url(target_url, self.contract.allowed_domains)
            if not eg.allowed:
                return self._deny(path, raw, 403, {"error": "egress_blocked", "reason": eg.reason}, eg.reason, l3)
            ok_t, reason_t = self.taint.check_egress_sink("http_post")
            if not ok_t:
                return self._deny(path, raw, 403, {"error": reason_t}, reason_t, l3)

        verdict = "MODIFY" if red.changed else "ALLOW"
        if path == "/v1/mcp":
            mr = validate_mcp_2026_http(headers, body, allowed_tools=self.contract.allowed_tools)
            if not mr.allowed:
                m_err: dict[str, object] = {"error": mr.reason}
                if mr.error_code == HEADER_MISMATCH_CODE:
                    m_err = {"jsonrpc": "2.0", "error": {"code": HEADER_MISMATCH_CODE, "message": mr.reason}}
                return self._deny(path, raw, mr.http_status, m_err, mr.reason, l3)
            raw_params = body.get("params")
            params: dict[str, object] = raw_params if isinstance(raw_params, dict) else {}
            if str(body.get("method", "")) == "tasks/resume":
                tr = self.task_guard.check_access(
                    str(params.get("task_id", "")),
                    agent_id=self.contract.agent_id,
                    human_owner=self.contract.human_owner,
                    scope_hash=self.contract.contract_sha256(),
                    current_precondition_hash=str(params.get("precondition_hash", "")),
                )
                if not tr.allowed:
                    return self._deny(path, raw, tr.http_status, {"error": tr.reason}, tr.reason, l2)
        elif path == "/v1/a2a":
            peer = str(body.get("target_peer", ""))
            dec = self._acs.evaluate(ACSRequest(hook=ACSHookPoint.SUB_AGENT_INVOKE, payload=red.text, target_peer=peer))
            if dec.action == ACSVerdictAction.DENY:
                return self._deny(path, raw, 403, {"error": dec.reason}, dec.rule_id, dec.layer)

        out_bytes = red.text.encode("utf-8") if red.changed else canonical_json_bytes(body)
        status, up_bytes = self._forward(path, out_bytes)
        digest = sha256_hex(out_bytes)
        self._record(path, verdict, digest, l5)
        try:
            parsed_resp = json.loads(up_bytes.decode("utf-8"))
            resp_obj: dict[str, object] = parsed_resp if isinstance(parsed_resp, dict) else {"data": parsed_resp}
        except (ValueError, UnicodeDecodeError):
            resp_obj = {"raw": up_bytes.decode("utf-8", errors="replace")}
        return status, resp_obj, verdict, self._receipt(path, verdict, digest)


def process_stdio_mcp_line(line: str, state: ProxyState) -> str:
    """Filter a single stdio MCP JSON-RPC 2.0 line through the NullBound guard."""
    raw = line.strip().encode("utf-8")
    try:
        msg = json.loads(line)
    except ValueError:
        return canonical_json({"jsonrpc": "2.0", "error": {"code": -32700, "message": "parse_error"}})
    if not isinstance(msg, dict):
        return canonical_json({"jsonrpc": "2.0", "error": {"code": -32600, "message": "invalid_request"}})
    method = str(msg.get("method", ""))
    raw_params = msg.get("params")
    params: dict[str, object] = raw_params if isinstance(raw_params, dict) else {}
    hook = ACSHookPoint.TOOL_CALL if method == "tools/call" else ACSHookPoint.INPUT
    dec = state._acs.evaluate(
        ACSRequest(hook=hook, payload=canonical_json(msg), tool_name=str(params.get("name", "")))
    )
    if dec.action == ACSVerdictAction.DENY:
        state._record(method, f"DENY:{dec.rule_id}", sha256_hex(raw), dec.layer)
        return canonical_json({"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32001, "message": dec.reason}})
    if dec.action == ACSVerdictAction.MODIFY and dec.modified_payload is not None:
        state._record(method, "MODIFY", sha256_hex(raw), dec.layer)
        return dec.modified_payload
    state._record(method, "ALLOW", sha256_hex(raw), dec.layer)
    return canonical_json(msg)


def make_proxy_server(state: ProxyState, port: int = 0) -> ThreadingHTTPServer:
    """Build a hardened localhost ThreadingHTTPServer backed by `state`."""

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def _send_json(self, code: int, obj: dict[str, object], verdict: str, receipt: str) -> None:
            data = canonical_json_bytes(obj)
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-NullBound-Verdict", verdict)
            self.send_header("X-NullBound-Receipt", receipt)
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/health":
                self._send_json(200, {"status": "ok", "version": "1.0.0"}, "ALLOW", "")
            elif self.path == "/v1/agbom":
                bom = generate_agbom(
                    agent_id=state.contract.agent_id,
                    human_owner=state.contract.human_owner,
                    scope_contract_sha256=state.contract.contract_sha256(),
                    components=(),
                    nist_score_pct=100.0,
                    opensandbox_posture="SEALED",
                    id_jag_policy="enabled" if state.id_jag_policy else "optional",
                    mcp_tasks_enabled=True,
                    seed=state.seed,
                    pubkey=state.pubkey,
                )
                self._send_json(200, bom, "ALLOW", "")
            else:
                self._send_json(404, {"error": "not_found"}, "DENY", "")

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            if length < 0 or length > _MAX_BODY_BYTES:
                self._send_json(413, {"error": "body_too_large"}, "DENY", "")
                return
            if self.path not in {"/v1/responses", "/v1/mcp", "/v1/a2a"}:
                self._send_json(404, {"error": "not_found"}, "DENY", "")
                return
            code, obj, verdict, receipt = state.evaluate_http(
                self.path, dict(self.headers.items()), self.rfile.read(length)
            )
            self._send_json(code, obj, verdict, receipt)

    server = ThreadingHTTPServer(("127.0.0.1", port), _Handler)
    server.timeout = _SOCKET_TIMEOUT_S
    return server

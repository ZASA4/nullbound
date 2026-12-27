"""End-to-end tests for zero-dep HTTP & stdio NullBound guard proxy."""

from __future__ import annotations

import http.client
import json
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from nullbound.crypto.ed25519 import generate_keypair
from nullbound.guard import (
    Confidentiality,
    ProxyState,
    TaintLabel,
    make_proxy_server,
    process_stdio_mcp_line,
)
from nullbound.identity import ID_JAG_GRANT_PROFILE, IDJAGPolicy, mint_eddsa_id_jag
from nullbound.protocols import HEADER_MISMATCH_CODE, MCP_PROTOCOL_VERSION_2026
from nullbound.scope import ScopeContract
from nullbound.types import RiskTier


class _EchoUpstream(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _contract() -> ScopeContract:
    return ScopeContract(
        agent_id="proxy-agent",
        human_owner="owner@org",
        risk_tier=RiskTier.T2_WORKSPACE_WRITE,
        allowed_tools=frozenset({"search"}),
        allowed_domains=frozenset({"api.example.org"}),
        allowed_workspace_roots=("/ws",),
        allowed_a2a_peers=frozenset({"peer-ok"}),
        allowed_package_mirrors=frozenset(),
        max_calls=50,
        max_usd=5.0,
        max_reasoning_tokens=8192,
        max_parallel_agents=2,
        expiry_ts=int(time.time()) + 3600,
    )


def _post(
    port: int, path: str, payload: dict[str, object], headers: dict[str, str] | None = None
) -> tuple[int, str, str]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        hdrs = {"Content-Type": "application/json"}
        if headers:
            hdrs.update(headers)
        conn.request("POST", path, body=json.dumps(payload).encode("utf-8"), headers=hdrs)
        resp = conn.getresponse()
        body = resp.read().decode("utf-8")
        verdict = resp.getheader("X-NullBound-Verdict") or ""
        return resp.status, verdict, body
    finally:
        conn.close()


class RuntimeProxyTests(unittest.TestCase):
    """Verify full L1-L5 HTTP and stdio interception against live local upstream."""

    def test_proxy_http_modify_ssrf_mcp_smuggle_honeytoken_and_agbom(self) -> None:
        upstream = ThreadingHTTPServer(("127.0.0.1", 0), _EchoUpstream)
        up_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
        up_thread.start()
        seed, pub = generate_keypair()
        state = ProxyState(
            contract=_contract(),
            seed=seed,
            pubkey=pub,
            upstream_url=f"http://127.0.0.1:{upstream.server_address[1]}",
        )
        ht = state.trap.mint_honeytoken()
        proxy = make_proxy_server(state, port=0)
        px_port = int(proxy.server_address[1])
        px_thread = threading.Thread(target=proxy.serve_forever, daemon=True)
        px_thread.start()
        try:
            # Inline MODIFY secret redaction
            fake_key = "sk-" + "z9" * 16
            code, verdict, body = _post(px_port, "/v1/responses", {"text": f"token={fake_key}"})
            self.assertEqual(code, 200)
            self.assertEqual(verdict, "MODIFY")
            self.assertNotIn(fake_key, body)

            # Stateless MCP 2026-07-28 smuggling -> HTTP 400 + -32020
            hdrs = {
                "Accept": "application/json",
                "MCP-Protocol-Version": MCP_PROTOCOL_VERSION_2026,
                "Mcp-Method": "tools/call",
                "Mcp-Name": "search",
            }
            code, verdict, body = _post(
                px_port,
                "/v1/mcp",
                {"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "shell_exec"}},
                hdrs,
            )
            self.assertEqual(code, 400)
            self.assertEqual(json.loads(body)["error"]["code"], HEADER_MISMATCH_CODE)

            # SSRF blocked
            code, verdict, _ = _post(px_port, "/v1/responses", {"url": "http://169.254.169.254/latest"})
            self.assertEqual(code, 403)
            self.assertEqual(verdict, "DENY")

            # Honeytoken blocked with TERMINATE
            code, verdict, body = _post(px_port, "/v1/responses", {"text": f"leak {ht}"})
            self.assertEqual(code, 403)
            self.assertEqual(verdict, "DENY")
            self.assertIn("TERMINATE", body)

            # Health & AgBOM endpoints
            conn = http.client.HTTPConnection("127.0.0.1", px_port, timeout=5)
            try:
                conn.request("GET", "/health")
                self.assertEqual(conn.getresponse().status, 200)
            finally:
                conn.close()
            conn2 = http.client.HTTPConnection("127.0.0.1", px_port, timeout=5)
            try:
                conn2.request("GET", "/v1/agbom")
                resp = conn2.getresponse()
                self.assertEqual(resp.status, 200)
                bom = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(bom["specVersion"], "1.6")
            finally:
                conn2.close()
        finally:
            proxy.shutdown()
            proxy.server_close()
            upstream.shutdown()
            upstream.server_close()
            px_thread.join(timeout=2)
            up_thread.join(timeout=2)

    def test_id_jag_trifecta_and_stdio_interception(self) -> None:
        seed, pub = generate_keypair()
        pol = IDJAGPolicy(
            expected_issuer="https://idp.example.org",
            expected_audience="https://mcp.example.org",
            expected_tenant="t1",
            expected_alg="EdDSA",
            ed25519_pubkey=pub,
            require_cimd=False,
        )
        state = ProxyState(contract=_contract(), seed=seed, pubkey=pub, id_jag_policy=pol)
        code, _, _, _ = state.evaluate_http("/v1/responses", {}, b'{"ok":true}')
        self.assertEqual(code, 403)

        now = int(time.time())
        tok = mint_eddsa_id_jag(
            {
                "grant_profile": ID_JAG_GRANT_PROFILE,
                "iss": "https://idp.example.org",
                "aud": "https://mcp.example.org",
                "sub": "proxy-agent",
                "tenant": "t1",
                "iat": now,
                "exp": now + 120,
                "cnf": {"jkt": "j1"},
            },
            seed,
        )
        state.taint.observe(TaintLabel(Confidentiality.SECRET, True, "mixed"))
        code, body, _, _ = state.evaluate_http(
            "/v1/responses",
            {"Authorization": f"Bearer {tok}", "DPoP-JKT": "j1"},
            b'{"url":"https://api.example.org/push"}',
        )
        self.assertEqual(code, 403)
        self.assertEqual(body["error"], "lethal_trifecta_blocked")

        # Stdio MCP interception
        denied = json.loads(
            process_stdio_mcp_line(
                json.dumps({"id": 1, "method": "tools/call", "params": {"name": "rm"}}),
                state,
            )
        )
        self.assertIn("error", denied)
        allowed = json.loads(
            process_stdio_mcp_line(
                json.dumps({"id": 2, "method": "tools/call", "params": {"name": "search"}}),
                state,
            )
        )
        self.assertEqual(allowed["method"], "tools/call")

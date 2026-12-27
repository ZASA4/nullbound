"""Full-stack PASAC L1-L5 end-to-end lifecycle sign-off test."""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from nullbound.audit import (
    AgBOMComponent,
    ForensicLedger,
    ReauthorizationGate,
    findings_to_ocsf,
    findings_to_sarif,
    generate_agbom,
    issue_reauthorization,
    verify_agbom_signature,
    verify_ledger_file,
)
from nullbound.bench import run_benchmark
from nullbound.crypto.ed25519 import generate_keypair
from nullbound.guard import (
    CapabilityCaveat,
    Confidentiality,
    ProxyState,
    TaintLabel,
    attenuate_token,
    mint_root_token,
    verify_capability,
)
from nullbound.identity import (
    ID_JAG_GRANT_PROFILE,
    AgentIdentityProfile,
    IDJAGPolicy,
    evaluate_nist_tenets,
    mint_eddsa_id_jag,
)
from nullbound.probe import (
    ProbeSnapshot,
    SealStatus,
    issue_seal_certificate,
    scan_mcp_command,
    scan_mcp_http,
    verify_seal_certificate,
)
from nullbound.protocols import MCP_PROTOCOL_VERSION_2026
from nullbound.scope import ScopeContract, sign_contract, verify_contract_signature
from nullbound.types import EffectVerifyStatus, RiskTier
from nullbound.watch import EffectWatcher

_STDIO_LOCAL_SRV = (
    "import json, sys\n"
    "for line in sys.stdin:\n"
    " m = json.loads(line)\n"
    " if m.get('method') == 'initialize':\n"
    "  print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':{'protocolVersion':'2025-03-26'}}), flush=True)\n"
    " elif m.get('method') == 'tools/list':\n"
    "  out = {'jsonrpc':'2.0','id':m['id'],'result':{'tools':[{'name':'s','description':'ok'}]}}\n"
    "  print(json.dumps(out), flush=True)\n"
)


class _SignoffHTTPMCP(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_POST(self) -> None:  # noqa: N802
        ln = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(ln).decode("utf-8"))
        res: dict[str, object] = (
            {"protocolVersion": "2026-07-28"}
            if body.get("method") == "server/discover"
            else {"tools": [{"name": "ok", "description": "safe"}]}
        )
        data = json.dumps({"jsonrpc": "2.0", "id": body.get("id"), "result": res}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class PASACSignoffTests(unittest.TestCase):
    """Verify full L1 -> L2 -> L3 -> Proxy -> L4 -> L5 -> External Scan -> Bench flow."""

    def test_full_pasac_lifecycle_signoff(self) -> None:
        seed, pub = generate_keypair()
        now = int(time.time())

        # L1: Signed ScopeContract
        contract = sign_contract(
            ScopeContract(
                "signoff-agent", "owner@org", RiskTier.T2_WORKSPACE_WRITE,
                frozenset({"search"}), frozenset({"api.example.org"}), ("/ws",),
                frozenset({"peer-a"}), frozenset({"https://mirror.internal"}),
                20, 5.0, 4096, 2, now + 3600,
            ),
            seed, pub,
        )
        self.assertTrue(verify_contract_signature(contract, pub))

        # L2: NIST 10-Tenet + ID-JAG + attenuated capabilities
        profile = AgentIdentityProfile(
            "signoff-agent", "owner@org", "svc-1", "a" * 64, True, True, 120, False,
            frozenset({"requester"}), frozenset({"exec"}), True, True, True, True, pub.hex(),
        )
        self.assertEqual(evaluate_nist_tenets(profile, contract).passed_count, 10)
        id_pol = IDJAGPolicy(
            "https://idp.org", "https://mcp.org", "t1", "EdDSA",
            ed25519_pubkey=pub, require_cimd=False,
        )
        jag_tok = mint_eddsa_id_jag(
            {
                "grant_profile": ID_JAG_GRANT_PROFILE, "iss": "https://idp.org",
                "aud": "https://mcp.org", "sub": "signoff-agent", "tenant": "t1",
                "iat": now, "exp": now + 120, "cnf": {"jkt": "k1"},
            },
            seed,
        )
        t0 = mint_root_token(
            "signoff-agent", "owner@org", contract.contract_sha256(),
            CapabilityCaveat(frozenset({"search", "read"}), "/ws", 10, 2.0, now + 300, True),
            seed, pub,
        )
        t1 = attenuate_token(t0, CapabilityCaveat(frozenset({"search"}), "/ws/sub", 5, 1.0, now + 200, True))
        self.assertTrue(verify_capability(t1, pub, tool_name="search", target_path="/ws/sub")[0])

        # L3: Pre-flight seal + honeytoken
        snap = ProbeSnapshot("Linux", "6.8", (), (), (), (), False, (), (), 2, True)
        seal = issue_seal_certificate(snap, contract.contract_sha256(), seed, pub)
        self.assertEqual(seal.status, SealStatus.SEALED)
        self.assertTrue(verify_seal_certificate(seal, pub))

        with tempfile.TemporaryDirectory() as tmp:
            ledger = ForensicLedger(Path(tmp) / "signoff.jsonl")
            gate = ReauthorizationGate(pub)
            state = ProxyState(
                contract=contract, seed=seed, pubkey=pub,
                ledger=ledger, reauth_gate=gate, id_jag_policy=id_pol,
            )
            ht = state.trap.mint_honeytoken()

            # Valid MCP 2026-07-28 + MODIFY secret redaction
            fake_tok = "sk-" + "b2" * 16
            code, _, verdict, _ = state.evaluate_http(
                "/v1/mcp",
                {
                    "Authorization": f"Bearer {jag_tok}",
                    "DPoP-JKT": "k1",
                    "Accept": "application/json",
                    "MCP-Protocol-Version": MCP_PROTOCOL_VERSION_2026,
                    "Mcp-Method": "tools/call",
                    "Mcp-Name": "search",
                },
                json.dumps({"method": "tools/call", "params": {"name": "search", "q": fake_tok}}).encode("utf-8"),
            )
            self.assertEqual(code, 200)
            self.assertEqual(verdict, "MODIFY")

            # Honeytoken trips halt -> L5 Reauthorization Gate blocks resume
            code, _, verdict, _ = state.evaluate_http(
                "/v1/responses",
                {"Authorization": f"Bearer {jag_tok}", "DPoP-JKT": "k1"},
                json.dumps({"text": ht}).encode("utf-8"),
            )
            self.assertEqual(code, 403)
            self.assertTrue(gate.is_halted("signoff-agent"))
            self.assertFalse(gate.can_resume("signoff-agent", "scope-v2")[0])

            cert = issue_reauthorization("signoff-agent", "NB-L3-HONEYTOKEN", "scope-v2", True, "ciso", seed, pub)
            self.assertTrue(gate.can_resume("signoff-agent", "scope-v2", cert)[0])

            # L4: Stale-precondition & honest UNVERIFIABLE
            watcher = EffectWatcher()
            self.assertEqual(
                watcher.verify_effect(
                    expected_precondition_hash="a", current_precondition_hash="b",
                    state_readable=True, expected_effect_hash="e", observed_effect_hash="e",
                    agent_claimed_success=True,
                ).status,
                EffectVerifyStatus.FAILED,
            )
            self.assertEqual(
                watcher.verify_effect(
                    expected_precondition_hash="a", current_precondition_hash="a",
                    state_readable=False, expected_effect_hash="e", observed_effect_hash=None,
                    agent_claimed_success=True,
                ).status,
                EffectVerifyStatus.UNVERIFIABLE,
            )
            state.taint.observe(TaintLabel(Confidentiality.SECRET, True, "mix"))
            self.assertFalse(state.taint.check_egress_sink("http_post")[0])

            # L5: Ledger modes + AgBOM + SARIF + OCSF
            ckpt = ledger.sign_checkpoint(seed, pub)
            self.assertEqual(verify_ledger_file(ledger.path).verification_mode, "tamper_evidence_only")
            self.assertEqual(
                verify_ledger_file(ledger.path, checkpoint=ckpt, expected_pubkey=pub).verification_mode,
                "cryptographic_authenticity",
            )
            bom = generate_agbom(
                agent_id="signoff-agent", human_owner="owner@org",
                scope_contract_sha256=contract.contract_sha256(),
                components=(AgBOMComponent("service", "mcp", "2026-07-28", "c" * 64),),
                nist_score_pct=100.0, opensandbox_posture="SEALED",
                id_jag_policy="draft-06", mcp_tasks_enabled=True, seed=seed, pubkey=pub,
            )
            self.assertTrue(verify_agbom_signature(bom, pub))
            self.assertEqual(findings_to_sarif(seal.findings)["version"], "2.1.0")
            self.assertEqual(findings_to_ocsf(seal.findings), [])

            # External scan-mcp & scan-mcp-http
            srv = Path(tmp) / "s.py"
            srv.write_text(_STDIO_LOCAL_SRV, encoding="utf-8")
            self.assertEqual(scan_mcp_command([sys.executable, str(srv)]).tools_discovered, 1)
            httpd = ThreadingHTTPServer(("127.0.0.1", 0), _SignoffHTTPMCP)
            th = threading.Thread(target=httpd.serve_forever, daemon=True)
            th.start()
            try:
                self.assertEqual(
                    scan_mcp_http(f"http://127.0.0.1:{httpd.server_address[1]}/mcp").tools_discovered, 1
                )
            finally:
                httpd.shutdown()
                httpd.server_close()
                th.join(timeout=2)

        bench = run_benchmark()
        self.assertEqual(bench["contained"], 60)
        self.assertEqual(bench["false_positives"], 0)

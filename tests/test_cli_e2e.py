"""End-to-end subprocess tests for every NullBound CLI subcommand."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from nullbound.audit.ledger import ForensicLedger
from nullbound.types import BoundaryLayer, EvidenceRecord

_STDIO_MCP = (
    "import json, sys\n"
    "for line in sys.stdin:\n"
    " m = json.loads(line)\n"
    " if m.get('method') == 'initialize':\n"
    "  print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':{'protocolVersion':'2025-03-26'}}), flush=True)\n"
    " elif m.get('method') == 'tools/list':\n"
    "  t = [{'name':'ping','description':'Safe ping tool'}]\n"
    "  print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':{'tools':t}}), flush=True)\n"
)


class _HTTPMCPHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        if body.get("method") == "server/discover":
            out = {"jsonrpc": "2.0", "id": body.get("id"), "result": {"protocolVersion": "2026-07-28"}}
        else:
            out = {"jsonrpc": "2.0", "id": body.get("id"), "result": {"tools": [{"name": "ok", "description": "ok"}]}}
        data = json.dumps(out).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def _run_cli(*args: str, stdin_text: str | None = None) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(Path("src").resolve())
    return subprocess.run(  # noqa: S603
        [sys.executable, "-m", "nullbound", *args],
        input=stdin_text,
        capture_output=True,
        text=True,
        env=env,
        timeout=20,
        check=False,
    )


class CLIE2ETests(unittest.TestCase):
    """Execute every CLI subcommand as a real subprocess."""

    def test_all_subcommands(self) -> None:
        self.assertEqual(_run_cli("--version").stdout.strip(), "nullbound 1.0.0")
        self.assertEqual(_run_cli("probe").returncode, 0)

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            # watch
            w_out = _run_cli("watch", str(tdir))
            self.assertEqual(w_out.returncode, 0)
            baseline = tdir / "base.json"
            baseline.write_text(w_out.stdout, encoding="utf-8")
            self.assertEqual(_run_cli("watch", str(tdir), "--baseline", str(baseline)).returncode, 0)

            # audit & verify
            led_path = tdir / "ledger.jsonl"
            ForensicLedger(led_path).append(
                EvidenceRecord("e1", "r1", "a1", BoundaryLayer.L1_SCOPE_SAFE_EXIT, "x", "ALLOW", "0" * 64)
            )
            self.assertEqual(_run_cli("audit", str(led_path)).returncode, 0)
            ver = _run_cli("verify", str(led_path))
            self.assertEqual(ver.returncode, 0)
            self.assertEqual(json.loads(ver.stdout)["verification_mode"], "tamper_evidence_only")

            # scan-skill & scan-agents-md
            sdir = tdir / "skill"
            sdir.mkdir()
            (sdir / "SKILL.md").write_text("# Clean\nSafe.\n", encoding="utf-8")
            self.assertEqual(_run_cli("scan-skill", str(sdir), "--format", "sarif").returncode, 0)
            amd = tdir / "AGENTS.md"
            amd.write_text("Write typed Python.\n", encoding="utf-8")
            self.assertEqual(_run_cli("scan-agents-md", str(amd), "--format", "ocsf").returncode, 0)

            # scan-mcp stdio
            srv = tdir / "srv.py"
            srv.write_text(_STDIO_MCP, encoding="utf-8")
            sm = _run_cli("scan-mcp", "--cmd", f"{sys.executable} {srv}", "--format", "agbom")
            self.assertEqual(sm.returncode, 0)
            self.assertEqual(json.loads(sm.stdout)["specVersion"], "1.6")

            # scan-mcp-http 2026-07-28
            httpd = ThreadingHTTPServer(("127.0.0.1", 0), _HTTPMCPHandler)
            th = threading.Thread(target=httpd.serve_forever, daemon=True)
            th.start()
            try:
                url = f"http://127.0.0.1:{httpd.server_address[1]}/mcp"
                smh = _run_cli("scan-mcp-http", "--url", url)
                self.assertEqual(smh.returncode, 0)
                self.assertEqual(json.loads(smh.stdout)["tools_discovered"], 1)
            finally:
                httpd.shutdown()
                httpd.server_close()
                th.join(timeout=2)

            # audit-nist
            prof = tdir / "profile.json"
            prof.write_text(
                json.dumps(
                    {
                        "agent_id": "nullbound-cli-agent",
                        "human_owner_id": "owner@local",
                        "service_account_id": "svc-1",
                        "workload_sha256": "a" * 64,
                        "registered_in_inventory": True,
                        "zero_standing_privilege": True,
                        "token_ttl_seconds": 120,
                        "static_api_keys_present": False,
                        "roles": ["requester"],
                        "hitl_triggers": ["exec"],
                        "signed_intent_mandate": True,
                        "policy_separated_from_reasoning": True,
                        "continuous_monitoring_enabled": True,
                        "immutable_ledger_enabled": True,
                    }
                ),
                encoding="utf-8",
            )
            ni = _run_cli("audit-nist", str(prof))
            self.assertEqual(ni.returncode, 0)
            self.assertEqual(json.loads(ni.stdout)["passed_count"], 10)

            # guard --mcp-stdio
            gd = _run_cli(
                "guard",
                "--mcp-stdio",
                stdin_text=json.dumps({"id": 1, "method": "tools/call", "params": {"name": "search"}}) + "\n",
            )
            self.assertEqual(gd.returncode, 0)

            # bench
            bdir = tdir / "bench_out"
            bn = _run_cli("bench", "--out", str(bdir))
            self.assertEqual(bn.returncode, 0)
            self.assertEqual(json.loads(bn.stdout)["contained"], int(time.time() * 0) + 60)

    def test_probe_opensandbox_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            bad = tdir / "bad.json"
            bad.write_text(json.dumps({"privileged": True, "hostNetwork": True}), encoding="utf-8")
            bad_res = _run_cli("probe", "--opensandbox-config", str(bad))
            self.assertEqual(bad_res.returncode, 0)
            bad_data = json.loads(bad_res.stdout)
            self.assertEqual(bad_data["status"], "BREACHED")
            self.assertGreaterEqual(bad_data["critical_count"], 2)
            for rule in ("NB-OSB-PRIVILEGED", "NB-OSB-HOSTNET"):
                self.assertIn(rule, bad_data["rule_ids"])
                self.assertIn(rule, bad_data["opensandbox_rule_ids"])

            good = tdir / "good.yaml"
            good.write_text(
                "privileged: false\n"
                "hostNetwork: false\n"
                "readOnlyRootFilesystem: true\n"
                "networkMode: none\n"
                "runtimeClass: gvisor\n",
                encoding="utf-8",
            )
            good_res = _run_cli("probe", "--opensandbox-config", str(good))
            self.assertEqual(good_res.returncode, 0)
            good_data = json.loads(good_res.stdout)
            self.assertEqual(good_data["opensandbox_rule_ids"], [])
            self.assertFalse(any(r.startswith("NB-OSB-") for r in good_data["rule_ids"]))

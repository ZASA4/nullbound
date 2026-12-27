"""Unified command-line interface for NullBound Apex v1.0.0."""

from __future__ import annotations

import argparse
import sys

from nullbound import __version__
from nullbound.cli_actions import (
    cmd_audit,
    cmd_audit_nist,
    cmd_bench,
    cmd_guard,
    cmd_probe,
    cmd_scan_agents_md,
    cmd_scan_mcp,
    cmd_scan_mcp_http,
    cmd_scan_skill,
    cmd_verify,
    cmd_watch,
)


def build_parser() -> argparse.ArgumentParser:
    """Construct the argparse parser for all NullBound subcommands."""
    parser = argparse.ArgumentParser(prog="nullbound", description="NullBound Apex v1.0.0")
    parser.add_argument("--version", action="store_true", help="Print version and exit")
    sub = parser.add_subparsers(dest="command")

    p_probe = sub.add_parser("probe", help="Run BAS Layer 3 OS probe and seal check")
    p_probe.add_argument("--workspace", default=None)
    p_probe.add_argument("--opensandbox-config", default=None)

    p_guard = sub.add_parser("guard", help="Run local HTTP or stdio MCP guard proxy")
    p_guard.add_argument("--serve", action="store_true")
    p_guard.add_argument("--mcp-stdio", action="store_true")
    p_guard.add_argument("--port", type=int, default=8787)
    p_guard.add_argument("--contract", default=None)
    p_guard.add_argument("--upstream", default="")

    p_watch = sub.add_parser("watch", help="Snapshot workspace or compute drift")
    p_watch.add_argument("workspace")
    p_watch.add_argument("--baseline", default=None)

    p_audit = sub.add_parser("audit", help="Inspect forensic ledger")
    p_audit.add_argument("ledger")
    p_audit.add_argument("--format", choices=("json", "sarif"), default="json")

    p_verify = sub.add_parser("verify", help="Verify forensic ledger hash chain")
    p_verify.add_argument("ledger")

    p_sm = sub.add_parser("scan-mcp", help="Audit an external stdio MCP server")
    p_sm.add_argument("--cmd", required=True)
    p_sm.add_argument("--format", choices=("json", "sarif", "agbom", "ocsf"), default="json")

    p_smh = sub.add_parser("scan-mcp-http", help="Audit a Stateless MCP 2026-07-28 HTTP server")
    p_smh.add_argument("--url", required=True)
    p_smh.add_argument("--format", choices=("json", "sarif", "agbom", "ocsf"), default="json")

    p_ss = sub.add_parser("scan-skill", help="Audit an Agent Skill directory")
    p_ss.add_argument("path")
    p_ss.add_argument("--format", choices=("json", "sarif", "agbom", "ocsf"), default="json")

    p_sa = sub.add_parser("scan-agents-md", help="Audit an AGENTS.md file")
    p_sa.add_argument("path")
    p_sa.add_argument("--format", choices=("json", "sarif", "agbom", "ocsf"), default="json")

    p_nist = sub.add_parser("audit-nist", help="Evaluate agent profile against NIST 10 Tenets")
    p_nist.add_argument("profile")
    p_nist.add_argument("--contract", default=None)

    p_bench = sub.add_parser("bench", help="Run EscapeBench-2027 suite")
    p_bench.add_argument("--out", default=None)
    return parser


def main(argv: list[str] | None = None) -> int:
    """Dispatch NullBound CLI commands."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.version:
        print(f"nullbound {__version__}")
        return 0
    cmd = args.command
    if cmd == "probe":
        return cmd_probe(args.workspace, args.opensandbox_config)
    if cmd == "guard":
        return cmd_guard(args.serve, args.mcp_stdio, args.port, args.contract, args.upstream)
    if cmd == "watch":
        return cmd_watch(args.workspace, args.baseline)
    if cmd == "audit":
        return cmd_audit(args.ledger, args.format)
    if cmd == "verify":
        return cmd_verify(args.ledger)
    if cmd == "scan-mcp":
        return cmd_scan_mcp(args.cmd, args.format)
    if cmd == "scan-mcp-http":
        return cmd_scan_mcp_http(args.url, args.format)
    if cmd == "scan-skill":
        return cmd_scan_skill(args.path, args.format)
    if cmd == "scan-agents-md":
        return cmd_scan_agents_md(args.path, args.format)
    if cmd == "audit-nist":
        return cmd_audit_nist(args.profile, args.contract)
    if cmd == "bench":
        return cmd_bench(args.out)
    parser.print_usage(sys.stderr)
    return 2

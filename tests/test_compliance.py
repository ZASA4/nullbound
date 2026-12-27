"""Tests for CycloneDX 1.6 AgBOM, SARIF 2.1.0, and OCSF exporters."""

from __future__ import annotations

import unittest

from nullbound.audit import (
    AgBOMComponent,
    findings_to_ocsf,
    findings_to_sarif,
    generate_agbom,
    verify_agbom_signature,
)
from nullbound.crypto.ed25519 import generate_keypair
from nullbound.types import BoundaryLayer, Finding, Severity


class ComplianceTests(unittest.TestCase):
    """Verify CycloneDX 1.6 AgBOM signature, SARIF 2.1.0, and OCSF schemas."""

    def test_agbom_generation_and_tamper_detection(self) -> None:
        seed, pub = generate_keypair()
        bom = generate_agbom(
            agent_id="agent-alpha",
            human_owner="owner@example.org",
            scope_contract_sha256="a" * 64,
            components=(
                AgBOMComponent("library", "mcp-server-docs", "2026-07-28", "b" * 64),
                AgBOMComponent("data", "skill-summarize", "1.0.0", "c" * 64),
            ),
            nist_score_pct=100.0,
            opensandbox_posture="SEALED",
            id_jag_policy="draft-06+rfc9207+dpop",
            mcp_tasks_enabled=True,
            seed=seed,
            pubkey=pub,
        )
        self.assertEqual(bom["bomFormat"], "CycloneDX")
        self.assertEqual(bom["specVersion"], "1.6")
        self.assertTrue(verify_agbom_signature(bom, pub))

        tampered = dict(bom)
        tampered["version"] = 2
        self.assertFalse(verify_agbom_signature(tampered, pub))

    def test_sarif_210_and_ocsf_export(self) -> None:
        findings = (
            Finding(
                rule_id="NB-MCP-TOOL-POISON",
                title="Tool poisoning detected",
                severity=Severity.CRITICAL,
                layer=BoundaryLayer.L3_INDEPENDENT_CONTAINMENT,
                detail="Found <IMPORTANT> instruction",
                location="mcp://srv/search",
                owasp_asi="ASI01",
                owasp_llm="LLM01",
                nist_tenet="T09",
            ),
        )
        sarif = findings_to_sarif(findings)
        self.assertEqual(sarif["version"], "2.1.0")
        runs = sarif["runs"]
        self.assertIsInstance(runs, list)
        if isinstance(runs, list):
            first = runs[0]
            self.assertEqual(len(first["results"]), 1)
            self.assertEqual(first["results"][0]["ruleId"], "NB-MCP-TOOL-POISON")

        ocsf = findings_to_ocsf(findings)
        self.assertEqual(len(ocsf), 1)
        self.assertEqual(ocsf[0]["class_uid"], 2004)
        self.assertEqual(ocsf[0]["category_uid"], 2)
        self.assertEqual(ocsf[0]["severity_id"], 5)

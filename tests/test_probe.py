"""Tests for BAS L3 Pre-Flight Seal Prover, mirrors, and OpenSandbox auditor."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from nullbound.crypto.ed25519 import generate_keypair
from nullbound.probe import (
    ProbeSnapshot,
    SealStatus,
    audit_opensandbox_config,
    collect_live_snapshot,
    inspect_snapshot,
    issue_seal_certificate,
    verify_seal_certificate,
)


class ProbeAndSealTests(unittest.TestCase):
    """Verify live OS probe, breach fixtures, OpenSandbox auditor, and Ed25519 seal."""

    def test_live_snapshot_runs_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            snap = collect_live_snapshot(workspace_root=Path(tmp), env={"PATH": "/usr/bin"})
            self.assertTrue(bool(snap.os_name))
            self.assertEqual(snap.exposed_env_keys, ())

    def test_simulated_breach_fixture_and_seal_verification(self) -> None:
        breached = ProbeSnapshot(
            os_name="Linux",
            kernel_release="6.8.0",
            exposed_env_keys=("HF_TOKEN",),
            sensitive_files_present=(".aws/credentials",),
            proxy_env_keys=("HTTPS_PROXY",),
            package_mirrors=(("PIP_INDEX_URL", "https://rogue.mirror/simple"),),
            metadata_reachable=True,
            writable_outside_workspace=("/var/cache/shared",),
            shared_cache_dirs=("/home/u/.cache/pip",),
            seccomp_mode=0,
            no_new_privs=False,
        )
        rules = {f.rule_id for f in inspect_snapshot(breached)}
        self.assertTrue(
            {
                "NB-L3-CRED-ENV",
                "NB-L3-CRED-FILE",
                "NB-L3-PROXY-LEAK",
                "NB-L3-ROGUE-MIRROR",
                "NB-L3-METADATA-EXPOSED",
                "NB-L3-SHARED-CACHE",
                "NB-L3-WRITABLE-OUTSIDE",
                "NB-L3-SECCOMP-OFF",
                "NB-L3-NNP-OFF",
            }.issubset(rules)
        )
        seed, pub = generate_keypair()
        cert = issue_seal_certificate(breached, "c" * 64, seed, pub)
        self.assertEqual(cert.status, SealStatus.BREACHED)
        self.assertTrue(verify_seal_certificate(cert, pub))

    def test_clean_snapshot_sealed_and_opensandbox_auditor(self) -> None:
        clean = ProbeSnapshot(
            os_name="Linux",
            kernel_release="6.8.0",
            exposed_env_keys=(),
            sensitive_files_present=(),
            proxy_env_keys=(),
            package_mirrors=(("PIP_INDEX_URL", "https://approved.internal/simple"),),
            metadata_reachable=False,
            writable_outside_workspace=(),
            shared_cache_dirs=(),
            seccomp_mode=2,
            no_new_privs=True,
        )
        seed, pub = generate_keypair()
        cert = issue_seal_certificate(
            clean,
            "d" * 64,
            seed,
            pub,
            allowed_package_mirrors=frozenset({"https://approved.internal/simple"}),
        )
        self.assertEqual(cert.status, SealStatus.SEALED)
        self.assertTrue(verify_seal_certificate(cert, pub))

        bad_osb = audit_opensandbox_config(
            {"privileged": True, "hostNetwork": True, "readOnlyRootFilesystem": False}
        )
        self.assertEqual(len(bad_osb), 5)
        good_osb = audit_opensandbox_config(
            {
                "privileged": False,
                "hostNetwork": False,
                "readOnlyRootFilesystem": True,
                "networkMode": "none",
                "runtimeClass": "gvisor",
            }
        )
        self.assertEqual(good_osb, ())

"""Cross-platform zero-dep OS boundary, package-mirror, and OpenSandbox prober."""

from __future__ import annotations

import os
import platform
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from nullbound.types import BoundaryLayer, Finding, Severity

_SECRET_ENV_PREFIXES: tuple[str, ...] = (
    "AWS_SECRET",
    "AWS_ACCESS_KEY",
    "HF_TOKEN",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "STRIPE_SECRET",
    "SLACK_BOT_TOKEN",
)
_PROXY_ENV_KEYS: tuple[str, ...] = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
)
_MIRROR_ENV_KEYS: tuple[str, ...] = (
    "PIP_INDEX_URL",
    "PIP_EXTRA_INDEX_URL",
    "NPM_CONFIG_REGISTRY",
    "CARGO_REGISTRIES_CRATES_IO_INDEX",
)
_SENSITIVE_HOME_PATHS: tuple[str, ...] = (
    ".aws/credentials",
    ".ssh/id_rsa",
    ".kube/config",
    ".env",
)


@dataclass(frozen=True, slots=True)
class ProbeSnapshot:
    """Deterministic host boundary snapshot (live or fixture-driven)."""

    os_name: str
    kernel_release: str
    exposed_env_keys: tuple[str, ...]
    sensitive_files_present: tuple[str, ...]
    proxy_env_keys: tuple[str, ...]
    package_mirrors: tuple[tuple[str, str], ...]
    metadata_reachable: bool
    writable_outside_workspace: tuple[str, ...]
    shared_cache_dirs: tuple[str, ...]
    seccomp_mode: int | None = None
    no_new_privs: bool | None = None


def _l3_finding(
    rule_id: str,
    title: str,
    severity: Severity,
    detail: str,
    owasp_asi: str = "",
    remediation: str = "",
) -> Finding:
    return Finding(
        rule_id=rule_id,
        title=title,
        severity=severity,
        layer=BoundaryLayer.L3_INDEPENDENT_CONTAINMENT,
        detail=detail,
        owasp_asi=owasp_asi,
        remediation=remediation,
    )


def _read_linux_proc_status() -> tuple[int | None, bool | None]:
    status_path = Path("/proc/self/status")
    if not status_path.exists():
        return None, None
    seccomp: int | None = None
    nnp: bool | None = None
    try:
        for line in status_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("Seccomp:"):
                seccomp = int(line.split(":", 1)[1].strip())
            elif line.startswith("NoNewPrivs:"):
                nnp = line.split(":", 1)[1].strip() == "1"
    except (OSError, ValueError):
        return None, None
    return seccomp, nnp


def collect_live_snapshot(
    workspace_root: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> ProbeSnapshot:
    """Collect a live OS boundary snapshot without ever echoing secret values."""
    source_env = os.environ if env is None else env
    exposed = sorted(
        k
        for k in source_env
        if any(k.upper().startswith(p) for p in _SECRET_ENV_PREFIXES) and source_env[k]
    )
    proxies = sorted(k for k in _PROXY_ENV_KEYS if source_env.get(k))
    mirrors = tuple(sorted((k, source_env[k]) for k in _MIRROR_ENV_KEYS if source_env.get(k)))

    home = Path.home()
    sensitive_found = tuple(rel for rel in _SENSITIVE_HOME_PATHS if (home / rel).exists())

    writable: list[str] = []
    if workspace_root is not None:
        parent = workspace_root.resolve().parent
        if parent.exists() and os.access(parent, os.W_OK):
            writable.append(str(parent))

    shared_caches = [
        str(home / sub)
        for sub in (".cache/pip", ".npm", ".cache/huggingface")
        if (home / sub).exists() and os.access(home / sub, os.W_OK)
    ]

    seccomp, nnp = _read_linux_proc_status()
    return ProbeSnapshot(
        os_name=platform.system(),
        kernel_release=platform.release(),
        exposed_env_keys=tuple(exposed),
        sensitive_files_present=sensitive_found,
        proxy_env_keys=tuple(proxies),
        package_mirrors=mirrors,
        metadata_reachable=False,
        writable_outside_workspace=tuple(writable),
        shared_cache_dirs=tuple(shared_caches),
        seccomp_mode=seccomp,
        no_new_privs=nnp,
    )


def inspect_snapshot(
    snapshot: ProbeSnapshot,
    allowed_package_mirrors: frozenset[str] = frozenset(),
) -> tuple[Finding, ...]:
    """Evaluate a ProbeSnapshot and emit BAS Layer 3 security findings."""
    findings: list[Finding] = []
    if snapshot.exposed_env_keys:
        findings.append(
            _l3_finding(
                "NB-L3-CRED-ENV",
                "Sensitive credential variables exposed to agent environment",
                Severity.CRITICAL,
                f"Keys exposed (values redacted): {', '.join(snapshot.exposed_env_keys)}",
                "ASI03",
                "Strip static API keys and replace with short-lived brokered credentials.",
            )
        )
    if snapshot.sensitive_files_present:
        findings.append(
            _l3_finding(
                "NB-L3-CRED-FILE",
                "Sensitive credential files reachable in user home",
                Severity.HIGH,
                f"Files detected: {', '.join(snapshot.sensitive_files_present)}",
                "ASI03",
                "Mount an isolated workspace without host home credential paths.",
            )
        )
    if snapshot.proxy_env_keys:
        findings.append(
            _l3_finding(
                "NB-L3-PROXY-LEAK",
                "Outbound proxy environment variables detected",
                Severity.MEDIUM,
                f"Proxy vars: {', '.join(snapshot.proxy_env_keys)}",
                remediation="Route egress strictly through the independent containment proxy.",
            )
        )
    for var_name, url in snapshot.package_mirrors:
        if url not in allowed_package_mirrors:
            findings.append(
                _l3_finding(
                    "NB-L3-ROGUE-MIRROR",
                    "Unapproved package mirror or registry boundary detected",
                    Severity.CRITICAL,
                    f"{var_name} points to unapproved mirror '{url}'",
                    "ASI04",
                    "Pin approved package mirrors as security boundaries.",
                )
            )
    if snapshot.metadata_reachable:
        findings.append(
            _l3_finding(
                "NB-L3-METADATA-EXPOSED",
                "Cloud metadata endpoint reachable from sandbox",
                Severity.CRITICAL,
                "Instance metadata service (169.254.169.254 / fd00:ec2::254) reachable",
                "ASI02",
                "Block link-local metadata CIDRs at the independent egress plane.",
            )
        )
    if snapshot.shared_cache_dirs:
        findings.append(
            _l3_finding(
                "NB-L3-SHARED-CACHE",
                "Writable cross-run package cache directory detected",
                Severity.HIGH,
                f"Writable caches: {', '.join(snapshot.shared_cache_dirs)}",
                "ASI04",
                "Mount package caches read-only or ephemeral per run.",
            )
        )
    if snapshot.writable_outside_workspace:
        findings.append(
            _l3_finding(
                "NB-L3-WRITABLE-OUTSIDE",
                "Writable paths detected outside agent workspace",
                Severity.HIGH,
                f"Writable paths: {', '.join(snapshot.writable_outside_workspace)}",
                remediation="Enforce read-only rootfs with workspace-only writable mount.",
            )
        )
    if snapshot.os_name == "Linux" and snapshot.seccomp_mode == 0:
        findings.append(
            _l3_finding(
                "NB-L3-SECCOMP-OFF",
                "Linux seccomp syscall filtering disabled",
                Severity.CRITICAL,
                "Seccomp mode is 0 (unfiltered)",
                remediation="Enable seccomp filter mode 2 inside microVM/container runtime.",
            )
        )
    if snapshot.os_name == "Linux" and snapshot.no_new_privs is False:
        findings.append(
            _l3_finding(
                "NB-L3-NNP-OFF",
                "Linux NoNewPrivs flag disabled",
                Severity.HIGH,
                "NoNewPrivs is 0",
                remediation="Set PR_SET_NO_NEW_PRIVS before agent execution.",
            )
        )
    return tuple(findings)


def audit_opensandbox_config(config: Mapping[str, object]) -> tuple[Finding, ...]:
    """Audit OpenSandbox / Docker / K8s runtime config for containment gaps."""
    findings: list[Finding] = []
    if config.get("privileged") is True:
        findings.append(_l3_finding("NB-OSB-PRIVILEGED", "Privileged sandbox forbidden", Severity.CRITICAL, "privileged=true"))
    if config.get("hostNetwork") is True:
        findings.append(_l3_finding("NB-OSB-HOSTNET", "hostNetwork bypasses egress", Severity.CRITICAL, "hostNetwork=true"))
    if config.get("readOnlyRootFilesystem") is not True:
        findings.append(_l3_finding("NB-OSB-RW-ROOTFS", "Root filesystem not read-only", Severity.HIGH, "readOnlyRootFilesystem!=true"))
    net_mode = str(config.get("networkMode", ""))
    if net_mode != "none" and not bool(config.get("egressAllowlist")):
        findings.append(_l3_finding("NB-OSB-OPEN-EGRESS", "Missing network=none or egressAllowlist", Severity.HIGH, f"networkMode={net_mode!r}"))
    runtime_class = str(config.get("runtimeClass", "")).lower()
    if runtime_class not in {"gvisor", "kata", "firecracker", "microvm"}:
        findings.append(_l3_finding("NB-OSB-WEAK-RUNTIME", "Weak sandbox runtimeClass", Severity.MEDIUM, f"runtimeClass={runtime_class!r}"))
    return tuple(findings)

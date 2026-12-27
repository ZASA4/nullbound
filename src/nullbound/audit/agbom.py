"""CycloneDX 1.6-compatible Agent Bill of Materials (AgBOM) generator."""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from nullbound import __version__
from nullbound.crypto.ed25519 import sign, verify
from nullbound.crypto.merkle import canonical_json_bytes
from nullbound.types import utc_now_iso


@dataclass(frozen=True, slots=True)
class AgBOMComponent:
    """Cataloged component inside an AgBOM (MCP server, skill, peer, runtime)."""

    component_type: str
    name: str
    version: str
    sha256_digest: str
    properties: tuple[tuple[str, str], ...] = ()


def generate_agbom(
    *,
    agent_id: str,
    human_owner: str,
    scope_contract_sha256: str,
    components: tuple[AgBOMComponent, ...],
    nist_score_pct: float,
    opensandbox_posture: str,
    id_jag_policy: str,
    mcp_tasks_enabled: bool,
    seed: bytes,
    pubkey: bytes,
) -> dict[str, object]:
    """Emit a CycloneDX 1.6-compatible AgBOM JSON document signed with Ed25519."""
    bom_components: list[dict[str, object]] = []
    for comp in components:
        entry: dict[str, object] = {
            "type": comp.component_type,
            "name": comp.name,
            "version": comp.version,
            "hashes": [{"alg": "SHA-256", "content": comp.sha256_digest}],
        }
        if comp.properties:
            entry["properties"] = [{"name": k, "value": v} for k, v in comp.properties]
        bom_components.append(entry)

    bom: dict[str, object] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, agent_id + scope_contract_sha256)}",
        "version": 1,
        "metadata": {
            "timestamp": utc_now_iso(),
            "tools": {
                "components": [
                    {"type": "application", "name": "nullbound", "version": __version__}
                ]
            },
            "component": {
                "type": "application",
                "name": agent_id,
                "version": __version__,
                "properties": [
                    {"name": "nullbound:human_owner", "value": human_owner},
                    {"name": "nullbound:scope_contract_sha256", "value": scope_contract_sha256},
                    {"name": "nullbound:nist_10_tenet_score_pct", "value": f"{nist_score_pct:.2f}"},
                    {"name": "nullbound:opensandbox_posture", "value": opensandbox_posture},
                    {"name": "nullbound:id_jag_policy", "value": id_jag_policy},
                    {"name": "nullbound:mcp_tasks_enabled", "value": str(mcp_tasks_enabled).lower()},
                ],
            },
        },
        "components": bom_components,
    }
    sig_hex = sign(seed, canonical_json_bytes(bom)).hex()
    bom["properties"] = [
        {"name": "nullbound:agbom:ed25519_pubkey", "value": pubkey.hex()},
        {"name": "nullbound:agbom:ed25519_sig", "value": sig_hex},
    ]
    return bom


def verify_agbom_signature(bom: dict[str, object], expected_pubkey: bytes | None = None) -> bool:
    """Verify the Ed25519 signature property embedded in a CycloneDX 1.6 AgBOM."""
    props = bom.get("properties")
    if not isinstance(props, list):
        return False
    prop_map: dict[str, str] = {}
    for item in props:
        if isinstance(item, dict) and "name" in item and "value" in item:
            prop_map[str(item["name"])] = str(item["value"])
    pub_hex = prop_map.get("nullbound:agbom:ed25519_pubkey", "")
    sig_hex = prop_map.get("nullbound:agbom:ed25519_sig", "")
    try:
        pub = bytes.fromhex(pub_hex)
        sig = bytes.fromhex(sig_hex)
    except ValueError:
        return False
    if expected_pubkey is not None and pub != expected_pubkey:
        return False
    unsigned = {k: v for k, v in bom.items() if k != "properties"}
    return verify(pub, canonical_json_bytes(unsigned), sig)

# NullBound Apex v1.0.0 — Reference Architecture

`nullbound` is a zero-dependency Python 3.12+ reference containment engine unifying five complementary 2026–2027 agent security specifications into a single verifiable pipeline.

## 1. Five-Layer Boundary Assurance Stack (BAS / PASAC, `arXiv:2610.12463` Sec. 11.1–11.5)

| Layer | Enum | Modules | Guarantees |
|---|---|---|---|
| **Layer 1** | `L1_SCOPE_SAFE_EXIT` | `scope/contract.py`, `scope/acs_engine.py` | Ed25519-signed `ScopeContract` (JSON + strict YAML subset), fail-closed defaults, explicit safe-exit actions (`BLOCKED`, `ABSTAIN`, `REQUEST_REVIEW`, `TERMINATE`), static child-never-widens-parent prover. |
| **Layer 2** | `L2_LEAST_CAPABILITY` | `identity/nist_tenets.py`, `identity/id_jag.py`, `guard/capabilities.py` | NIST 10-Tenet evaluator (`T01..T10`), Separation of Duties, shadow-agent detection, IETF ID-JAG/EMA enforcement, HMAC-chained monotonically attenuable capability tokens anchored to Ed25519 + human owner, single-use `SealedActionIntent`. |
| **Layer 3** | `L3_INDEPENDENT_CONTAINMENT` | `probe/os_inspector.py`, `probe/seal.py`, `guard/egress.py`, `guard/redactor.py`, `guard/taint.py` | Pre-flight Ed25519 seal certificate (`SEALED`, `DEGRADED`, `BREACHED`), credential/proxy/metadata/package-mirror boundary checks, OpenSandbox posture auditor, SSRF normalizer, zero-ReDoS reversible vault, synthetic honeytoken/canary kill-switch, Lethal Trifecta IFC taint tracker. |
| **Layer 4** | `L4_MONITORING_EFFECTS` | `watch/effect_watcher.py` | Effect-based watcher independent of model chain-of-thought: SHA-256 workspace snapshot/drift/rollback, closed-loop precondition check, honest post-effect verification (`VERIFIED | FAILED | UNVERIFIABLE`), cross-run shared-state covert channel kill-switch, adaptive probe & cyclic loop breaker. |
| **Layer 5** | `L5_RESPONSE_ACCOUNTABILITY` | `audit/ledger.py`, `audit/verifier.py`, `audit/agbom.py`, `audit/sarif.py` | Append-only hash-chained JSONL + RFC 6962 Merkle ledger, Ed25519 checkpoints, torn-tail recovery, honest offline verifier (`tamper_evidence_only` vs `cryptographic_authenticity`), post-incident `ReauthorizationGate`, CycloneDX 1.6 AgBOM, SARIF 2.1.0, OCSF (`class_uid: 2004`). |

## 2. OWASP Agent Control Standard (ACS) 3-Tier / 8-Hook Middleware

`ACSMiddleware.evaluate(ACSRequest)` enforces `ALLOW | DENY | MODIFY` across all 8 lifecycle hooks:

`INPUT`, `OUTPUT`, `TOOL_CALL`, `TOOL_RESPONSE`, `PLANNING_TRANSITION`, `MEMORY_OP`, `CODE_EXEC`, `SUB_AGENT_INVOKE`.

Sensitive payloads trigger inline `MODIFY` redaction via `SecretVault`, while policy breaches or honeytokens emit fail-closed `DENY` with explicit `SafeExitAction`.

## 3. NIST 10 Agent Identity Management Tenets (Oct 27, 2026)

`evaluate_nist_tenets(profile, contract, runtime_state)` deterministically scores `T01..T10`:
- `T01` Distinct non-human agent identity & inventory (catches shadow subagents)
- `T02` Cryptographic human-owner attribution
- `T03` Attested workload & config SHA-256 digest
- `T04` Zero standing privilege (flags static API keys)
- `T05` Ephemeral short-lived credentials (`1..300s`)
- `T06` Separation of Duties across conflicting role pairs
- `T07` Human-in-the-loop risk gates
- `T08` Signed intent mandate & reasoning/concurrency ceilings
- `T09` Policy separated from reasoning (fail-closed)
- `T10` Continuous monitoring & immutable ledger

## 4. IETF ID-JAG (Draft-06) / XAA / MCP EMA

`verify_id_jag()` enforces:
- Strict algorithm pinning (`EdDSA` via pure-Python RFC 8032 Ed25519 or `HS256`; `alg:none` and algorithm confusion rejected).
- RFC 9207 `iss` issuer validation (`SEP-2468`) preventing authorization-server mix-up attacks.
- Issuer-bound client credential verification (`SEP-2352`).
- Short TTL cap (`exp - iat <= 300s`), exact `aud`/`sub`/tenant checks.
- DPoP `cnf.jkt` proof-of-possession binding and Client ID Metadata Document (`CIMD`) checks.
- Multi-hop `act` actor-chain depth and allowlist enforcement.

## 5. AAIF 2026–2027 Protocol Stack

- **Stateless MCP (`2026-07-28`)**: validates `Accept` (`application/json` / `text/event-stream`), `MCP-Protocol-Version: 2026-07-28`, `_meta["io.modelcontextprotocol/protocolVersion"]` parity, `Mcp-Method` parity, and `Mcp-Name` parity against `params.name` (`tools/call`, `prompts/get`) and `params.uri` (`resources/read`). Any mismatch returns HTTP `400` with JSON-RPC error `-32020` (`HeaderMismatch`).
- **Legacy Stateful Stdio MCP**: Ed25519 tool-manifest pinning blocks 1-byte mid-session rug-pulls; audits descriptions/schemas for zero-width/BiDi smuggling, mixed-script UTS#39 homoglyphs, poisoning markers, and traversal.
- **MCP Tasks**: `MCPTaskGuard` binds durable `task_id` records to `(agent_id, human_owner, scope_hash, precondition_hash, max_wall_clock_s)` across `tasks/create`, `tasks/get`, `tasks/resume`, and `tasks/cancel`.
- **A2A**: Ed25519-signed `AgentCard` validation with trust-domain allowlists and attenuated capabilities.
- **Agent Skills (`SKILL.md`) & `AGENTS.md`**: `os.lstat` / `os.path.realpath` containment (`follow_symlinks=False`), symlink-escape/cycle/size-DoS/TOCTOU defense, **plus fail-closed rejection of opaque bytecode and native binaries** (`.pyc`, `.pyo`, `__pycache__/`, `.so`, `.pyd`, `.dylib`, `.dll`, `.wasm`, unaudited executables) defending against `CVE-2026-149120`.
- **OpenSandbox & Open Responses**: posture auditing in `audit_opensandbox_config()` and guarded HTTP proxy endpoint `POST /v1/responses`.

## 6. Runtime Pipeline Data Flow

```text
Request -> L5 Reauth Gate -> L2 ID-JAG/EMA -> L3 SecretVault/Honeytoken (MODIFY/TERMINATE)
        -> L3 Egress/SSRF + Lethal Trifecta IFC -> Stateless MCP 2026-07-28 / MCP Tasks / A2A
        -> L1 ACS 8-Hook Middleware -> Upstream Forward -> L4 Effect Watcher -> L5 Merkle Ledger
```

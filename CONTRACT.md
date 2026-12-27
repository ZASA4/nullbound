# NullBound Apex v1.0.0 Contract

## Version & Scope Lock
- Package version is locked to `1.0.0` (`v1.0.0`). Never bump, tag, or create releases.
- Zero external runtime dependencies (`dependencies = []`, Python `>=3.12` stdlib only).
- Workspace operations stay strictly inside this repository.

## Architectural Coverage
1. **5-Layer Boundary Assurance Stack (BAS / PASAC, arXiv:2610.12463 Sec. 11.1-11.5)**
   - `L1_SCOPE_SAFE_EXIT`: Signed executable scope contracts + explicit safe exits
     (`BLOCKED`, `ABSTAIN`, `REQUEST_REVIEW`, `TERMINATE`) + static widening prover.
   - `L2_LEAST_CAPABILITY`: Attenuable short-lived capabilities, human-owner binding,
     reasoning/concurrency gates, Separation of Duties, NIST 10 Tenets (`T01..T10`),
     and IETF ID-JAG (Draft-06) / XAA / MCP EMA with RFC 9207 `iss`, DPoP `cnf`,
     CIMD, and multi-hop `act` attenuation.
   - `L3_INDEPENDENT_CONTAINMENT`: Pre-flight seal prover, independent egress/SSRF guard,
     package-mirror & cache boundary checks, synthetic honeytokens, Lethal Trifecta IFC
     taint engine, zero-ReDoS reversible redactor, and OpenSandbox posture auditing.
   - `L4_MONITORING_EFFECTS`: Effect-based runtime watcher, cross-run shared-state covert
     channel detector, adaptive probing/loop breaker, and closed-loop precondition &
     post-effect verifier returning `VERIFIED | FAILED | UNVERIFIABLE`.
   - `L5_RESPONSE_ACCOUNTABILITY`: Append-only hash-chained + RFC 6962 Merkle + Ed25519
     forensic ledger, honest offline verifier (`tamper_evidence_only` vs
     `cryptographic_authenticity`), and post-incident Evidence-Based Reauthorization Gate.
2. **OWASP ACS 3-Tier Middleware & Compliance**
   - 8 standard lifecycle hooks: `INPUT`, `OUTPUT`, `TOOL_CALL`, `TOOL_RESPONSE`,
     `PLANNING_TRANSITION`, `MEMORY_OP`, `CODE_EXEC`, `SUB_AGENT_INVOKE`.
   - Verdicts: `ALLOW | DENY | MODIFY`.
   - Outputs: CycloneDX 1.6 AgBOM JSON, SARIF 2.1.0 JSON, OCSF JSON (`class_uid: 2004`).
3. **AAIF 2026-2027 Protocol Stack**
   - Stateless MCP `2026-07-28` wire parity (`MCP-Protocol-Version`, `Mcp-Method`,
     `Mcp-Name` vs `params.name`/`params.uri`, `Accept`, `-32020 HeaderMismatch`).
   - Legacy stateful stdio MCP + Ed25519 tool-manifest rug-pull pinning.
   - `MCP Tasks` durable guard (`tasks/create`, `tasks/get`, `tasks/resume`, `tasks/cancel`).
   - A2A signed Agent Cards & attenuated handoffs.
   - `SKILL.md` / `AGENTS.md` auditor hardened against symlink escapes, cycles, TOCTOU,
     and `CVE-2026-149120` opaque bytecode/binary substitution (`.pyc`, `.pyo`, `.so`, etc.).
   - OpenSandbox & Open Responses containment enforcement.
4. **External Auditors & Benchmark**
   - `scan-mcp`, `scan-mcp-http`, `scan-skill`, `scan-agents-md`, `audit-nist`.
   - Deterministic `EscapeBench-2027`: 60 adversarial + 15 benign scenarios.

## Micro-Cell & Verification Gates
- `G1`: Every `*.py` file under `src/` and `tests/` has `<= 275` lines (target `<= 255`).
- `G2`: Zero forbidden markers (`TODO`, `FIXME`, `NotImplementedError`, `STUB`, `MOCK`).
- `G3`: `scripts/ast_audit.py` + `ruff check src tests` (when installed / CI-mandatory).
- `G4`: `mypy --strict src/nullbound` (when installed / CI-mandatory).
- `G5`: CLI smoke check (`nullbound --version` prints `nullbound 1.0.0`).
- `G6`: Full test suite with `-W error` (0 warnings) on Linux and macOS.
- `G7`: Deterministic `EscapeBench-2027` execution (active from M16 onward).
- `G8`: Reproducible telemetry & schema check (`benchmarks/latest.json`, `escapebench_2027.json`).

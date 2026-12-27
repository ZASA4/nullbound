# Security Policy & Threat Model

## Cryptographic Guarantees
- **Ed25519 (RFC 8032)**: Pure-Python implementation in `src/nullbound/crypto/ed25519.py` verified bit-exact against RFC 8032 Section 7.1 Vectors 1, 2, and 3. Rejects non-canonical `S >= L` malleability, invalid encodings, and small-order torsion points, and compares points using constant-time `hmac.compare_digest`.
- **Merkle Transparency (RFC 6962)**: Domain-separated SHA-256 (`0x00` leaf, `0x01` node) with inclusion and append-only consistency proofs in `src/nullbound/crypto/merkle.py`.
- **Fail-Closed Semantics**: Expired scope contracts, missing headers, invalid signatures, unreadable policy targets, opaque skill bytecode (`.pyc`, `.pyo`, `.so`, etc.), honeytoken leaks, and Lethal Trifecta egress attempts all default to denial or explicit `SafeExitAction`.

## Scope, Claims & Known Residual Limits

NullBound Apex v1.0.0 is designed for **honest, audit-grade assurance** rather than overclaiming:

1. **Userland Boundary vs. Kernel/Hypervisor**: Pure-Python userland probes (`probe/os_inspector.py`) and HTTP/stdio proxies cannot stop kernel zero-days, hypervisor escapes, hardware microarchitectural attacks, or physical side-channels. Pair `nullbound` with real OS/VM isolation (e.g., gVisor, Kata Containers, Firecracker, or dedicated hardened runtime kernels).
2. **Offline Ledger Verification Modes**: Without both a **pinned public key** and a **signed `LedgerCheckpoint`**, `verify_ledger_file()` explicitly reports `verification_mode: "tamper_evidence_only"` and **never** claims cryptographic authenticity.
3. **Unreadable External Effects**: When post-execution state lives in an external system that `nullbound` cannot independently inspect, `EffectWatcher.verify_effect()` explicitly returns `EffectVerifyStatus.UNVERIFIABLE` rather than silently marking the action `VERIFIED`.
4. **Heuristic Text & Homoglyph Detection**: Prompt-injection marker scanning (`SKILL.md`, `AGENTS.md`, MCP tool descriptions) catches known smuggling/injection patterns, invisible Unicode controls, and mixed-script homoglyphs; it is not a formal semantic proof against arbitrary natural-language social engineering.
5. **External Network SSRF Validation**: `check_egress_url()` normalizes and blocks obfuscated IPs, private/metadata CIDRs, and unapproved domains at request time. Production deployments should combine this with network-layer egress firewalls to eliminate DNS rebinding windows between check and connect.
6. **Self-Contained Benchmark Scope**: `EscapeBench-2027` deterministically tests `nullbound`'s own containment controls across 60 adversarial and 15 benign scenarios. It complements — and does not replace — independent third-party red-teaming against live deployments (use `scan-mcp`, `scan-mcp-http`, `scan-skill`, `scan-agents-md`, and `audit-nist` on real external targets).

## Reporting Vulnerabilities
Please report security issues privately via GitHub Security Advisories on `ZASA4/nullbound`.

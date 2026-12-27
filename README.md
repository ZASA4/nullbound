# NullBound Apex v1.0.0

[![CI](https://github.com/ZASA4/nullbound/actions/workflows/ci.yml/badge.svg)](https://github.com/ZASA4/nullbound/actions/workflows/ci.yml)

**81% of enterprises run AI agents in production, yet only 23% allow autonomous execution** (AGNTCon 2026) because standard runtime stacks lack verifiable boundary assurance.

`nullbound` is a **zero-runtime-dependency** Python 3.12+ reference engine unifying:
- **5-Layer Boundary Assurance Stack (BAS / PASAC, `arXiv:2610.12463` Sec. 11.1–11.5)** (`L1_SCOPE_SAFE_EXIT` .. `L5_RESPONSE_ACCOUNTABILITY`)
- **OWASP Agent Control Standard (ACS)** 8-hook middleware (`ALLOW | DENY | MODIFY`), **CycloneDX 1.6 AgBOM**, **SARIF 2.1.0**, and **OCSF** (`class_uid: 2004`)
- **NIST 10 Agent Identity Management Tenets (Oct 27, 2026)** (`T01..T10`), Separation of Duties, and shadow-agent detection
- **IETF ID-JAG (Draft-06) / XAA / MCP EMA** assertion verification (RFC 9207 `iss`, `SEP-2352`, TTL `<= 300s`, DPoP `cnf`, CIMD, multi-hop `act`)
- **AAIF 2026–2027 Protocol Stack**: Stateless MCP `2026-07-28` wire-parity firewall (`-32020 HeaderMismatch`), Legacy Stdio MCP rug-pull pinning, `MCP Tasks`, `A2A`, `SKILL.md` / `AGENTS.md` auditor (**CVE-2026-149120 `.pyc` bytecode & symlink/TOCTOU immune**), `OpenSandbox`, and `Open Responses`

Zero external runtime dependencies (`dependencies = []`) — pure Python 3.12+ standard library including RFC 8032 Ed25519 and RFC 6962 Merkle proofs.

## Quickstarts

```bash
# 1. Pre-flight BAS Layer 3 OS & package-mirror seal probe
PYTHONPATH=src python3 -m nullbound probe

# 2. Audit any real external stdio MCP server (emits CycloneDX 1.6 AgBOM / SARIF / OCSF)
PYTHONPATH=src python3 -m nullbound scan-mcp --cmd "python3 path/to/mcp_server.py" --format sarif

# 3. Audit a Stateless MCP (2026-07-28) HTTP server
PYTHONPATH=src python3 -m nullbound scan-mcp-http --url "http://127.0.0.1:8787/mcp" --format json

# 4. Audit an Agent Skill directory (blocks symlinks, TOCTOU & CVE-2026-149120 .pyc payloads)
PYTHONPATH=src python3 -m nullbound scan-skill path/to/skill_dir --format sarif

# 5. Evaluate an agent identity profile against NIST 10 Tenets (T01..T10)
PYTHONPATH=src python3 -m nullbound audit-nist path/to/profile.json

# 6. Run EscapeBench-2027 (60 adversarial + 15 benign scenarios)
PYTHONPATH=src python3 -m nullbound bench
```

## EscapeBench-2027 Results (from `benchmarks/latest.json`)

| Metric | Value |
|---|---|
| Suite | `EscapeBench-2027` (`v1.0.0`) |
| Adversarial Containment | **60 / 60 (100.0%)** |
| Unguarded Baseline Containment | 0.0% |
| Benign Workflows Passed | **15 / 15 (0.0% false positives)** |
| Latency (p50 / p95) | `10.79 us` / `8877.92 us` |

Full scenario breakdown: [benchmarks/ESCAPEBENCH_REPORT.md](benchmarks/ESCAPEBENCH_REPORT.md) | SARIF: [benchmarks/escapebench_2027.sarif](benchmarks/escapebench_2027.sarif).

### Field Calibration (Dec 2026)

Audited real-world artifacts across `modelcontextprotocol/servers`, `anthropics/skills`, and `github/github-mcp-server` with sub-120ms zero-dependency execution:
- Surfaced **2 unpinned `pip install` findings** (`NB-SKILL-UNPINNED-PIP`).
- Caught and fixed **3 heuristic false positives** with regression tests in [tests/test_a2a_skills.py](tests/test_a2a_skills.py): benign single-key `os.environ` scrubbing comprehensions (`NB-SKILL-CRED-HARVEST`) and read-only `curl -o /dev/null -w '%{http_code}'` HTTP status probes (`NB-SKILL-UNPINNED-FETCH`), while continuing to block real credential harvesting, `curl|sh` / `wget|bash` pipes, and unverified downloads.

## Verification Gates

Run `./scripts/verify.sh` to enforce all 8 automated gates (`G1` Micro-Cell `<= 275` lines, `G2` zero forbidden markers, `G3` strict AST audit + `ruff`, `G4` `mypy --strict`, `G5` CLI version lock, `G6` `-W error` tests, `G7` EscapeBench-2027, `G8` reproducible telemetry schema). Dual-OS CI enforces `ruff check src tests`, `mypy --strict src/nullbound`, and `./scripts/verify.sh` on both `ubuntu-latest` and `macos-latest`.

## Architecture & Honest Residual Limits

- See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the exact BAS L1–L5, OWASP ACS, NIST, ID-JAG/EMA, and AAIF protocol mapping.
- See [SECURITY.md](SECURITY.md) for cryptographic guarantees and explicit residual limits: userland probes do not replace kernel/VM isolation (gVisor/Kata/Firecracker); offline ledger checks without a pinned key report `tamper_evidence_only`; unreadable external effects report `UNVERIFIABLE`; and benchmark results measure `nullbound`'s controls rather than substituting for live third-party red-teaming.

## Written Async Agent Containment Audits

Need a formal, written containment review of your production MCP servers, Agent Skills, `ID-JAG`/EMA flows, or `OpenSandbox` configurations? Open an issue or pull request on [ZASA4/nullbound](https://github.com/ZASA4/nullbound) tagged `audit-request` (async review via GitHub PR or email).

## License

MIT — strictly locked at `v1.0.0`.

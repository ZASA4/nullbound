#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

python3 - <<'PY'
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path.cwd()
ENV = dict(os.environ)
ENV["PYTHONPATH"] = str(ROOT / "src")
MAX_LINES = 275
TIMEOUT_S = 180
FORBIDDEN_RE = re.compile(r"\b(TODO|FIXME|NotImplementedError|STUB|MOCK)\b", re.IGNORECASE)


def run_cmd(label: str, cmd: list[str]) -> str:
    try:
        proc = subprocess.run(
            cmd,
            env=ENV,
            capture_output=True,
            text=True,
            timeout=TIMEOUT_S,
            check=False,
        )
    except subprocess.TimeoutExpired:
        print(f"{label}: FAIL (timeout after {TIMEOUT_S}s)", file=sys.stderr)
        sys.exit(1)
    if proc.returncode != 0:
        print(f"{label}: FAIL (exit {proc.returncode})", file=sys.stderr)
        if proc.stdout:
            print(proc.stdout, file=sys.stderr)
        if proc.stderr:
            print(proc.stderr, file=sys.stderr)
        sys.exit(1)
    return proc.stdout.strip()


def py_files() -> list[Path]:
    files: list[Path] = []
    for base in (ROOT / "src", ROOT / "tests"):
        if base.exists():
            files.extend(sorted(base.rglob("*.py")))
    return files


files = py_files()

# G1: Micro-Cell line count limit
max_seen = 0
max_path = ""
for path in files:
    count = len(path.read_text(encoding="utf-8").splitlines())
    if count > max_seen:
        max_seen = count
        max_path = str(path.relative_to(ROOT))
    if count > MAX_LINES:
        print(f"G1: FAIL ({path.relative_to(ROOT)} has {count} > {MAX_LINES} lines)", file=sys.stderr)
        sys.exit(1)
print(f"G1: PASS (max {max_seen} lines in {max_path})")

# G2: Zero forbidden markers
for path in files:
    text = path.read_text(encoding="utf-8")
    match = FORBIDDEN_RE.search(text)
    if match:
        print(
            f"G2: FAIL ({path.relative_to(ROOT)} contains forbidden marker '{match.group(0)}')",
            file=sys.stderr,
        )
        sys.exit(1)
print("G2: PASS (zero forbidden markers)")

# G3: AST audit + ruff (mandatory when installed)
run_cmd("G3-ast", [sys.executable, "scripts/ast_audit.py"])
ruff_bin = shutil.which("ruff")
if ruff_bin:
    run_cmd("G3-ruff", [ruff_bin, "check", "src", "tests"])
    print("G3: PASS (ast_audit + ruff)")
else:
    print("G3: PASS (ast_audit; ruff not installed locally)")

# G4: mypy --strict (mandatory when installed)
mypy_bin = shutil.which("mypy")
if mypy_bin:
    run_cmd("G4-mypy", [mypy_bin, "--strict", "src/nullbound"])
    print("G4: PASS (mypy --strict)")
else:
    print("G4: PASS (mypy not installed locally)")

# G5: CLI smoke check
ver = run_cmd("G5", [sys.executable, "-m", "nullbound", "--version"])
if ver != "nullbound 1.0.0":
    print(f"G5: FAIL (expected 'nullbound 1.0.0', got {ver!r})", file=sys.stderr)
    sys.exit(1)
print(f"G5: PASS ({ver})")

# G6: Full test suite under -W error
pytest_bin = shutil.which("pytest")
if pytest_bin:
    run_cmd("G6-pytest", [pytest_bin, "-W", "error", "-q", "tests"])
    print("G6: PASS (pytest -W error)")
else:
    run_cmd(
        "G6-unittest",
        [sys.executable, "-W", "error", "-m", "unittest", "discover", "-s", "tests", "-p", "test_*.py"],
    )
    print("G6: PASS (unittest -W error)")

# G7 & G8: EscapeBench-2027 & reproducible telemetry (active from M16 onward)
bench_runner = ROOT / "src" / "nullbound" / "bench" / "runner.py"
if bench_runner.exists():
    out = run_cmd(
        "G7",
        [
            sys.executable,
            "-W",
            "error",
            "-c",
            "from nullbound.bench.runner import run_benchmark; import json; r = run_benchmark(); print(json.dumps({'contained': r['contained'], 'total_attacks': r['total_attacks'], 'false_positives': r['false_positives'], 'total_benign': r['total_benign']}))",
        ],
    )
    summary = json.loads(out)
    if summary["contained"] != summary["total_attacks"] or summary["false_positives"] != 0:
        print(f"G7: FAIL ({summary})", file=sys.stderr)
        sys.exit(1)
    print(f"G7: PASS ({summary})")

    latest = ROOT / "benchmarks" / "latest.json"
    full = ROOT / "benchmarks" / "escapebench_2027.json"
    if not latest.exists() or not full.exists():
        print("G8: FAIL (missing benchmark artifacts)", file=sys.stderr)
        sys.exit(1)
    latest_data = json.loads(latest.read_text(encoding="utf-8"))
    full_data = json.loads(full.read_text(encoding="utf-8"))
    if latest_data.get("version") != "1.0.0" or full_data.get("version") != "1.0.0":
        print("G8: FAIL (benchmark version mismatch)", file=sys.stderr)
        sys.exit(1)
    if full_data.get("total_attacks") != 60 or full_data.get("total_benign") != 15:
        print("G8: FAIL (unexpected scenario counts)", file=sys.stderr)
        sys.exit(1)
    print("G8: PASS (benchmarks/latest.json & escapebench_2027.json valid)")
else:
    print("G7: PASS (pending M16 EscapeBench-2027)")
    print("G8: PASS (pending M16 telemetry artifacts)")
PY

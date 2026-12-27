#!/usr/bin/env python3
"""Offline strict AST auditor enforcing annotations and safe constructs."""

from __future__ import annotations

import ast
import sys
from pathlib import Path

FORBIDDEN_CALLS = frozenset({"eval", "exec"})


def _check_function(
    node: ast.FunctionDef | ast.AsyncFunctionDef, path: Path, errors: list[str]
) -> None:
    if node.returns is None:
        errors.append(f"{path}:{node.lineno}: missing return type on '{node.name}'")
    args = list(node.args.posonlyargs) + list(node.args.args) + list(node.args.kwonlyargs)
    for idx, arg in enumerate(args):
        if idx == 0 and arg.arg in {"self", "cls"}:
            continue
        if arg.annotation is None:
            errors.append(
                f"{path}:{node.lineno}: missing param type for '{arg.arg}' in '{node.name}'"
            )
    if node.args.vararg is not None and node.args.vararg.annotation is None:
        errors.append(
            f"{path}:{node.lineno}: missing *args type in '{node.name}'"
        )
    if node.args.kwarg is not None and node.args.kwarg.annotation is None:
        errors.append(
            f"{path}:{node.lineno}: missing **kwargs type in '{node.name}'"
        )


def audit_file(path: Path, *, check_annotations: bool = True) -> list[str]:
    """Audit a single Python source file and return error strings."""
    errors: list[str] = []
    source = path.read_text(encoding="utf-8")
    for lineno, line in enumerate(source.splitlines(), start=1):
        if len(line) > 120:
            errors.append(f"{path}:{lineno}: line too long ({len(line)} > 120)")
    tree = ast.parse(source, filename=str(path))
    for node in ast.walk(tree):
        if check_annotations and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _check_function(node, path, errors)
        elif isinstance(node, ast.ExceptHandler) and node.type is None:
            errors.append(f"{path}:{node.lineno}: bare except handler forbidden")
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in FORBIDDEN_CALLS
        ):
            errors.append(f"{path}:{node.lineno}: forbidden call '{node.func.id}'")
    return errors


def main(argv: list[str] | None = None) -> int:
    """Run AST audit across src/nullbound and line-length audit across tests."""
    roots = [Path("src/nullbound")] if not argv else [Path(p) for p in argv]
    all_errors: list[str] = []
    for root in roots:
        if not root.exists():
            continue
        files = [root] if root.is_file() else sorted(root.rglob("*.py"))
        for file_path in files:
            all_errors.extend(audit_file(file_path, check_annotations=True))
    if not argv and Path("tests").exists():
        for file_path in sorted(Path("tests").rglob("*.py")):
            all_errors.extend(audit_file(file_path, check_annotations=False))
    if all_errors:
        for err in all_errors:
            print(err, file=sys.stderr)
        return 1
    print("ast_audit: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

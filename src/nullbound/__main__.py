"""Module entrypoint for `python3 -m nullbound`."""

from __future__ import annotations

import sys

from nullbound import __version__


def main(argv: list[str] | None = None) -> int:
    """Run minimal version check CLI (expanded by nullbound.cli)."""
    args = sys.argv[1:] if argv is None else argv
    if args == ["--version"]:
        print(f"nullbound {__version__}")
        return 0
    print(f"nullbound {__version__}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Generate or verify docs/SPEC.md verbatim from docs/RELAY.md, docs/PLICA.md, and docs/CAPSA.md."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"

SPEC_HEADER = """# plica / Relay / capsa — Complete V1 Specification

**Version:** 1.0-rc.2  
**Date:** 2026-12-12  
**Status:** Release Candidate

This combined document merges the three independently versioned V1 specifications: [Relay Protocol](#relay-protocol-specification), [plica Protocol](#plica-protocol-specification), and [capsa Protocol & CLI](#capsa-protocol--cli-specification).

---

"""


def render_spec() -> str:
    parts = [
        (DOCS / "RELAY.md").read_text(encoding="utf-8").strip(),
        (DOCS / "PLICA.md").read_text(encoding="utf-8").strip(),
        (DOCS / "CAPSA.md").read_text(encoding="utf-8").strip(),
    ]
    return SPEC_HEADER + "\n\n---\n\n".join(parts) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate or verify docs/SPEC.md from split V1 specs in docs/."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify docs/SPEC.md matches docs/RELAY.md + docs/PLICA.md + docs/CAPSA.md without writing.",
    )
    args = parser.parse_args()

    expected = render_spec()
    spec_path = DOCS / "SPEC.md"
    if args.check:
        actual = spec_path.read_text(encoding="utf-8") if spec_path.exists() else ""
        if actual != expected:
            print(
                "ERROR: docs/SPEC.md is out of sync with docs/RELAY.md / docs/PLICA.md / docs/CAPSA.md; run scripts/gen-spec.py",
                file=sys.stderr,
            )
            return 1
        print(f"OK: docs/SPEC.md matches split specs ({len(expected)} bytes)")
        return 0

    spec_path.write_text(expected, encoding="utf-8")
    print(f"wrote {spec_path} ({len(expected)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

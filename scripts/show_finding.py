#!/usr/bin/env python3
"""Print what the model actually returned for a finding, and resolve each
citation back to the clause text it names.

    python scripts/show_finding.py outputs/pilot-v3.json F-0001
    python scripts/show_finding.py outputs/pilot-v3.json --asset AD-001

Reads a run written by `crisp run` ({"runs": [...], "config": {...}}) or by
`crisp demo` (a bare list). Read-only: it never writes and never calls a model.
"""
from __future__ import annotations

import argparse
import json
import sys
import textwrap
from pathlib import Path


def load_latest_run(path: Path) -> list[dict]:
    """`crisp run` wraps its runs; `crisp demo` writes one bare list."""
    blob = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(blob, list):
        return blob
    runs = blob.get("runs", [])
    if not runs:
        sys.exit(f"no runs found in {path}")
    return runs[-1]


def wrap(text: str, indent: str = "      ") -> str:
    return textwrap.fill(
        text, width=96, initial_indent=indent, subsequent_indent=indent
    )


def show(a: dict, *, show_text: bool, chars: int) -> None:
    f = a["finding"]
    print(f"\n{'=' * 96}")
    print(f"{f['finding_id']}  {f['cve_id']}  {f['product']}  on {f['asset_id']}")
    print(f"score {a.get('composite_score')}   tier {a.get('tier')}")
    print("=" * 96)

    by_id = {e["evidence_id"]: e for e in a.get("evidence", [])}

    for fv in a.get("factors", []):
        print(
            f"\n  {fv['factor']} = {fv['value']}   (confidence {fv['confidence']})")
        print(wrap(fv["rationale"]))
        print(f"\n      cites {len(fv['citations'])}:")
        for cid in fv["citations"]:
            ev = by_id.get(cid)
            if ev is None:
                print(
                    f"        {cid}   <-- NOT IN THE EVIDENCE FOR THIS FINDING")
                continue
            print(f"        {cid}")
            if show_text:
                t = ev["text"].strip()
                if chars and len(t) > chars:
                    t = t[:chars].rsplit(" ", 1)[0] + " [...]"
                print(wrap(t, indent="          "))
    if a.get("flags"):
        print(f"\n  flags: {', '.join(a['flags'])}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("path", type=Path,
                    help="a JSON file written by crisp run or crisp demo")
    ap.add_argument("finding", nargs="?", help="a finding id, e.g. F-0001")
    ap.add_argument("--asset", help="show every finding on this asset instead")
    ap.add_argument("--no-text", action="store_true",
                    help="citation ids only, no clause text")
    ap.add_argument("--chars", type=int, default=420,
                    help="truncate each clause to this many characters (0 for the full text)")
    args = ap.parse_args()

    run = load_latest_run(args.path)

    if args.asset:
        picked = [a for a in run if a["finding"]["asset_id"] == args.asset]
    elif args.finding:
        picked = [a for a in run if a["finding"]["finding_id"] == args.finding]
    else:
        ap.error("give a finding id or --asset")

    if not picked:
        ids = ", ".join(sorted(a["finding"]["finding_id"] for a in run)[:8])
        print(
            f"nothing matched in {args.path} ({len(run)} findings). First few: {ids} ...")
        return 1

    for a in picked:
        show(a, show_text=not args.no_text, chars=args.chars)
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

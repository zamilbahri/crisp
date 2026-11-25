"""Read a saved run and print each factor value with its rationale.

    uv run python scripts/inspect_run.py outputs/pilot-v2.json
    uv run python scripts/inspect_run.py outputs/pilot-v2.json --mismatch

The console report says how many citations were unsupported. It cannot say
whether the model's own rationale agrees with the value it picked, and that is
the failure actually seen on v1: a rationale asserting a notification duty
(the prompt's definition of `severe`) attached to a value of `significant`.
The citation audit scores that run as clean, because the citations resolve.

--mismatch greps rationales for language that implies a stronger value than
the one assigned. It is a keyword heuristic, not a judgement: treat a hit as
something to read, not as a confirmed error.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# Phrasing that implies the prompt's `severe` definition: a duty is engaged.
SEVERE_LANGUAGE = (
    "must notify", "must report", "required to notify", "required to report",
    "notification is required", "reporting is required", "triggers notification",
    "triggers a report", "obligation to notify", "obligation to report",
    "notifiable", "reportable",
)

ORDER = {"none": 0, "limited": 1, "significant": 2, "severe": 3}


def load(path: Path) -> list[list[dict]]:
    """Return a list of runs. Accepts both saved shapes."""
    blob = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(blob, list):  # demo_results.json: one run, bare list
        return [blob]
    runs = blob.get("runs")
    if not runs:
        sys.exit(f"{path} has no 'runs' key and is not a bare list.")
    return runs


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("path", type=Path)
    ap.add_argument("--mismatch", action="store_true",
                    help="only show factors whose rationale implies a stronger value")
    ap.add_argument("--run", type=int, default=-1, help="which run to read (default: last)")
    args = ap.parse_args()

    runs = load(args.path)
    assessments = runs[args.run]
    print(f"{args.path.name}: {len(runs)} run(s), reading run {args.run % len(runs) + 1}, "
          f"{len(assessments)} findings\n")

    suspect = 0
    for a in assessments:
        header_done = False
        for f in a.get("factors", []):
            rationale = (f.get("rationale") or "").lower()
            hits = [p for p in SEVERE_LANGUAGE if p in rationale]
            implied_severe = bool(hits)
            assigned = f.get("value", "?")
            flagged = implied_severe and ORDER.get(assigned, 9) < ORDER["severe"]
            if args.mismatch and not flagged:
                continue
            if not header_done:
                print(f"{a['finding']['finding_id']}  {a['finding']['cve_id']}  "
                      f"{a['finding']['asset_id']}  score={a.get('composite_score')}  "
                      f"tier={a.get('tier')}")
                header_done = True
            mark = "  <-- rationale implies severe" if flagged else ""
            if flagged:
                suspect += 1
            print(f"   {f.get('factor')}: {assigned}  (conf {f.get('confidence')}){mark}")
            print(f"     {f.get('rationale')}")
            print(f"     cites: {', '.join(f.get('citations', [])) or '(none)'}")
            if flagged:
                print(f"     matched: {', '.join(hits)}")
        if header_done:
            print()

    flags = [x for a in assessments for x in a.get("flags", [])]
    print(f"value/rationale mismatches: {suspect}")
    print(f"flags raised: {len(flags)}")
    for x in sorted(set(flags)):
        print(f"  {x}")


if __name__ == "__main__":
    main()

"""Cut a small real fixture from a saved run, for tests that need recorded data.

    uv run python scripts/make_fixture.py outputs/pilot-v3.json tests/fixtures/pilot-v3-sample.json

outputs/ holds the full runs, but a test reading them would skip on a clone
without them and pass having checked nothing. This fixture is committed so
the audit, consistency and replay tests assert against real model output.

Findings are chosen because each carries a failure mode the audit must keep
catching. All runs are kept so consistency can be tested. The only change to
the data is that evidence text is clipped: the audit reads evidence IDs and
sources, never text, and the full text would make the fixture megabytes.
Scores, tiers, factor values, citations and flags are untouched, so replaying
the fixture under its recorded config must reproduce its scores exactly.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

KEEP = {
    "F-0001": "top of the list, severe privacy on the patient portal",
    "F-0004": "Zerologon on AD-001: KEV override, privacy above none without personal "
              "data, and a copied prompt-example citation",
    "F-0012": "the KEV DoS on the public marketing site from the aggregation defect",
    "F-0014": "facts-only privacy `none` on the development sandbox",
    "F-0017": "the clinical records database from the aggregation defect",
    "F-0028": "two copied prompt-example citations on PACS-001",
    "F-0031": "differs in run 1 only",
    "F-0036": "differs in run 1 only and flips tier",
    "F-0037": "fabricated CSF IDs, and a facts-only privacy rating citing only the CVE",
}
TEXT_CAP = 120


def main(src: str, dst: str) -> int:
    blob = json.loads(Path(src).read_text(encoding="utf-8"))
    runs = []
    for run in blob["runs"]:
        rows = [a for a in run if a["finding"]["finding_id"] in KEEP]
        for a in rows:
            for e in a["evidence"]:
                e["text"] = e["text"][:TEXT_CAP]
        runs.append(rows)
    found = {a["finding"]["finding_id"] for a in runs[-1]}
    missing = set(KEEP) - found
    if missing:
        raise SystemExit(f"findings not in {src}: {sorted(missing)}")
    out = {"source": Path(src).name, "why": KEEP, "config": blob["config"], "runs": runs}
    Path(dst).parent.mkdir(parents=True, exist_ok=True)
    Path(dst).write_text(json.dumps(out, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {dst}: {len(runs)} runs x {len(runs[-1])} findings")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(*sys.argv[1:3]))

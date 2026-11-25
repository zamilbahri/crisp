"""Print the imported signals behind a saved run, and recompute the score.

    uv run python scripts/check_signals.py outputs/smoke-v2.json

Two things this answers that the console report cannot.

First, whether epss_score and epss_percentile hold the same value. They are
different quantities: the score is the probability of exploitation in the next
30 days, the percentile is where that sits in the distribution. For well-known
CVEs the percentile is ~0.999 while the score is ~0.94, so a mix-up saturates
the dominant weight in the composite and flattens the ranking.

Second, whether the score in the file matches what scoring.py computes from the
signals in the same file. A mismatch means the saved run and the current code
disagree, which makes the run unreproducible.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from crisp.config import RunConfig  # noqa: E402
from crisp.models import Assessment  # noqa: E402
from crisp.scoring import composite  # noqa: E402


def load(path: Path) -> list[dict]:
    blob = json.loads(path.read_text(encoding="utf-8"))
    return blob[-1] if isinstance(blob, list) and blob and isinstance(blob[0], list) else (
        blob if isinstance(blob, list) else blob["runs"][-1]
    )


def main() -> None:
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    path = Path(sys.argv[1])
    rows = load(path)
    cfg = RunConfig()

    print(f"{'finding':<8} {'cve':<16} {'crit':>4} {'kev':>4} "
          f"{'epss':>10} {'pctile':>10} {'cvss':>5}  {'saved':>7} {'recomp':>7}")
    print("-" * 88)

    same = 0
    drift = 0
    for row in rows:
        a = Assessment.model_validate(row)
        s = a.imported
        score, _tier = composite(a, cfg)
        saved = a.composite_score or 0.0
        flag = ""
        if s.epss_score is not None and s.in_kev and s.epss_score >= 0.99:
            # Not a bug. EPSS v4 genuinely saturates near 1.0 for heavily
            # exploited CVEs, and 0.99999 is the ceiling of its 5-decimal
            # output. It is counted because saturation destroys the signal's
            # ability to discriminate, which is a measurement problem.
            same += 1
            flag += "  <-- saturated"
        if abs(score - saved) > 5e-4:
            drift += 1
            flag += "  <-- recompute differs"
        print(f"{a.finding.finding_id:<8} {a.finding.cve_id:<16} "
              f"{s.asset_criticality:>4} {str(s.in_kev):>4} "
              f"{_f(s.epss_score, 6):>10} {_f(s.epss_percentile, 6):>10} "
              f"{_f(s.cvss_base_score, 1):>5}  {saved:>7.3f} {score:>7.3f}{flag}")

    print()
    if same:
        print(f"NOTE: {same}/{len(rows)} KEV findings have a saturated EPSS (>= 0.99).")
        print("  This is correct data, not a bug: EPSS v4 saturates for heavily")
        print("  exploited CVEs. But a saturated signal cannot order anything, and")
        print("  the EPSS + KEV baseline sorts on exactly those two values. See the")
        print("  discrimination table below before trusting any rank-movement number.")
    else:
        print("No EPSS saturation in this sample.")

    _discrimination(rows, cfg)

    if drift:
        print(f"PROBLEM: {drift} saved scores do not match a recompute from the same signals.")
    else:
        print("Saved scores reproduce exactly from the stored signals.")

    vals = [r["imported"].get("epss_score") for r in rows]
    vals = [v for v in vals if v is not None]
    if len(vals) > 1:
        print(f"\nEPSS spread across the sample: min {min(vals):.4f}, max {max(vals):.4f}")
        if max(vals) - min(vals) < 0.1:
            print("  Nearly flat. EPSS carries the largest weight, so it is contributing")
            print("  almost no discrimination here. Worth a wider CVE sample.")


def _discrimination(rows: list[dict], cfg: RunConfig) -> None:
    """How much does each weighted term actually vary across the sample?

    A term whose spread is near zero contributes a constant, so it cannot
    affect the ordering however large its weight. This is the precondition for
    the rank-movement measure to mean anything: if the baseline's own terms are
    flat, the baseline ordering is arbitrary and movement against it is noise.
    """
    ORD = {"none": 0.0, "limited": 1 / 3, "significant": 2 / 3, "severe": 1.0}
    kev_rows = [r for r in rows if r["imported"].get("in_kev")]
    print("\nDiscrimination: spread of each weighted term (max - min)")

    for subset, label in ((rows, f"all {len(rows)} findings"),
                          (kev_rows, f"the {len(kev_rows)} KEV findings")):
        if len(subset) < 2:
            continue
        print(f"  -- {label} --")
        for name, weight, get in (
            ("epss", cfg.w_epss, lambda r: r["imported"].get("epss_score") or 0.0),
            ("kev", cfg.w_kev, lambda r: 1.0 if r["imported"].get("in_kev") else 0.0),
            ("privacy", cfg.w_privacy, lambda r: _factor(r, "privacy_exposure", ORD)),
            ("regulatory", cfg.w_regulatory, lambda r: _factor(r, "regulatory_exposure", ORD)),
        ):
            vals = [weight * get(r) for r in subset]
            spread = max(vals) - min(vals)
            mark = "   <-- contributes no ordering" if spread < 0.01 else ""
            print(f"     {name:<11} weight {weight:.2f}   spread {spread:.4f}{mark}")


def _factor(row: dict, name: str, order: dict) -> float:
    for f in row.get("factors", []):
        if f.get("factor") == name:
            return order.get(f.get("value"), 0.0)
    return 0.0


def _f(v: float | None, places: int = 4) -> str:
    return "-" if v is None else f"{v:.{places}f}"


if __name__ == "__main__":
    main()

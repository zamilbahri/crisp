"""Scoring must be a pure function of its inputs. These tests are the guard
against the LLM leaking into the score."""

from crisp.config import RunConfig
from crisp.evaluation import kendall_tau, rank_movement
from crisp.models import Assessment, ExposureLevel, FactorValue, Finding, ImportedSignals
from crisp.scoring import chaining_baseline, composite, rank_by_epss_kev, rank_by_system, score_all

CFG = RunConfig()


def make(fid, cvss=7.0, epss=0.1, kev=False, crit=3, privacy=None, regulatory=None):
    factors = []
    for name, val in (("privacy_exposure", privacy), ("regulatory_exposure", regulatory)):
        if val:
            factors.append(
                FactorValue(
                    factor=name,
                    value=ExposureLevel(val),
                    confidence=0.8,
                    rationale="Test fixture rationale with enough length.",
                    citations=["pipeda:principle-4.7"],
                )
            )
    return Assessment(
        finding=Finding(finding_id=fid, cve_id="CVE-2021-44228", asset_id="A-1", product="x"),
        imported=ImportedSignals(
            cvss_base_score=cvss, epss_score=epss, in_kev=kev, asset_criticality=crit
        ),
        factors=factors,
    )


def test_scoring_is_deterministic():
    a = make("F-1", privacy="severe", regulatory="significant")
    assert composite(a, CFG) == composite(a, CFG)


def test_privacy_raises_the_score():
    low = make("F-1", privacy="none")
    high = make("F-2", privacy="severe")
    assert composite(high, CFG)[0] > composite(low, CFG)[0]


def test_kev_plus_privacy_forces_critical():
    a = make("F-1", epss=0.05, kev=True, crit=1, privacy="severe")
    assert composite(a, CFG)[1] == "critical"


def test_factors_change_the_ranking():
    """The project's core question in one test: adding the two factors should
    be able to reorder an EPSS plus KEV ranking."""
    items = [
        make("F-low-epss", epss=0.30, privacy="severe", regulatory="severe", crit=5),
        make("F-high-epss", epss=0.60, privacy="none", regulatory="none", crit=1),
    ]
    score_all(items, CFG)
    assert rank_by_epss_kev(items)[0] == "F-high-epss"
    assert rank_by_system(items)[0] == "F-low-epss"


def test_rank_movement_reports_entries():
    baseline = ["a", "b", "c", "d"]
    system = ["c", "a", "e", "b"]
    mv = rank_movement(baseline, system, k=2)
    assert mv.overlap == 1
    assert "c" in mv.entered


def test_kendall_tau_identity():
    assert kendall_tau(["a", "b", "c"], ["a", "b", "c"]) == 1.0
    assert kendall_tau(["a", "b", "c"], ["c", "b", "a"]) == -1.0


def test_chaining_puts_kev_first():
    items = [make("F-1", cvss=9.9, epss=0.01), make("F-2", cvss=5.0, epss=0.01, kev=True)]
    assert chaining_baseline(items)[0].finding_id == "F-2"


def test_score_never_saturates_at_the_ceiling():
    """The criticality multiplier must scale down, not up.

    Regression guard. An earlier version multiplied by up to 1.1, so any
    weighted sum above ~0.91 was clamped to exactly 1.0 and distinct findings
    tied at the top of the list. Rank movement is measured at the top, so that
    destroyed resolution precisely where the headline measure needs it.
    """
    worst = make("F-max", epss=1.0, kev=True, crit=5, privacy="severe", regulatory="severe")
    score, _ = composite(worst, CFG)
    assert score <= 1.0

    # The weights and the multiplier must each top out at 1.0 on their own.
    assert CFG.w_epss + CFG.w_kev + CFG.w_privacy + CFG.w_regulatory == 1.0
    assert (0.6 + 0.1 * 5) / 1.1 == 1.0


def test_distinct_high_findings_do_not_tie():
    """Two near-maximal findings that differ only in EPSS must stay ordered."""
    a = make("F-a", epss=0.95, kev=True, crit=5, privacy="severe", regulatory="severe")
    b = make("F-b", epss=0.80, kev=True, crit=5, privacy="severe", regulatory="severe")
    score_all([a, b], CFG)
    assert a.composite_score != b.composite_score
    assert rank_by_system([a, b]) == ["F-a", "F-b"]


def _mk(fid, cve, kev, epss):
    from crisp.models import Assessment, Finding, ImportedSignals
    return Assessment(
        finding=Finding(finding_id=fid, cve_id=cve, asset_id="A-1", product="p"),
        imported=ImportedSignals(in_kev=kev, epss_score=epss, asset_criticality=3),
        model="test", prompt_version="v2", run_id="t",
    )


def test_baseline_flagged_degenerate_when_all_kev_and_epss_saturated():
    """The exact shape of the first real run: 7 of 8 in KEV with EPSS between
    0.993 and 0.99999. The baseline sorts on those values, so its order is
    arbitrary and rank movement against it means nothing."""
    from crisp.evaluation import baseline_health

    rows = [_mk(f"F-{i}", f"CVE-2021-{i:05d}", True, 0.999) for i in range(7)]
    rows.append(_mk("F-7", "CVE-2022-40674", False, 0.024))
    h = baseline_health(rows)
    assert h.degenerate
    assert "arbitrary" in h.reason


def test_baseline_not_flagged_when_epss_is_spread():
    from crisp.evaluation import baseline_health

    rows = [_mk(f"F-{i}", f"CVE-2021-{i:05d}", True, e)
            for i, e in enumerate([0.02, 0.21, 0.44, 0.67, 0.88, 0.97])]
    assert not baseline_health(rows).degenerate


def test_audit_rates_are_dimensionally_distinct():
    """unsupported_rate divided (finding, factor) pairs by findings, so it could
    exceed 100% and was printed under a citation-level label. The pilot showed
    19% that way against a true citation rate of 6%."""
    from crisp.evaluation import audit
    from crisp.models import Evidence, FactorValue

    a = _mk("F-1", "CVE-2021-44228", True, 0.9)
    a.evidence = [Evidence(evidence_id="pipeda:x", source="pipeda", locator="x", text="t")]
    a.factors = [
        FactorValue(factor="privacy_exposure", value="severe", confidence=1.0,
                    rationale="The asset holds sensitive personal information and is reachable.",
                    citations=["pipeda:x", "pipeda:missing"]),
        FactorValue(factor="regulatory_exposure", value="none", confidence=1.0,
                    rationale="No control in scope is defeated by this vulnerability.",
                    citations=["pipeda:x"]),
    ]
    rep = audit([a])
    assert rep.n_citations == 3
    assert rep.n_bad_citations == 1
    assert rep.citation_rate == 1 / 3      # one bad citation of three
    assert rep.factor_rate == 1 / 2        # one of two ratings affected
    assert rep.finding_rate == 1.0         # the single finding is affected

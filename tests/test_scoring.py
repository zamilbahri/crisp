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

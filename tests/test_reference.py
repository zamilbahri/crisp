"""The hand reference ranking and the agreement numbers computed against it.

data/reference/ranking.csv was written by a human, blind to system output,
after the rubric was committed. Its hash is pinned so any later edit to the
reference, deliberate or accidental, fails here instead of quietly changing
every agreement number reported from it.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

import pytest

from crisp.cli import load_reference, load_saved
from crisp.config import with_weights
from crisp.evaluation import (REFERENCE_ORDERINGS, kendall_tau, reference_agreement,
                              reference_orderings, tau_with_reference_ties)
from crisp.scoring import rank_by_epss_kev, rank_by_system, score_all

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = ROOT / "data" / "reference" / "ranking.csv"
REFERENCE_SHA256 = "f9c82e2e8501fbf491eb425c799e00a5fae14af461d4333c773d4a150329170c"
RUN = ROOT / "outputs" / "pilot-v3.json"


@pytest.fixture(scope="module")
def recorded():
    ref, ties = load_reference(REFERENCE)
    runs, cfg = load_saved(RUN)
    return ref, ties, runs[-1], cfg


def test_reference_file_is_unchanged():
    assert hashlib.sha256(REFERENCE.read_bytes()).hexdigest() == REFERENCE_SHA256


def test_reference_document_matches_the_csv():
    """The ranking document and the CSV are two copies of one judgement. If
    they diverge, the prose and the numbers describe different rankings."""
    doc = (ROOT / "docs" / "reference-ranking.md").read_text(encoding="utf-8")
    listed = re.findall(r"^\d+\. (F-\d{4})", doc.split("## Reasons")[0], re.M)
    assert listed == load_reference(REFERENCE)[0]


def test_reference_covers_the_union_of_both_top_20s(recorded):
    """The selection rule: neither method's top 20 alone, so neither is
    advantaged by which findings were put in front of the rater."""
    ref, _, latest, cfg = recorded
    scored = score_all([a.model_copy(deep=True) for a in latest], with_weights(cfg, "default"))
    union = set(rank_by_system(scored)[:20]) | set(rank_by_epss_kev(latest)[:20])
    assert set(ref) == union


def test_load_reference_rejects_a_gap_or_duplicate(tmp_path):
    gap = tmp_path / "gap.csv"
    gap.write_text("finding_id,rank,tie_group\nF-1,1,\nF-2,3,\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_reference(gap)
    dup = tmp_path / "dup.csv"
    dup.write_text("finding_id,rank,tie_group\nF-1,1,\nF-1,2,\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_reference(dup)


def test_agreement_refuses_an_ordering_of_different_findings():
    """kendall_tau silently uses the intersection. A dropped finding must
    raise, not shrink the comparison."""
    with pytest.raises(ValueError):
        reference_agreement(["a", "b", "c"], {"x": ["a", "b"]})
    with pytest.raises(ValueError):
        reference_agreement(["a", "b", "c"], {"x": ["a", "b", "d"]})


def test_identical_orderings_differ_by_zero_with_zero_se():
    ref = list("abcdefgh")
    ra = reference_agreement(ref, {"p": ref[::-1], "q": ref[::-1]})
    (d,) = ra.differences
    assert d.diff == 0 and d.jackknife_se == 0
    assert d.se_ratio is None


def test_tau_with_no_rater_ties_is_plain_tau():
    ref, order = list("abcdef"), list("badcfe")
    assert tau_with_reference_ties(ref, order, {}) == pytest.approx(kendall_tau(ref, order))


def test_agreement_on_recorded_data(recorded):
    """Pinned against the committed run and reference. A change to scoring,
    ranking or the metric that alters a reported number fails here."""
    ref, ties, latest, cfg = recorded
    ra = reference_agreement(ref, reference_orderings(latest, cfg, ref), ties)
    assert list(ra.tau) == list(REFERENCE_ORDERINGS)
    assert ra.n == 20
    assert {k: round(v, 4) for k, v in ra.tau.items()} == {
        "EPSS+KEV baseline": 0.1895, "criticality only": 0.3895,
        "system default": 0.5368, "system parity": 0.5053}
    assert {k: round(v, 4) for k, v in ra.tau_rater_ties.items()} == {
        "EPSS+KEV baseline": 0.2248, "criticality only": 0.4113,
        "system default": 0.5210, "system parity": 0.4881}
    assert ra.top_k["system default"] == {5: 3, 10: 9}
    assert ra.top_k["EPSS+KEV baseline"] == {5: 4, 10: 6}
    got = {(d.a, d.b): (round(d.diff, 4), round(d.jackknife_se, 4), round(d.se_ratio, 2))
           for d in ra.differences}
    # The headline comparison, baseline to system default, has its own
    # jackknife: it cannot be derived from the two intermediate steps,
    # which are dependent.
    assert got[("EPSS+KEV baseline", "system default")] == (-0.3474, 0.2364, -1.47)
    assert got[("EPSS+KEV baseline", "criticality only")] == (-0.2, 0.1802, -1.11)
    assert got[("criticality only", "system default")] == (-0.1474, 0.1086, -1.36)
    assert got[("system default", "system parity")] == (0.0316, 0.0284, 1.11)
    # Tie-corrected: the reference has seven tied groups, so these are the
    # values reported on the slide. Each difference has its own jackknife.
    tied = {(d.a, d.b): (round(d.diff, 4), round(d.jackknife_se, 4), round(d.se_ratio, 2))
            for d in ra.differences_rater_ties}
    assert tied[("EPSS+KEV baseline", "system default")] == (-0.2961, 0.2399, -1.23)
    assert tied[("EPSS+KEV baseline", "criticality only")] == (-0.1865, 0.182, -1.02)
    assert tied[("criticality only", "system default")] == (-0.1097, 0.1137, -0.96)
    assert tied[("system default", "system parity")] == (0.0329, 0.0296, 1.11)


def test_tie_corrected_jackknife_uses_the_tie_corrected_metric():
    """A tie-corrected difference with a plain-tau jackknife would mix two
    metrics and still look plausible. q differs from p only by swapping a
    pair the rater tied, so the tie-corrected difference must be exactly 0
    while the plain one is not."""
    ref = list("abcde")
    ra = reference_agreement(ref, {"p": list("abcde"), "q": list("bacde")}, {"a": "g", "b": "g"})
    (plain,), (tied,) = ra.differences, ra.differences_rater_ties
    assert plain.diff == pytest.approx(0.2)
    assert tied.diff == 0 and tied.jackknife_se == 0


def test_tau_b_refuses_an_all_tied_reference():
    with pytest.raises(ValueError):
        tau_with_reference_ties(list("ab"), list("ab"), {"a": "g", "b": "g"})

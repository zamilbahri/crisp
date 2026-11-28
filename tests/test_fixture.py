"""Assertions against real recorded model output.

tests/fixtures/pilot-v3-sample.json is cut from pilot-v3 by
scripts/make_fixture.py: 9 findings, all 5 runs, evidence text clipped. Each
finding was kept because it carries a failure mode the audit must keep
catching. These tests pin what the evaluation code reports on that data, so a
change to a metric that silently alters a recorded result fails here.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from crisp.cli import load_org, load_saved, replay_drift
from crisp.evaluation import audit, consistency, privacy_without_personal_data
from crisp.retrieval import SOURCE_FRAMEWORK
from crisp.scoring import hits_override

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "pilot-v3-sample.json"


@pytest.fixture(scope="module")
def recorded():
    runs, cfg = load_saved(FIXTURE)
    return runs, cfg


def bad_citations(latest):
    return sorted((a.finding.finding_id, c) for a in latest for f in a.factors
                  for c in f.citations if c not in {e.evidence_id for e in a.evidence})


def test_fixture_is_real_model_output(recorded):
    runs, cfg = recorded
    assert len(runs) == 5 and len(runs[-1]) == 9
    assert all(a.model == "local:llama3.1:8b" for r in runs for a in r)
    assert cfg.prompt_version == "v2"


def test_scores_replay_exactly_under_the_recorded_config(recorded):
    """If scoring.py changes, recorded scores stop reproducing. That must be
    visible, not discovered after a figure has been made from old numbers."""
    runs, cfg = recorded
    assert replay_drift(runs, cfg) == 0


def test_audit_counts_on_recorded_data(recorded):
    rep = audit(recorded[0][-1])
    assert (rep.n_citations, rep.n_bad_citations, rep.n_fact_citations) == (31, 5, 9)
    assert rep.facts_only == [("F-0014", "privacy_exposure"), ("F-0037", "privacy_exposure")]
    assert rep.facts_only_above_none == []


def test_copied_prompt_examples_are_traced(recorded):
    """3 of the 5 unsupported citations here are the v2 regulatory prompt's own
    example IDs. They resolve to real chunks, which is why copying them was
    invisible until the examples became placeholders."""
    text = (ROOT / "prompts" / "regulatory_exposure_v2.md").read_text(encoding="utf-8")
    sources = "|".join(sorted(SOURCE_FRAMEWORK))
    examples = set(re.findall(rf"\b(?:{sources}):[^\s\"'`,\]\)]+", text))
    bad = bad_citations(recorded[0][-1])
    echoed = [b for b in bad if b[1] in examples]
    assert len(bad) == 5
    assert echoed == [("F-0004", "nist_csf:pr.ps-02-platform-security"),
                      ("F-0028", "nist_csf:id.ra-01-risk-assessment"),
                      ("F-0028", "nist_csf:pr.ps-02-platform-security")]


def test_privacy_without_personal_data_on_recorded_data(recorded):
    """Both are AD-001, the domain controller. The inventory classes it
    internal and confidential, but its business function is authentication
    for all staff, which means staff names and identifiers. The check surfaces
    a model/inventory disagreement that the inventory loses. The fixture keeps
    both ratings as recorded: the inconsistency is more useful documented
    than removed."""
    assets, _ = load_org(ROOT / "data" / "org" / "pilot_org.yaml")
    hits, n = privacy_without_personal_data(recorded[0][-1], assets)
    assert n == 4
    assert hits == [("F-0004", "AD-001", "significant"), ("F-0031", "AD-001", "significant")]


def test_run_one_disagreement_is_reported_both_ways(recorded):
    runs, _ = recorded
    assert consistency(runs).unstable == ["F-0031", "F-0036"]
    assert consistency(runs[1:]).unstable == []
    assert consistency(runs).tier_flip_rate > 0


def test_override_findings_on_recorded_data(recorded):
    assert sorted(a.finding.finding_id for a in recorded[0][-1] if hits_override(a)) == \
        ["F-0001", "F-0004"]

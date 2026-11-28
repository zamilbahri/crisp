"""Citable facts: the asset record and the CVE description.

Making facts citable lowers the unsupported-citation rate by construction, so
these tests guard the other side: a rating grounded only in facts must be
counted, a fact for the wrong asset must still fail, and facts must never
stand in for retrieval.
"""

from __future__ import annotations

import json

from crisp.config import RunConfig
from crisp.corpus import load_corpus
from crisp.evaluation import audit
from crisp.factors import extract_factor
from crisp.models import FACT_SOURCES, Asset, Evidence, FactorValue, Finding
from crisp.retrieval import KeywordIndex
from test_scoring import make

ASSET = Asset(asset_id="WEB-2", name="Marketing site", owner="Comms",
              business_function="public website", data_classes=["public"],
              network_exposure="internet")
FINDING = Finding(finding_id="F-1", cve_id="CVE-2023-44487", asset_id="WEB-2",
                  product="nginx")
DESC = "HTTP/2 rapid reset allows denial of service."
INDEX = KeywordIndex(load_corpus())


class Fixed:
    """Provider that cites exactly what the test says. `{chunk}` is replaced
    with the first retrieved corpus chunk's id."""

    name = "stub:fixed"

    def __init__(self, citations, value="none"):
        self.citations = citations
        self.value = value

    def complete(self, system, user, temperature):
        chunk = next(line[1:].split("]")[0] for line in user.splitlines()
                     if line.startswith("[") and not line.startswith(("[asset:", "[nvd:")))
        cites = [chunk if c == "{chunk}" else c for c in self.citations]
        return json.dumps({"value": self.value, "confidence": 0.8,
                           "rationale": "The asset holds only public information.",
                           "citations": cites})


def run(citations, cfg=None, in_scope=("pipeda", "nist_csf"), value="none"):
    return extract_factor("privacy_exposure", FINDING, ASSET, DESC, INDEX,
                          cfg or RunConfig(), provider=Fixed(citations, value),
                          in_scope=list(in_scope))


def test_own_asset_and_cve_are_citable_and_flagged_facts_only():
    value, evidence, flags = run(["asset:WEB-2", "nvd:CVE-2023-44487"])
    assert value.supported_by(evidence)
    assert flags == ["privacy_exposure:facts_only_citation"]


def test_a_different_assets_record_is_still_unsupported():
    _, _, flags = run(["asset:DB-1"])
    assert flags == ["privacy_exposure:unsupported_citation"]


def test_facts_plus_legal_source_is_grounded():
    _, _, flags = run(["asset:WEB-2", "{chunk}"])
    assert flags == []


def test_facts_cannot_stand_in_for_retrieval():
    """An org not in scope for any privacy source must get no rating at all.
    If facts were added before the retrieval check, they alone would ground
    a privacy rating with no law behind it."""
    value, evidence, flags = run(["asset:WEB-2"], in_scope=["nist_csf"])
    assert value is None and evidence == []
    assert flags == ["privacy_exposure:no_evidence_retrieved"]


def test_cite_facts_off_means_no_fact_evidence():
    _, evidence, flags = run(["asset:WEB-2"], cfg=RunConfig(cite_facts=False))
    assert not {e.source for e in evidence} & set(FACT_SOURCES)
    assert flags == ["privacy_exposure:unsupported_citation"]


def test_corpus_never_contains_fact_sources():
    """Facts are per-finding. Indexed, they could be retrieved for another
    finding and cited as if they described that asset."""
    assert not {c.source for c in load_corpus()} & set(FACT_SOURCES)


def test_audit_counts_facts_only_ratings_separately():
    a = make("F-1", privacy="none", regulatory="none")
    a.evidence = [
        Evidence(evidence_id="asset:A-1", source="asset_inventory", locator="A-1", text="t"),
        Evidence(evidence_id="nvd:CVE-2021-44228", source="nvd", locator="x", text="t"),
        Evidence(evidence_id="pipeda:principle-4.7", source="pipeda", locator="x", text="t"),
    ]
    a.factors = [
        FactorValue(factor="privacy_exposure", value="none", confidence=0.9,
                    rationale="Only public data is held on this asset.",
                    citations=["asset:A-1", "nvd:CVE-2021-44228"]),
        FactorValue(factor="regulatory_exposure", value="none", confidence=0.9,
                    rationale="Safeguards principle applies to this asset.",
                    citations=["asset:A-1", "pipeda:principle-4.7"]),
    ]
    rep = audit([a])
    assert rep.n_bad_citations == 0
    assert rep.facts_only == [("F-1", "privacy_exposure")]
    assert rep.facts_only_rate == 0.5
    assert rep.n_fact_citations == 3


def test_empty_scope_retrieves_nothing():
    """sources_for returns [] when no source is in scope. The index used to
    read [] as no filter and search every source, including out-of-scope ones."""
    from crisp.retrieval import retrieve_for_factor

    hits = retrieve_for_factor(INDEX, "privacy_exposure",
                               "personal information safeguards", in_scope=["nist_csf"])
    assert hits == []


def test_facts_only_above_none_is_flagged_and_counted():
    """Facts-only on `none` is legitimate: the asset record can show no
    personal data is held. Facts-only on `significant` or `severe` is a legal
    conclusion with no legal source, and must never pass as an ordinary
    facts-only rating."""
    _, _, flags = run(["asset:WEB-2"], value="significant")
    assert "privacy_exposure:facts_only_above_none" in flags

    _, _, flags = run(["asset:WEB-2"], value="none")
    assert "privacy_exposure:facts_only_above_none" not in flags

    a = make("F-1", privacy="severe", regulatory="none")
    a.evidence = [Evidence(evidence_id="asset:A-1", source="asset_inventory",
                           locator="A-1", text="t")]
    a.factors = [
        FactorValue(factor="privacy_exposure", value="severe", confidence=0.9,
                    rationale="Holds sensitive personal data at scale.",
                    citations=["asset:A-1"]),
        FactorValue(factor="regulatory_exposure", value="none", confidence=0.9,
                    rationale="No personal data and no control in scope.",
                    citations=["asset:A-1"]),
    ]
    rep = audit([a])
    assert len(rep.facts_only) == 2
    assert rep.facts_only_above_none == [("F-1", "privacy_exposure")]

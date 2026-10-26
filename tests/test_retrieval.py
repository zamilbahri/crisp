"""Retrieval quality checks.

The point of these is to catch a silent failure: retrieval that returns
plausible-looking chunks which have nothing to do with the question. That
cannot be caught downstream, because the model will cite whatever it is given.
"""

import pytest

from crisp.corpus import load_corpus
from crisp.factors import build_query, impact_terms
from crisp.models import Asset, DataClass, Finding, NetworkExposure
from crisp.retrieval import KeywordIndex, retrieve_for_factor

PORTAL = Asset(
    asset_id="APP-001",
    name="Patient portal",
    owner="Clinical Systems",
    business_function="Patient appointment booking and results access",
    data_classes=[DataClass.SENSITIVE_PERSONAL],
    network_exposure=NetworkExposure.INTERNET,
    record_count=48000,
)

SANDBOX = Asset(
    asset_id="LAB-003",
    name="Research sandbox",
    owner="Research",
    business_function="Model development on de-identified extracts",
    data_classes=[DataClass.INTERNAL],
    network_exposure=NetworkExposure.ISOLATED,
)

FINDING = Finding(finding_id="F-1", cve_id="CVE-2021-44228",
                  asset_id="APP-001", product="Log4j")
DESC = "Allows unauthenticated remote attackers to execute arbitrary code and disclose sensitive information."

# Words that appear in zero chunks of the PIPEDA corpus. Putting any of these
# in a query is wasted budget, and their presence usually means someone has
# started writing queries in our vocabulary again.
DEAD_TERMS = {"obligation", "internet", "network",
              "database", "server", "cve", "cvss"}


def test_query_avoids_terms_absent_from_the_corpus():
    q = build_query(FINDING, PORTAL, DESC, "privacy_exposure").lower()
    assert not (DEAD_TERMS & set(q.split()))


def test_query_uses_statutory_vocabulary():
    q = build_query(FINDING, PORTAL, DESC, "privacy_exposure").lower()
    for term in ("unauthorized", "significant", "sensitive", "commissioner"):
        assert term in q


def test_query_differs_by_factor():
    privacy = build_query(FINDING, PORTAL, DESC, "privacy_exposure")
    regulatory = build_query(FINDING, PORTAL, DESC, "regulatory_exposure")
    assert privacy != regulatory
    assert "commissioner" in privacy.lower()
    assert "vulnerability" in regulatory.lower()


def test_query_reflects_what_the_asset_holds():
    portal = build_query(FINDING, PORTAL, DESC, "privacy_exposure").lower()
    sandbox = build_query(FINDING, SANDBOX, DESC, "privacy_exposure").lower()
    assert "medical" in portal and "medical" not in sandbox
    assert "not personal information" in sandbox


def test_impact_terms_are_empty_when_nothing_matches():
    """An unmatched description is a signal, not something to paper over."""
    assert impact_terms(
        "A cosmetic rendering issue in the print preview dialog.") == ""


def test_impact_terms_map_disclosure_language():
    terms = impact_terms(
        "Information disclosure allows a remote attacker to read arbitrary files.")
    assert "disclosure" in terms and "unauthorized" in terms


@pytest.mark.parametrize("prefix", ["section-10.1", "clause-4.7"])
def test_retrieval_surfaces_the_clauses_a_rating_needs(prefix):
    """A privacy query on a PII-bearing asset must retrieve both the safeguards
    clause and the breach provisions. Without them a severe rating cannot be
    justified from evidence, whatever the model says."""
    chunks = load_corpus()
    if not any(c.source == "pipeda" for c in chunks):
        pytest.skip("PIPEDA corpus not loaded")
    index = KeywordIndex(chunks)
    q = build_query(FINDING, PORTAL, DESC, "privacy_exposure")
    hits = retrieve_for_factor(index, "privacy_exposure", q, k=6)
    assert any(h.chunk.locator.startswith(prefix) for h in hits)

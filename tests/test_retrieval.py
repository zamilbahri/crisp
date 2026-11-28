"""Retrieval quality checks.

The point of these is to catch a silent failure: retrieval that returns
plausible-looking chunks which have nothing to do with the question. That
cannot be caught downstream, because the model will cite whatever it is given.
"""

from pathlib import Path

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

FINDING = Finding(finding_id="F-1", cve_id="CVE-2021-44228", asset_id="APP-001", product="Log4j")
DESC = "Allows unauthenticated remote attackers to execute arbitrary code and disclose sensitive information."

# Words that appear in zero chunks of the PIPEDA corpus. Putting any of these
# in a query is wasted budget, and their presence usually means someone has
# started writing queries in our vocabulary again.
DEAD_TERMS = {"obligation", "internet", "network", "database", "server", "cve", "cvss"}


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
    assert impact_terms("A cosmetic rendering issue in the print preview dialog.") == ""


def test_impact_terms_map_disclosure_language():
    terms = impact_terms("Information disclosure allows a remote attacker to read arbitrary files.")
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


def test_notes_files_are_not_citable(tmp_path):
    """A README or placeholder sitting in a corpus directory must never become
    retrievable evidence. An ISO placeholder reading "replace this with the real
    control text" was briefly citable, which is the failure this guards."""
    from crisp.corpus import load_corpus

    src = tmp_path / "pipeda"
    src.mkdir()
    (src / "real.md").write_text("## Principle 4.7 Safeguards\n\nReal clause text.\n")
    (src / "README.md").write_text("## How to load\n\nDownload the act from here.\n")
    (src / "_notes.md").write_text("## Scratch\n\nAsk Dilli about ISO licensing.\n")

    ids = {c.evidence_id for c in load_corpus(tmp_path)}
    assert ids == {"pipeda:principle-4.7-safeguards"}


# v1 and v2 are records of runs already made and show real, resolvable IDs.
# Every later version must use placeholders. Collected from disk, so a new
# version is checked without anyone remembering to add it here.
PLACEHOLDER_VERSIONS = sorted(
    {p.stem.rsplit("_", 1)[1] for p in Path("prompts").glob("*_v*.md")} - {"v1", "v2"})


def test_placeholder_versions_exist():
    """An empty list would make the test below pass by checking nothing."""
    assert "v3" in PLACEHOLDER_VERSIONS


@pytest.mark.parametrize("version", PLACEHOLDER_VERSIONS)
@pytest.mark.parametrize("factor", ["privacy_exposure", "regulatory_exposure"])
def test_prompt_examples_cite_unresolvable_placeholders(factor, version):
    """An example citation that resolves makes copying invisible to the audit.

    The v2 prompts showed real corpus IDs as examples. The model copied them
    into ratings whose retrieved evidence did not contain them, and where the
    copied chunk happened to be retrieved the citation passed the audit while
    being ungrounded for that query. pilot-v3 had 5 of 9 bad citations echo
    the regulatory example; pilot-v2's three "retrieval gaps" were the same.

    So the examples must keep the source:locator shape, to teach the format,
    and must never resolve, so a copied example is always flagged. Checks every
    source-prefixed token in the prompt, not just the JSON block: v2 also had a
    real ID in the prose of rule 3a. Runs against every version from v3 on,
    so a later version cannot regress quietly.

    Targets the named versions, not RunConfig's default: the default is v2,
    whose examples resolve by design and are kept as a record.
    """
    import json
    import re
    from pathlib import Path

    from crisp.corpus import load_corpus
    from crisp.retrieval import FACTOR_SOURCES, SOURCE_FRAMEWORK

    real = {c.evidence_id for c in load_corpus()}
    allowed = set(FACTOR_SOURCES[factor])
    text = (Path("prompts") / f"{factor}_{version}.md").read_text(encoding="utf-8")

    example = set()
    for block in re.findall(r"\{.*?\}", text, re.S):
        try:
            example.update(json.loads(block).get("citations", []))
        except (json.JSONDecodeError, AttributeError):
            continue
    assert example, "no example citations found in the prompt"
    for c in example:
        source, _, locator = c.partition(":")
        assert source in allowed, f"{c} shows a source the factor may not use"
        assert locator.startswith("<") and locator.endswith(">"), f"{c} is not a placeholder"
        assert c not in real

    sources = "|".join(sorted(SOURCE_FRAMEWORK))
    anywhere = re.findall(rf"\b(?:{sources}):[^\s\"'`,\]\)]+", text)
    resolving = [c for c in anywhere if c in real]
    assert not resolving, f"{version} prompt shows resolvable IDs: {resolving}"


def test_out_of_scope_framework_is_not_retrievable():
    """An Ontario-only organization must not be able to ground a privacy
    rating in GDPR. The citation would resolve to a real chunk, so the audit
    would score it supported: only scope can catch a relevance error."""
    from crisp.retrieval import sources_for

    assert "gdpr" not in sources_for("privacy_exposure", ["pipeda", "nist_csf"])
    assert "gdpr" in sources_for("privacy_exposure", ["pipeda", "gdpr"])


def test_obligations_follow_pipeda_scope():
    """The breach regulations and OPC guidance are PIPEDA instruments, so a
    PIPEDA-scoped org gets them even though 'obligations' is not a framework
    name that appears in in_scope_frameworks."""
    from crisp.retrieval import sources_for

    assert "obligations" in sources_for("privacy_exposure", ["pipeda"])
    assert "obligations" not in sources_for("privacy_exposure", ["gdpr"])


def test_no_scope_means_unrestricted():
    from crisp.retrieval import FACTOR_SOURCES, sources_for

    assert sources_for("privacy_exposure") == FACTOR_SOURCES["privacy_exposure"]


def test_extract_factor_actually_applies_scope():
    """Wiring test, not a unit test of sources_for.

    extract_factor previously accepted in_scope and never passed it to
    retrieval, so the filter was dead code in the real pipeline while the
    pure-function tests above still passed. This asserts on the evidence that
    comes back from extract_factor itself.
    """
    from crisp.config import RunConfig
    from crisp.corpus import load_corpus
    from crisp.factors import extract_factor, get_provider
    from crisp.models import Asset, Finding
    from crisp.retrieval import KeywordIndex

    index = KeywordIndex(load_corpus())
    asset = Asset(
        asset_id="A-1", name="Portal", owner="IT", business_function="portal",
        data_classes=["sensitive_personal"], network_exposure="internet",
        record_count=50000,
    )
    finding = Finding(finding_id="F-1", cve_id="CVE-2021-44228", asset_id="A-1",
                      product="Apache Log4j2")
    cfg = RunConfig()
    provider = get_provider("stub")

    _v, evidence, _f = extract_factor(
        "regulatory_exposure", finding, asset, "remote code execution",
        index, cfg, provider=provider, in_scope=["pipeda"],
    )
    sources = {e.source for e in evidence}
    # nist_csf is allowed for this factor but the org is not in scope for it
    assert "nist_csf" not in sources, f"scope not applied, got {sources}"

    _v, evidence, _f = extract_factor(
        "regulatory_exposure", finding, asset, "remote code execution",
        index, cfg, provider=provider, in_scope=["pipeda", "nist_csf"],
    )
    assert "nist_csf" in {e.source for e in evidence}, "in-scope source missing"

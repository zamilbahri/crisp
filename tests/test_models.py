import pytest
from pydantic import ValidationError

from crisp.models import Evidence, ExposureLevel, FactorValue, Finding


def test_cve_id_is_normalized():
    f = Finding(finding_id="F-1", cve_id="cve-2021-44228", asset_id="A-1", product="Log4j")
    assert f.cve_id == "CVE-2021-44228"


def test_bad_cve_id_rejected():
    with pytest.raises(ValidationError):
        Finding(finding_id="F-1", cve_id="GHSA-xxxx", asset_id="A-1", product="x")


def test_factor_requires_a_citation():
    with pytest.raises(ValidationError):
        FactorValue(
            factor="privacy_exposure",
            value=ExposureLevel.SEVERE,
            confidence=0.9,
            rationale="Exposes patient records directly.",
            citations=[],
        )


def test_citation_support_check():
    ev = [Evidence(evidence_id="pipeda:principle-4.7", source="pipeda", locator="4.7", text="...")]
    good = FactorValue(
        factor="privacy_exposure",
        value=ExposureLevel.SIGNIFICANT,
        confidence=0.7,
        rationale="Personal information is reachable without authentication.",
        citations=["pipeda:principle-4.7"],
    )
    bad = good.model_copy(update={"citations": ["gdpr:article-99"]})
    assert good.supported_by(ev)
    assert not bad.supported_by(ev)


def test_exposure_ordinal_order():
    levels = [ExposureLevel.NONE, ExposureLevel.LIMITED, ExposureLevel.SIGNIFICANT, ExposureLevel.SEVERE]
    assert [x.ordinal for x in levels] == [0, 1, 2, 3]

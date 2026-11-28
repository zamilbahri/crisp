"""Asset criticality is imported from the asset record, never predicted.

Before pilot-v3 it was network exposure renamed, so a public marketing site
outranked the clinical records database. These tests pin the derivation and
the ways it could quietly go wrong again.
"""

from __future__ import annotations

import itertools

import pytest

from crisp.config import RunConfig
from crisp.models import Asset, DataClass, Finding, NetworkExposure
from crisp.scoring import derive_criticality


def asset(classes, exposure, count=None, aid="A-1"):
    return Asset(asset_id=aid, name="x", owner="x", business_function="x",
                 data_classes=classes, network_exposure=exposure, record_count=count)


MARKETING = asset(["public"], "internet")                       # WEB-002
CLINICAL_DB = asset(["sensitive_personal"], "internal", 310_000)  # DB-001


def test_criticality_reads_data_not_only_exposure():
    """The pilot-v2 defect. The legacy method must still show it, and the
    current one must not."""
    new_web, _ = derive_criticality(MARKETING)
    new_db, _ = derive_criticality(CLINICAL_DB)
    assert new_db > new_web

    old_web, _ = derive_criticality(MARKETING, "network_exposure")
    old_db, _ = derive_criticality(CLINICAL_DB, "network_exposure")
    assert old_web > old_db


def test_missing_record_count_with_personal_data_is_not_read_as_zero():
    """BKP-001 holds sensitive records with no count. Treating None as zero
    would drop it to the lowest volume band with nothing to show for it."""
    unknown, flags = derive_criticality(asset(["sensitive_personal"], "internal", None))
    tiny, tiny_flags = derive_criticality(asset(["sensitive_personal"], "internal", 0))
    assert unknown > tiny
    assert "asset_criticality:record_count_missing" in flags
    assert not tiny_flags


def test_missing_record_count_without_personal_data_is_not_flagged():
    _, flags = derive_criticality(asset(["internal"], "isolated", None))
    assert flags == []


def test_unclassified_asset_is_flagged_not_trusted_as_public():
    _, flags = derive_criticality(asset([], "internet"))
    assert "asset_criticality:data_classes_missing" in flags


def test_criticality_spans_and_stays_within_the_schema_range():
    seen = set()
    for classes, exposure, count in itertools.product(
        [[], ["public"], ["confidential"], ["personal"], ["sensitive_personal"]],
        list(NetworkExposure),
        [None, 0, 10_000, 100_000],
    ):
        c, _ = derive_criticality(asset(classes, exposure, count))
        assert 1 <= c <= 5
        seen.add(c)
    assert seen == {1, 2, 3, 4, 5}


def test_unknown_criticality_method_is_rejected():
    with pytest.raises(ValueError):
        derive_criticality(MARKETING, "guess")
    with pytest.raises(ValueError):
        RunConfig(criticality="guess")


def test_pipeline_actually_uses_the_configured_method(tmp_path):
    """Wiring test. A config field that is accepted and never passed through
    is the scope bug again. Asserts on what one_run produces."""
    from crisp.cli import one_run

    org = tmp_path / "org.yaml"
    org.write_text(
        "in_scope_frameworks: [pipeda, nist_csf]\n"
        "assets:\n"
        "  - {asset_id: BKP-1, name: Backup, owner: IT, business_function: backup,\n"
        "     data_classes: [sensitive_personal], network_exposure: internal}\n"
        "findings:\n"
        "  - {finding_id: F-1, cve_id: CVE-2021-44228, asset_id: BKP-1, product: Log4j}\n",
        encoding="utf-8",
    )
    new = one_run(org, RunConfig(), offline=True, run_id="t")[0]
    old = one_run(org, RunConfig(criticality="network_exposure"), offline=True, run_id="t")[0]
    assert new.imported.asset_criticality == 4
    assert old.imported.asset_criticality == 3
    assert "asset_criticality:record_count_missing" in new.flags

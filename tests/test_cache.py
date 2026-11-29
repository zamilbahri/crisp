"""Cache robustness.

All three cases here are reachable by interrupting `crisp fetch` or `crisp run`
with Ctrl+C, which happened during development and left a five-of-eight cache.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import crisp.sources as src

SNAPSHOT = Path(__file__).resolve().parents[1] / "data" / "cache" / "snapshot_20261127"


def test_damaged_entry_is_treated_as_a_miss(tmp_path, monkeypatch):
    """A truncated cache file must not break later runs.

    write_text truncates before writing, so an interrupt mid-write leaves
    invalid JSON. An unguarded json.loads would raise on every subsequent run.
    """
    monkeypatch.setattr(src, "CACHE", tmp_path)
    p = tmp_path / "nvd_CVE-2021-44228.json"
    p.write_text('{"id": "CVE-2021-44228", "descrip')

    assert src._read_cache("nvd_CVE-2021-44228", max_age_hours=None) is None
    assert not p.exists(), "a damaged entry should be removed, not left to fail again"


def test_write_is_atomic_and_leaves_no_temp_files(tmp_path, monkeypatch):
    monkeypatch.setattr(src, "CACHE", tmp_path)
    src._write_cache("nvd_CVE-2017-5638", {"id": "CVE-2017-5638"})

    assert json.loads((tmp_path / "nvd_CVE-2017-5638.json").read_text()) == {
        "id": "CVE-2017-5638"
    }
    assert not list(tmp_path.glob("*.tmp"))


def test_empty_nvd_record_is_not_cached(tmp_path, monkeypatch):
    """The NVD cache never expires, so caching a transient miss would persist
    forever, and parse_cvss({}) returns (None, None) with no error. The finding
    would score with no severity and nothing would explain why."""
    monkeypatch.setattr(src, "CACHE", tmp_path)
    monkeypatch.setattr(src, "_get", lambda *a, **k: {"vulnerabilities": []})
    monkeypatch.setattr(src.time, "sleep", lambda _s: None)

    assert src.load_cve("CVE-9999-0001") == {}
    assert not list(tmp_path.glob("nvd_*.json")), "an empty record must not be cached"


def test_valid_record_is_cached_and_reused(tmp_path, monkeypatch):
    monkeypatch.setattr(src, "CACHE", tmp_path)
    calls = []

    def fake_get(*a, **k):
        calls.append(1)
        return {"vulnerabilities": [{"cve": {"id": "CVE-2021-44228"}}]}

    monkeypatch.setattr(src, "_get", fake_get)
    monkeypatch.setattr(src.time, "sleep", lambda _s: None)

    first = src.load_cve("CVE-2021-44228")
    second = src.load_cve("CVE-2021-44228")
    assert first == second == {"id": "CVE-2021-44228"}
    assert len(calls) == 1, "second call should come from cache"


def test_cvss_prefers_nvd_primary_over_vendor_score():
    """NVD returns several scorings per CVE in no guaranteed order. Taking the
    first picked a vendor's 5.5 for Zerologon over NVD's 10.0."""
    record = {
        "metrics": {
            "cvssMetricV31": [
                {"source": "secure@microsoft.com", "type": "Secondary",
                 "cvssData": {"baseScore": 5.5, "vectorString": "CVSS:3.1/AV:L/..."}},
                {"source": "nvd@nist.gov", "type": "Primary",
                 "cvssData": {"baseScore": 10.0, "vectorString": "CVSS:3.1/AV:N/..."}},
            ]
        }
    }
    assert src.parse_cvss(record)[0] == 10.0


def test_cvss_prefers_nvd_source_when_nvd_is_tagged_secondary():
    """NVD retagged its own v3.1 scoring of Zerologon as Secondary. A rule keyed
    on the Primary tag then fell back to the vendor's 5.5 again, silently, in
    both pilots. The source identifies NVD's analysis; the tag does not."""
    record = {
        "metrics": {
            "cvssMetricV31": [
                {"source": "secure@microsoft.com", "type": "Secondary",
                 "cvssData": {"baseScore": 5.5, "vectorString": "CVSS:3.1/AV:L/..."}},
                {"source": "nvd@nist.gov", "type": "Secondary",
                 "cvssData": {"baseScore": 10.0, "vectorString": "CVSS:3.1/AV:N/..."}},
            ],
            "cvssMetricV2": [
                {"source": "nvd@nist.gov", "type": "Primary",
                 "cvssData": {"baseScore": 9.3, "vectorString": "AV:N/..."}},
            ],
        }
    }
    assert src.parse_cvss(record)[0] == 10.0


@pytest.mark.parametrize("cve, expected", [("CVE-2020-1472", 10.0), ("CVE-2021-26855", 9.8)])
def test_cvss_on_committed_snapshot_records(cve, expected):
    """The real records, as NVD returned them for the pilot-v3 feed snapshot."""
    path = SNAPSHOT / f"nvd_{cve}.json"
    assert src.parse_cvss(json.loads(path.read_text(encoding="utf-8")))[0] == expected


def test_cvss_falls_back_when_no_primary_exists():
    record = {
        "metrics": {
            "cvssMetricV31": [
                {"source": "cna@vendor.com", "type": "Secondary",
                 "cvssData": {"baseScore": 7.1, "vectorString": "CVSS:3.1/AV:N/..."}},
            ]
        }
    }
    assert src.parse_cvss(record)[0] == 7.1

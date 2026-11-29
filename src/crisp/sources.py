"""Clients for the three public feeds that supply the imported signals.

Every response is cached to disk. NVD and EPSS change over time, so a result
you cannot re-derive is a result you cannot defend. Use `fetch --freeze` to
snapshot a dated copy before an experiment run.
"""

from __future__ import annotations

import json
import os
import sys
import time
from datetime import date, datetime
from pathlib import Path
from typing import Any

import requests

from .config import CACHE, EPSS_API, KEV_FEED, NVD_API

USER_AGENT = "crisp/0.1 (UoG CIS*6560 research project)"


def _cache_path(name: str) -> Path:
    return CACHE / f"{name}.json"


def _read_cache(name: str, max_age_hours: float | None = 24) -> Any | None:
    """Read a cache entry, treating damage as a miss rather than an error.

    The cache is a disposable optimization, so a half-written file must not be
    able to break a run. Interrupting a fetch with Ctrl+C can leave exactly
    that, and an unguarded json.loads would then raise on every later run with
    a traceback that points at the cache instead of at the interruption.
    """
    p = _cache_path(name)
    if not p.exists():
        return None
    if max_age_hours is not None:
        age = (time.time() - p.stat().st_mtime) / 3600
        if age > max_age_hours:
            return None
    try:
        return json.loads(p.read_text())
    except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
        print(f"[crisp] discarding damaged cache entry {p.name}: {exc}", file=sys.stderr)
        p.unlink(missing_ok=True)
        return None


def _write_cache(name: str, payload: Any) -> None:
    """Write a cache entry atomically.

    write_text truncates and then writes, so an interrupt between the two
    leaves a corrupt file. Writing a sibling temp file and renaming means a
    reader sees either the old entry or the new one, never a partial one.
    os.replace is atomic on both POSIX and Windows.
    """
    final = _cache_path(name)
    tmp = final.with_suffix(f".{os.getpid()}.tmp")
    try:
        tmp.write_text(json.dumps(payload, indent=1, default=str), encoding="utf-8")
        os.replace(tmp, final)
    finally:
        tmp.unlink(missing_ok=True)


def _get(url: str, params: dict | None = None, headers: dict | None = None) -> dict:
    h = {"User-Agent": USER_AGENT}
    h.update(headers or {})
    resp = requests.get(url, params=params, headers=h, timeout=30)
    resp.raise_for_status()
    return resp.json()


# --------------------------------------------------------------------------
# CISA KEV
# --------------------------------------------------------------------------


def load_kev(refresh: bool = False) -> dict[str, date]:
    """Return {cve_id: date_added} for the whole KEV catalog."""
    cached = None if refresh else _read_cache("kev", max_age_hours=24)
    if cached is None:
        cached = _get(KEV_FEED)
        _write_cache("kev", cached)
    out: dict[str, date] = {}
    for item in cached.get("vulnerabilities", []):
        try:
            out[item["cveID"].upper()] = date.fromisoformat(item["dateAdded"])
        except (KeyError, ValueError):
            continue
    return out


def kev_as_of(cutoff: date, refresh: bool = False) -> set[str]:
    """KEV membership as it stood on `cutoff`.

    Needed for any time-split evaluation: using today's KEV to score a decision
    made last year leaks the answer.
    """
    return {cve for cve, added in load_kev(refresh).items() if added <= cutoff}


# --------------------------------------------------------------------------
# EPSS
# --------------------------------------------------------------------------


def load_epss(cve_ids: list[str], on: date | None = None, refresh: bool = False) -> dict[str, dict]:
    """Return {cve_id: {"score": float, "percentile": float}}.

    `on` requests scores for a historical date, which EPSS supports and which
    the time-split evaluation needs.
    """
    tag = f"epss_{on.isoformat() if on else 'current'}"
    cached = {} if refresh else (_read_cache(tag, max_age_hours=24) or {})
    missing = [c for c in cve_ids if c.upper() not in cached]

    for i in range(0, len(missing), 100):
        batch = [c.upper() for c in missing[i : i + 100]]
        params: dict[str, Any] = {"cve": ",".join(batch)}
        if on:
            params["date"] = on.isoformat()
        payload = _get(EPSS_API, params=params)
        for row in payload.get("data", []):
            cached[row["cve"].upper()] = {
                "score": float(row["epss"]),
                "percentile": float(row["percentile"]),
            }
        time.sleep(0.5)  # be polite to a free API

    _write_cache(tag, cached)
    return {c.upper(): cached.get(c.upper(), {}) for c in cve_ids}


# --------------------------------------------------------------------------
# NVD
# --------------------------------------------------------------------------


def load_cve(cve_id: str, refresh: bool = False) -> dict:
    """Fetch one CVE record from NVD, with its CVSS vector and description.

    Set NVD_API_KEY in .env at the repo root to raise the rate limit from 5 to
    50 requests per 30 seconds, which cuts the inter-request sleep from 6.5s to
    0.6s. config.py loads that file. Without a key this is slow for batches.
    """
    cve_id = cve_id.upper()
    tag = f"nvd_{cve_id}"
    cached = None if refresh else _read_cache(tag, max_age_hours=None)
    if cached is not None:
        return cached

    headers = {}
    if os.getenv("NVD_API_KEY"):
        headers["apiKey"] = os.environ["NVD_API_KEY"]
    payload = _get(NVD_API, params={"cveId": cve_id}, headers=headers)
    vulns = payload.get("vulnerabilities", [])
    record = vulns[0]["cve"] if vulns else {}
    # Never cache an empty record. The NVD cache has no expiry, so a transient
    # miss would otherwise persist forever, and parse_cvss({}) returns
    # (None, None) silently: the finding would score with no severity at all
    # and nothing would say why. Better to re-fetch next run and say so now.
    if record:
        _write_cache(tag, record)
    else:
        print(f"[crisp] NVD returned no record for {cve_id}; not cached",
              file=sys.stderr)
    time.sleep(0.6 if headers else 6.5)  # NVD rate limits hard without a key
    return record


def parse_cvss(record: dict) -> tuple[float | None, str | None]:
    """Pull the preferred CVSS base score and vector out of an NVD record.

    NVD returns several scorings per CVE: its own analysis, tagged
    type="Primary" with source nvd@nist.gov, plus Secondary entries from the
    CNA or vendors, in no guaranteed order. Taking the first entry therefore
    picks a vendor score at random. CVE-2020-1472 (Zerologon) came back as 5.5
    that way, against NVD's 10.0, which is wrong enough to reorder a worklist.

    The type tag is not reliable either. NVD later retagged its own v3.1
    scoring of Zerologon and ProxyLogon as Secondary, so a rule keyed on
    Primary fell through to the vendor's score again. The source is what
    identifies NVD's analysis.

    Preference: NVD's own scoring of any type, then any Primary, then whatever
    exists.
    """
    metrics = record.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
        entries = [e for e in (metrics.get(key) or []) if isinstance(e, dict)]
        if not entries:
            continue
        chosen = (
            next((e for e in entries
                  if str(e.get("source", "")).lower() == "nvd@nist.gov"), None)
            or next((e for e in entries if e.get("type") == "Primary"), None)
            or entries[0]
        )
        data = chosen.get("cvssData", {})
        return data.get("baseScore"), data.get("vectorString")
    return None, None


def description(record: dict) -> str:
    for d in record.get("descriptions", []):
        if d.get("lang") == "en":
            return d.get("value", "")
    return ""


def freeze_snapshot() -> Path:
    """Copy the current cache into a dated folder, so an experiment run can be
    tied to the exact feed state it used."""
    stamp = datetime.now().strftime("%Y%m%d")
    dest = CACHE / f"snapshot_{stamp}"
    dest.mkdir(exist_ok=True)
    for f in CACHE.glob("*.json"):
        (dest / f.name).write_text(f.read_text())
    return dest

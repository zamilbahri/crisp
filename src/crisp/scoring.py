"""Aggregation and baselines.

No model output is involved here. Given factor values and imported signals,
this module is a pure function: same input, same score, every time. That is the
whole point of keeping the LLM out of it.
"""

from __future__ import annotations

from dataclasses import dataclass

from .config import RunConfig
from .models import Asset, Assessment, DataClass, ExposureLevel, NetworkExposure

TIER_CUTS = [(0.70, "critical"), (0.45, "high"), (0.20, "medium")]


def _tier(score: float) -> str:
    for cut, name in TIER_CUTS:
        if score >= cut:
            return name
    return "low"


def _norm(level: ExposureLevel | None) -> float:
    return (level.ordinal / 3) if level else 0.0


# --------------------------------------------------------------------------
# The system under test
# --------------------------------------------------------------------------


def composite(assessment: Assessment, cfg: RunConfig) -> tuple[float, str]:
    """Weighted sum of imported signals and the two scored factors.

    Weights are hand-set and documented in RunConfig. The learned-weight variant
    is an experiment, not the default.
    """
    s = assessment.imported
    privacy = _norm(getattr(assessment.factor(
        "privacy_exposure"), "value", None))
    regulatory = _norm(getattr(assessment.factor(
        "regulatory_exposure"), "value", None))

    score = (
        cfg.w_epss * (s.epss_score or 0.0)
        + cfg.w_kev * (1.0 if s.in_kev else 0.0)
        + cfg.w_privacy * privacy
        + cfg.w_regulatory * regulatory
    )
    # Asset criticality scales the whole thing rather than adding to it: a
    # severe privacy exposure on a throwaway box is still not urgent.
    score *= (0.6 + 0.1 * s.asset_criticality) / 1.1
    score = min(score, 1.0)

    # Hard override. Confirmed exploitation (KEV) where the privacy factor is
    # significant or severe goes to the top regardless of the arithmetic, on any
    # network exposure: Zerologon on an internal domain controller qualifies.
    # The floor and the tier do not depend on the weights, so these findings
    # stay critical under every weighting. That dampens the measured effect of
    # the weights. Their rank can still move: the floor is 0.75, not first place.
    if hits_override(assessment):
        return max(score, 0.75), "critical"

    return score, _tier(score)


def hits_override(assessment: Assessment) -> bool:
    privacy = _norm(getattr(assessment.factor("privacy_exposure"), "value", None))
    return assessment.imported.in_kev and privacy >= 2 / 3


# --------------------------------------------------------------------------
# Asset criticality (imported, never predicted)
# --------------------------------------------------------------------------

_DATA_POINTS = {
    DataClass.PUBLIC: 0,
    DataClass.INTERNAL: 0,
    DataClass.CONFIDENTIAL: 1,
    DataClass.PERSONAL: 2,
    DataClass.SENSITIVE_PERSONAL: 3,
}
_EXPOSURE_POINTS = {
    NetworkExposure.ISOLATED: 0,
    NetworkExposure.INTERNAL: 1,
    NetworkExposure.PARTNER: 1,
    NetworkExposure.INTERNET: 2,
}
_LEGACY_EXPOSURE = {
    NetworkExposure.INTERNET: 5,
    NetworkExposure.PARTNER: 4,
    NetworkExposure.INTERNAL: 3,
    NetworkExposure.ISOLATED: 1,
}
# points 0..7 onto the 1..5 scale ImportedSignals accepts
_BANDS = {0: 1, 1: 2, 2: 2, 3: 3, 4: 3, 5: 4, 6: 4, 7: 5}


def derive_criticality(asset: Asset, method: str = "data") -> tuple[int, list[str]]:
    """Asset criticality on 1..5 from the asset record alone. Returns
    (criticality, flags).

    method="data" sums three parts:
      data sensitivity, highest class held: public/internal 0, confidential 1,
        personal 2, sensitive_personal 3
      volume: >=100k records 2, >=10k 1, else 0
      reachability: internet 2, partner 1, internal 1, isolated 0
    and maps the 0..7 total onto 1..5.

    method="network_exposure" is the pre-pilot-v3 lookup, where criticality
    was network exposure renamed and a public marketing site outranked the
    clinical records database.

    Known limitations, stated rather than patched:
    - No notion of a control-plane asset. A domain controller holding only
      internal and confidential data scores 2, though compromising it exposes
      everything behind it. The KEV privacy override still catches the worst
      cases (Zerologon on AD-001), but criticality itself understates it.
    - Partial double count. The privacy factor already reads the data classes,
      so data sensitivity enters the score twice: once via the model's rating
      and once here. The multiplier spans only 0.64 to 1.0, which bounds this.
    """
    if method == "network_exposure":
        return _LEGACY_EXPOSURE[asset.network_exposure], []
    if method != "data":
        raise ValueError(f"unknown criticality method '{method}'")

    flags: list[str] = []
    if not asset.data_classes:
        # Unclassified is unknown, not public. Scored as the lowest band but
        # surfaced so it is fixed in the org file rather than trusted.
        flags.append("asset_criticality:data_classes_missing")
    data = max((_DATA_POINTS[d] for d in asset.data_classes), default=0)

    if asset.record_count is not None:
        volume = 2 if asset.record_count >= 100_000 else 1 if asset.record_count >= 10_000 else 0
    elif data >= 2:
        # Holds personal data but the count is unknown. Reading None as zero
        # would quietly drop a backup of sensitive records to the lowest
        # volume, so take the middle band and flag it.
        volume = 1
        flags.append("asset_criticality:record_count_missing")
    else:
        volume = 0

    points = data + volume + _EXPOSURE_POINTS[asset.network_exposure]
    return _BANDS[points], flags


def score_all(assessments: list[Assessment], cfg: RunConfig) -> list[Assessment]:
    for a in assessments:
        a.composite_score, a.tier = composite(a, cfg)
    return assessments


# --------------------------------------------------------------------------
# Baselines
# --------------------------------------------------------------------------


def rank_by_cvss(assessments: list[Assessment]) -> list[str]:
    return [
        a.finding.finding_id
        for a in sorted(assessments, key=lambda a: a.imported.cvss_base_score or 0, reverse=True)
    ]


def rank_by_epss(assessments: list[Assessment]) -> list[str]:
    return [
        a.finding.finding_id
        for a in sorted(assessments, key=lambda a: a.imported.epss_score or 0, reverse=True)
    ]


def rank_by_epss_kev(assessments: list[Assessment]) -> list[str]:
    """The primary baseline after the scope revision: everything the system
    uses except the two factors the project contributes."""
    return [
        a.finding.finding_id
        for a in sorted(
            assessments,
            key=lambda a: (a.imported.in_kev, a.imported.epss_score or 0),
            reverse=True,
        )
    ]


def rank_by_system(assessments: list[Assessment]) -> list[str]:
    return [
        a.finding.finding_id
        for a in sorted(assessments, key=lambda a: a.composite_score or 0, reverse=True)
    ]


@dataclass
class ChainDecision:
    finding_id: str
    category: str
    action: str
    rationale: str


CHAIN_ORDER = {"act_now": 0, "act_soon": 1,
               "schedule": 2, "track": 3, "defer": 4}


def chaining_baseline(assessments: list[Assessment]) -> list[ChainDecision]:
    """Non-AI decision tree, after arXiv:2506.01220.

    Threat first, severity second. Produces a category and an action rather
    than a number. This is the baseline the system has to beat.
    """
    out: list[ChainDecision] = []
    for a in assessments:
        s = a.imported
        cvss = s.cvss_base_score or 0.0
        epss = s.epss_score or 0.0
        if s.in_kev:
            out.append(ChainDecision(a.finding.finding_id, "act_now",
                       "Patch immediately", "Listed in CISA KEV"))
        elif epss >= 0.10:
            cat = "act_soon" if cvss >= 7.0 else "schedule"
            out.append(ChainDecision(a.finding.finding_id, cat,
                       "Patch this cycle", f"EPSS {epss:.3f} above threshold"))
        elif cvss >= 9.0:
            out.append(ChainDecision(a.finding.finding_id, "schedule",
                       "Patch next cycle", "Critical severity, no exploitation signal"))
        elif cvss >= 7.0:
            out.append(ChainDecision(a.finding.finding_id, "track",
                       "Monitor for exploitation", "High severity, low exploitation likelihood"))
        else:
            out.append(ChainDecision(a.finding.finding_id, "defer",
                       "No action required now", "Low severity and low exploitation likelihood"))
    out.sort(key=lambda d: CHAIN_ORDER[d.category])
    return out

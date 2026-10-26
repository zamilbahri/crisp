"""Aggregation and baselines.

No model output is involved here. Given factor values and imported signals,
this module is a pure function: same input, same score, every time. That is the
whole point of keeping the LLM out of it.
"""

from __future__ import annotations

from dataclasses import dataclass

from .config import RunConfig
from .models import Assessment, ExposureLevel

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

    # Hard override. Confirmed exploitation on an internet-facing asset holding
    # personal data goes to the top regardless of the arithmetic.
    if s.in_kev and privacy >= 2 / 3:
        return max(score, 0.75), "critical"

    return score, _tier(score)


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

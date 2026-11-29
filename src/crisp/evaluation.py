"""The three things the project actually measures.

1. Rank movement. Does adding privacy and regulatory exposure change which
   findings reach the top of an EPSS plus KEV ranking? If not, the honest
   finding is that these factors do not matter for prioritization.
2. Consistency. Does the same input produce the same output across repeated
   runs? Reported as factor agreement, score spread and tier flips.
3. Explanation quality. Is every factor claim supported by evidence that was
   actually retrieved?

No external dependencies, so this runs anywhere. scipy is only needed for the
optional significance test in the notebook.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from statistics import mean, pstdev

from .config import RunConfig, with_impact_share, with_weights
from .models import FACT_SOURCES, Assessment, Asset, Factor, holds_personal_data
from .scoring import hits_override, rank_by_epss_kev, rank_by_system, score_all

# --------------------------------------------------------------------------
# 1. Rank movement
# --------------------------------------------------------------------------


@dataclass
class RankMovement:
    k: int
    overlap: int
    jaccard: float
    entered: list[str]
    left: list[str]
    mean_abs_shift: float
    max_shift: int
    kendall_tau: float

    def summary(self) -> str:
        return (
            f"top-{self.k}: {self.overlap}/{self.k} unchanged, "
            f"{len(self.entered)} entered, mean shift {self.mean_abs_shift:.1f} places, "
            f"tau {self.kendall_tau:.3f}"
        )


def kendall_tau(a: list[str], b: list[str]) -> float:
    """Rank correlation between two orderings of the same items."""
    pos_b = {item: i for i, item in enumerate(b)}
    items = [x for x in a if x in pos_b]
    n = len(items)
    if n < 2:
        return 1.0
    concordant = discordant = 0
    for i in range(n):
        for j in range(i + 1, n):
            left = pos_b[items[i]] - pos_b[items[j]]
            if left < 0:
                concordant += 1
            elif left > 0:
                discordant += 1
    total = n * (n - 1) / 2
    return (concordant - discordant) / total if total else 1.0


def rank_movement(baseline: list[str], system: list[str], k: int = 20) -> RankMovement:
    """How much does the system's ranking differ from the baseline's?"""
    top_b, top_s = baseline[:k], system[:k]
    set_b, set_s = set(top_b), set(top_s)
    pos_b = {f: i for i, f in enumerate(baseline)}
    pos_s = {f: i for i, f in enumerate(system)}
    shifts = [abs(pos_s[f] - pos_b[f]) for f in pos_b if f in pos_s]
    union = len(set_b | set_s) or 1
    return RankMovement(
        k=k,
        overlap=len(set_b & set_s),
        jaccard=len(set_b & set_s) / union,
        entered=sorted(set_s - set_b),
        left=sorted(set_b - set_s),
        mean_abs_shift=mean(shifts) if shifts else 0.0,
        max_shift=max(shifts) if shifts else 0,
        kendall_tau=kendall_tau(baseline, system),
    )


@dataclass
class BaselineHealth:
    """Whether the baseline ordering carries enough signal to compare against.

    rank_by_epss_kev sorts on (in_kev, epss_score). If nearly every finding is
    in KEV and their EPSS values are saturated, that sort key is almost
    constant, so the baseline order is close to arbitrary and any rank movement
    measured against it is noise rather than evidence. EPSS v4 saturates near
    1.0 for heavily exploited CVEs, so this is the normal case for a sample
    drawn only from well-known vulnerabilities.
    """

    n: int
    n_kev: int
    epss_spread_in_kev: float
    degenerate: bool
    reason: str = ""

    def summary(self) -> str:
        if not self.degenerate:
            return (f"baseline discriminates: {self.n_kev}/{self.n} in KEV, "
                    f"EPSS spread within KEV {self.epss_spread_in_kev:.4f}")
        return f"BASELINE IS DEGENERATE: {self.reason}"


def baseline_health(
    assessments: list[Assessment], min_spread: float = 0.05
) -> BaselineHealth:
    n = len(assessments)
    kev = [a for a in assessments if a.imported.in_kev]
    vals = [a.imported.epss_score or 0.0 for a in kev]
    spread = (max(vals) - min(vals)) if len(vals) > 1 else 0.0

    degenerate, reason = False, ""
    if n > 1 and len(kev) >= max(2, int(0.75 * n)) and spread < min_spread:
        degenerate = True
        reason = (
            f"{len(kev)} of {n} findings are in KEV and their EPSS values span "
            f"only {spread:.4f}. The baseline sorts on exactly these two values, "
            f"so its ordering within that group is close to arbitrary. Rank "
            f"movement against it is not interpretable. Widen the CVE sample to "
            f"include low and mid EPSS findings."
        )
    return BaselineHealth(n, len(kev), spread, degenerate, reason)


# --------------------------------------------------------------------------
# 2. Consistency
# --------------------------------------------------------------------------


@dataclass
class ConsistencyReport:
    n_findings: int
    n_runs: int
    factor_agreement: dict[str, float] = field(default_factory=dict)
    mean_score_sd: float = 0.0
    tier_flip_rate: float = 0.0
    unstable: list[str] = field(default_factory=list)

    def summary(self) -> str:
        agree = ", ".join(f"{k.split('_')[0]} {v:.0%}" for k, v in self.factor_agreement.items())
        return (
            f"{self.n_runs} runs over {self.n_findings} findings: "
            f"modal agreement {agree}; mean score sd {self.mean_score_sd:.3f}; "
            f"tier flips {self.tier_flip_rate:.0%}; {len(self.unstable)} unstable"
        )


def consistency(runs: list[list[Assessment]], flag_below: float = 1.0) -> ConsistencyReport:
    """Compare repeated runs over identical input.

    Findings whose factor values disagree across runs are listed as unstable.
    Per the design, those go to a human rather than being averaged.
    """
    if not runs:
        return ConsistencyReport(0, 0)

    by_finding: dict[str, list[Assessment]] = defaultdict(list)
    for run in runs:
        for a in run:
            by_finding[a.finding.finding_id].append(a)

    factors: list[Factor] = ["privacy_exposure", "regulatory_exposure"]
    agreement: dict[str, list[float]] = {f: [] for f in factors}
    sds, flips, unstable = [], [], []

    for fid, versions in by_finding.items():
        stable = True
        for factor in factors:
            values = [
                v.factor(factor).value.value for v in versions if v.factor(factor) is not None
            ]
            if not values:
                continue
            modal = Counter(values).most_common(1)[0][1]
            share = modal / len(values)
            agreement[factor].append(share)
            if share < flag_below:
                stable = False

        scores = [v.composite_score for v in versions if v.composite_score is not None]
        if len(scores) > 1:
            sds.append(pstdev(scores))
        tiers = {v.tier for v in versions if v.tier}
        if len(tiers) > 1:
            flips.append(fid)
            stable = False
        if not stable:
            unstable.append(fid)

    return ConsistencyReport(
        n_findings=len(by_finding),
        n_runs=len(runs),
        factor_agreement={f: (mean(v) if v else 1.0) for f, v in agreement.items()},
        mean_score_sd=mean(sds) if sds else 0.0,
        tier_flip_rate=len(flips) / len(by_finding) if by_finding else 0.0,
        unstable=sorted(unstable),
    )


# --------------------------------------------------------------------------
# 3. Explanation audit
# --------------------------------------------------------------------------


@dataclass
class AuditReport:
    n: int
    unsupported: list[tuple[str, str]]
    missing_factors: list[tuple[str, str]]
    mean_confidence: float
    n_citations: int = 0
    n_bad_citations: int = 0
    n_factors: int = 0
    n_fact_citations: int = 0
    facts_only: list[tuple[str, str]] = field(default_factory=list)
    # Facts-only ratings with a value above none: a legal conclusion with no
    # legal source. Expected to be empty; anything here needs a human.
    facts_only_above_none: list[tuple[str, str]] = field(default_factory=list)

    @property
    def facts_only_rate(self) -> float:
        """Share of ratings whose citations are all asset or CVE facts, with
        no legal or control source. Supported, but not grounded in law. This
        must be read next to citation_rate: making facts citable lowers the
        unsupported rate by construction, and this is where that shows up.
        """
        return len(self.facts_only) / self.n_factors if self.n_factors else 0.0

    @property
    def citation_rate(self) -> float:
        """Share of individual citations pointing at unretrieved evidence.

        This is the headline validity figure: of everything the model cited,
        how much cannot be checked.
        """
        return self.n_bad_citations / self.n_citations if self.n_citations else 0.0

    @property
    def factor_rate(self) -> float:
        """Share of factor ratings carrying at least one bad citation."""
        return len(self.unsupported) / self.n_factors if self.n_factors else 0.0

    @property
    def finding_rate(self) -> float:
        """Share of findings with at least one bad citation on either factor."""
        if not self.n:
            return 0.0
        return len({fid for fid, _ in self.unsupported}) / self.n

    @property
    def unsupported_rate(self) -> float:
        """Deprecated. Divided factor-claims by findings, so it could exceed
        100% and was reported under a citation-level label. Use citation_rate.
        """
        return self.factor_rate


def audit(assessments: list[Assessment]) -> AuditReport:
    """Automated half of the explanation check: are the citations real?

    The other half, whether the cited passage actually supports the claim, is a
    manual read of a sample. This only catches citations to evidence that was
    never retrieved.
    """
    unsupported, missing, confidences, facts_only, above_none = [], [], [], [], []
    n_citations = n_bad = n_factors = n_fact = 0
    for a in assessments:
        retrieved = {e.evidence_id for e in a.evidence}
        source = {e.evidence_id: e.source for e in a.evidence}
        for factor in a.unsupported_claims():
            unsupported.append((a.finding.finding_id, factor))
        for fv in a.factors:
            n_factors += 1
            n_citations += len(fv.citations)
            n_bad += sum(1 for c in fv.citations if c not in retrieved)
            is_fact = [source.get(c) in FACT_SOURCES for c in fv.citations]
            n_fact += sum(is_fact)
            if all(is_fact):
                facts_only.append((a.finding.finding_id, fv.factor))
                if fv.value.ordinal > 0:
                    above_none.append((a.finding.finding_id, fv.factor))
        for factor in ("privacy_exposure", "regulatory_exposure"):
            fv = a.factor(factor)
            if fv is None:
                missing.append((a.finding.finding_id, factor))
            else:
                confidences.append(fv.confidence)
    return AuditReport(
        n=len(assessments),
        unsupported=unsupported,
        missing_factors=missing,
        mean_confidence=mean(confidences) if confidences else 0.0,
        n_citations=n_citations,
        n_bad_citations=n_bad,
        n_factors=n_factors,
        n_fact_citations=n_fact,
        facts_only=facts_only,
        facts_only_above_none=above_none,
    )


def privacy_without_personal_data(
    assessments: list[Assessment], assets: dict[str, Asset]
) -> tuple[list[tuple[str, str, str]], int]:
    """Privacy ratings above `none` on assets that hold no personal or
    sensitive_personal data. Returns ((finding, asset, value) list, number of
    findings on such assets).

    The citation audit cannot catch this: the rating cites real retrieved law
    and passes. It contradicts the asset record instead, so it is checked
    against the record. Takes the assets explicitly because a saved run does
    not store them, which is what lets this replay over old runs.
    """
    hits, n = [], 0
    for a in assessments:
        asset = assets.get(a.finding.asset_id)
        if asset is None or holds_personal_data(asset):
            continue
        n += 1
        fv = a.factor("privacy_exposure")
        if fv is not None and fv.value.ordinal > 0:
            hits.append((a.finding.finding_id, asset.asset_id, fv.value.value))
    return hits, n


# --------------------------------------------------------------------------
# 4. Weight sensitivity
# --------------------------------------------------------------------------

TIERS = ("critical", "high", "medium", "low")


def tier_counts(assessments: list[Assessment]) -> dict[str, int]:
    c = Counter(a.tier for a in assessments)
    return {t: c.get(t, 0) for t in TIERS}


def lowest_kev_position(system: list[str], assessments: list[Assessment]) -> tuple[int, int]:
    """(1-based rank of the lowest KEV finding, non-KEV findings ranked above
    it). The second number is the direct test of whether the factors can
    cross KEV status under a given weighting."""
    kev = {a.finding.finding_id for a in assessments if a.imported.in_kev}
    pos = {f: i + 1 for i, f in enumerate(system)}
    if not kev:
        return 0, 0
    lowest = max(pos[f] for f in kev)
    return lowest, sum(1 for f in system if f not in kev and pos[f] < lowest)


def weight_sweep(
    assessments: list[Assessment], cfg: RunConfig, shares: list[float], k: int = 5
) -> list[dict]:
    """Rescore one run's factor values across impact-block shares.

    The factor values are held fixed: the model never sees the weights, so a
    single model run scored many ways isolates the effect of the weights from
    run-to-run model variation. Input assessments are not mutated.
    """
    baseline = rank_by_epss_kev(assessments)
    n_override = sum(1 for a in assessments if hits_override(a))
    rows = []
    for share in shares:
        scfg = with_impact_share(cfg, share)
        scored = score_all([a.model_copy(deep=True) for a in assessments], scfg)
        system = rank_by_system(scored)
        rm = rank_movement(baseline, system, k=k)
        lowest, crossed = lowest_kev_position(system, scored)
        rows.append({
            "impact_share": round(share, 4),
            "weights": scfg.weights(),
            "kendall_tau": rm.kendall_tau,
            "top_k": k,
            "top_k_entered": rm.entered,
            "mean_abs_shift": rm.mean_abs_shift,
            "lowest_kev_rank": lowest,
            "non_kev_above_lowest_kev": crossed,
            "n_override": n_override,
            "tiers": tier_counts(scored),
            "system_rank": system,
        })
    return rows


# --------------------------------------------------------------------------
# 4. Agreement with the hand reference ranking (work item 7)
# --------------------------------------------------------------------------


@dataclass
class TauDifference:
    a: str
    b: str
    diff: float          # tau(a) - tau(b), both against the reference
    jackknife_se: float  # leave-one-finding-out

    @property
    def se_ratio(self) -> float | None:
        """How many jackknife SEs the difference is. None when the SE is 0,
        since a ratio there would read as infinitely certain. Deliberately
        not turned into a p-value: n is 20 and the SE is itself approximate."""
        return self.diff / self.jackknife_se if self.jackknife_se else None


@dataclass
class ReferenceAgreement:
    n: int
    tau: dict[str, float]
    tau_rater_ties: dict[str, float]
    top_k: dict[str, dict[int, int]]
    differences: list[TauDifference]              # plain tau, ties ignored
    differences_rater_ties: list[TauDifference]   # tau-b with the rater's ties


def tau_with_reference_ties(reference: list[str], ordering: list[str],
                            ties: dict[str, str]) -> float:
    """Kendall tau-b with the rater's tied groups as ties in the reference.

    The ordering under test has no ties. Pairs the rater called
    interchangeable count as neither concordant nor discordant.
    """
    pos = {f: i for i, f in enumerate(ordering)}
    n = len(reference)
    concordant = discordant = tied = 0
    for i in range(n):
        for j in range(i + 1, n):
            x, y = reference[i], reference[j]
            if ties.get(x) and ties.get(x) == ties.get(y):
                tied += 1
                continue
            if pos[x] < pos[y]:
                concordant += 1
            else:
                discordant += 1
    total = n * (n - 1) / 2
    if total == tied:
        raise ValueError("every pair is tied in the reference; tau-b is undefined")
    return (concordant - discordant) / ((total - tied) * total) ** 0.5


def _jackknife_se(values: list[float]) -> float:
    n = len(values)
    m = mean(values)
    return ((n - 1) / n * sum((v - m) ** 2 for v in values)) ** 0.5


def reference_agreement(reference: list[str], orderings: dict[str, list[str]],
                        ties: dict[str, str] | None = None,
                        ks: tuple[int, ...] = (5, 10)) -> ReferenceAgreement:
    """Agreement of each ordering with the hand reference, and the pairwise
    differences between orderings with leave-one-out jackknife SEs.

    Every ordering must rank exactly the reference's findings. kendall_tau
    silently uses the intersection of two lists, so a missing or extra finding
    would otherwise shrink the comparison without anyone noticing.

    The taus share one reference and one set of findings, so they are not
    independent. The null-independence SE of a single tau is not the SE of a
    difference between two of them; the jackknife over findings is.
    """
    if len(set(reference)) != len(reference):
        raise ValueError("reference ranks a finding twice")
    want = set(reference)
    for name, order in orderings.items():
        if len(order) != len(reference) or set(order) != want:
            raise ValueError(f"{name} does not rank exactly the reference findings")
    ties = ties or {}

    def plain(ref, order):
        return kendall_tau(ref, order)

    def tied(ref, order):
        return tau_with_reference_ties(ref, order, ties)

    def pairwise(metric):
        names = list(orderings)
        out = []
        for i, a in enumerate(names):
            for b in names[i + 1:]:
                loo = []
                for drop in reference:
                    ref = [f for f in reference if f != drop]
                    oa = [f for f in orderings[a] if f != drop]
                    ob = [f for f in orderings[b] if f != drop]
                    loo.append(metric(ref, oa) - metric(ref, ob))
                full = metric(reference, orderings[a]) - metric(reference, orderings[b])
                out.append(TauDifference(a, b, full, _jackknife_se(loo)))
        return out

    return ReferenceAgreement(
        n=len(reference),
        tau={k: plain(reference, o) for k, o in orderings.items()},
        tau_rater_ties={k: tied(reference, o) for k, o in orderings.items()},
        top_k={k: {n: len(set(reference[:n]) & set(o[:n])) for n in ks}
               for k, o in orderings.items()},
        differences=pairwise(plain),
        differences_rater_ties=pairwise(tied),
    )


REFERENCE_ORDERINGS = ("EPSS+KEV baseline", "criticality only", "system default", "system parity")


def reference_orderings(assessments: list[Assessment], cfg: RunConfig,
                        findings: list[str]) -> dict[str, list[str]]:
    """The four orderings compared against the reference, restricted to its
    findings. "criticality only" is impact share 0.00: EPSS and KEV times the
    data-derived criticality multiplier, with no LLM factor in the score."""
    keep = set(findings)

    def ranked(scfg: RunConfig) -> list[str]:
        scored = score_all([a.model_copy(deep=True) for a in assessments], scfg)
        return [f for f in rank_by_system(scored) if f in keep]

    return {
        "EPSS+KEV baseline": [f for f in rank_by_epss_kev(assessments) if f in keep],
        "criticality only": ranked(with_impact_share(cfg, 0.0)),
        "system default": ranked(with_weights(cfg, "default")),
        "system parity": ranked(with_weights(cfg, "parity")),
    }

"""Presentation figures from saved run JSON. No model calls, no network.

    uv sync --extra analysis
    uv run python scripts/make_figures.py      # defaults to pilot-v3

Writes figures/*.png and figures/FIGURES.md. Every number in FIGURES.md is
computed here from the same data the figure plots, so slide text can never
drift from the figures by hand-copying.

Deterministic: same JSON in, same PNGs out (Agg backend, fixed order, no
timestamps in metadata).
"""

from __future__ import annotations

import argparse
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import matplotlib  # noqa: E402

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.colors import to_rgb  # noqa: E402
from matplotlib.patches import Patch  # noqa: E402

from crisp.cli import load_reference, load_saved  # noqa: E402
from crisp.config import PROMPTS, RunConfig, with_weights  # noqa: E402
from crisp.corpus import load_corpus  # noqa: E402
from crisp.evaluation import (audit, consistency, privacy_without_personal_data,  # noqa: E402
                             rank_movement, reference_agreement, reference_orderings)
from crisp.models import FACT_SOURCES, Assessment, holds_personal_data  # noqa: E402
from crisp.retrieval import SOURCE_FRAMEWORK  # noqa: E402
from crisp.scoring import _norm, hits_override, rank_by_epss_kev, rank_by_system, score_all  # noqa: E402

# --------------------------------------------------------------------------
# Shared style. One colour per concept, reused in every figure. The four
# signal colours are the first four slots of a validated categorical order
# (adjacent CVD dE >= 11.8), in the same order they stack in figure 2.
# --------------------------------------------------------------------------

C = {
    "epss": "#257de0",
    "kev": "#f47230",
    "privacy": "#00b894",
    "regulatory": "#f2a600",
    "system": "#6a4ce2",
    "baseline": "#8c8c8c",
    "context": "#d4d4d4",
    "text": "#191919",
    "text2": "#666666",
    "grid": "#e6e6e6",
}
LEVELS = ["none", "limited", "significant", "severe"]

plt.rcParams.update({
    "figure.figsize": (10, 5.6),
    "figure.dpi": 100,
    "savefig.dpi": 300,
    "font.size": 13,
    "axes.labelsize": 14,
    "axes.titlesize": 13,
    "xtick.labelsize": 12,
    "ytick.labelsize": 12,
    "legend.fontsize": 12,
    "legend.frameon": False,
    "axes.edgecolor": "#bdbdbd",
    "axes.linewidth": 0.8,
    "axes.labelcolor": C["text"],
    "text.color": C["text"],
    "xtick.color": C["text2"],
    "ytick.color": C["text2"],
    "axes.spines.top": False,
    "axes.spines.right": False,
    "axes.grid": False,
    "grid.color": C["grid"],
    "grid.linewidth": 0.8,
    "figure.facecolor": "white",
    "axes.facecolor": "white",
    "svg.hashsalt": "crisp",
})


def save(fig, out: Path) -> None:
    fig.savefig(out, metadata={"Software": None}, bbox_inches="tight", pad_inches=0.15)
    plt.close(fig)
    print(f"wrote {out}")


def label(a: Assessment) -> str:
    return f"{a.finding.finding_id} {a.finding.asset_id}"


# --------------------------------------------------------------------------
# 1. Rank movement
# --------------------------------------------------------------------------


def fig_rank_movement(latest, out, n_highlight=8):
    base = rank_by_epss_kev(latest)
    sysr = rank_by_system(latest)
    pb = {f: i + 1 for i, f in enumerate(base)}
    ps = {f: i + 1 for i, f in enumerate(sysr)}
    by = {a.finding.finding_id: a for a in latest}
    shift = {f: pb[f] - ps[f] for f in pb}  # positive = moved up
    movers = sorted(shift, key=lambda f: (-abs(shift[f]), f))[:n_highlight]

    fig, ax = plt.subplots(figsize=(10, 5.6))
    for f in base:
        if f not in movers:
            ax.plot([0, 1], [pb[f], ps[f]], color=C["context"], lw=1.2, zorder=1)
    for f in movers:
        ax.plot([0, 1], [pb[f], ps[f]], color=C["system"], lw=2.2, zorder=3)
        ax.scatter([0, 1], [pb[f], ps[f]], s=28, color=C["system"], zorder=4,
                   edgecolors="white", linewidths=1.5)
    # Spread labels so neighbouring movers never overlap, with a leader line
    # back to the true position.
    gap = 2.2
    placed: list[tuple[str, float]] = []
    for f in sorted(movers, key=lambda f: ps[f]):
        y = ps[f] if not placed else max(ps[f], placed[-1][1] + gap)
        placed.append((f, y))
    for f, y in placed:
        sign = "+" if shift[f] > 0 else ""
        ax.plot([1.005, 1.04], [ps[f], y], color=C["text2"], lw=0.6, zorder=2)
        ax.text(1.05, y, f"{label(by[f])}  ({sign}{shift[f]})", va="center",
                fontsize=11, color=C["text"])
    n = len(base)
    ax.set_ylim(n + 2, 0)
    ax.set_xlim(-0.08, 1.5)
    ax.set_xticks([0, 1])
    ax.set_xticklabels(["EPSS + KEV baseline", "System"], fontsize=14, color=C["text"])
    ax.set_yticks([1, 10, 20, 30, 40, 50])
    ax.set_ylabel("Rank (1 = patch first)")
    ax.spines["bottom"].set_visible(False)
    ax.tick_params(axis="x", length=0)
    ax.legend(handles=[plt.Line2D([], [], color=C["system"], lw=2.2,
                                  label=f"{n_highlight} largest movers"),
                       plt.Line2D([], [], color=C["context"], lw=1.2, label="Other findings")],
              loc="lower left", bbox_to_anchor=(0.0, -0.02))
    save(fig, out)

    rm = rank_movement(base, sysr, k=5)
    return {
        "tau": rm.kendall_tau, "mean_shift": rm.mean_abs_shift, "entered": rm.entered,
        "movers": [(label(by[f]), pb[f], ps[f], shift[f]) for f in movers],
    }


# --------------------------------------------------------------------------
# 2. Score composition
# --------------------------------------------------------------------------


def contributions(a: Assessment, cfg: RunConfig) -> dict[str, float]:
    s = a.imported
    mult = (0.6 + 0.1 * s.asset_criticality) / 1.1
    p = _norm(getattr(a.factor("privacy_exposure"), "value", None))
    r = _norm(getattr(a.factor("regulatory_exposure"), "value", None))
    parts = {
        "epss": cfg.w_epss * (s.epss_score or 0.0) * mult,
        "kev": cfg.w_kev * (1.0 if s.in_kev else 0.0) * mult,
        "privacy": cfg.w_privacy * p * mult,
        "regulatory": cfg.w_regulatory * r * mult,
    }
    parts["override"] = max(0.0, (a.composite_score or 0.0) - sum(parts.values()))
    return parts


def fig_score_composition(latest, cfg, out, top=15):
    sysr = rank_by_system(latest)[:top]
    by = {a.finding.finding_id: a for a in latest}
    rows = [by[f] for f in sysr]
    fig, ax = plt.subplots(figsize=(10, 5.6))
    names = {"epss": "EPSS", "kev": "KEV", "privacy": "Privacy exposure",
             "regulatory": "Regulatory exposure", "override": "KEV privacy override floor"}
    for i, a in enumerate(rows):
        left = 0.0
        for key, val in contributions(a, cfg).items():
            if val <= 0:
                continue
            style = dict(color="white", hatch="///", edgecolor=C["baseline"]) if key == "override" \
                else dict(color=C[key], edgecolor="white")
            ax.barh(i, val, left=left, height=0.7, linewidth=1.5 if key != "override" else 0.8,
                    **style)
            left += val
        ax.text(left + 0.01, i, f"{a.composite_score:.2f}", va="center", fontsize=11,
                color=C["text2"])
    ax.set_yticks(range(len(rows)))
    ax.set_yticklabels([label(a) for a in rows], fontsize=11)
    ax.invert_yaxis()
    ax.set_xlim(0, 1.08)
    ax.set_xlabel("Composite score (weighted contribution of each signal)")
    ax.xaxis.grid(True)
    ax.set_axisbelow(True)
    handles = [Patch(facecolor=C[k], label=names[k]) for k in ("epss", "kev", "privacy", "regulatory")]
    handles.append(Patch(facecolor="white", edgecolor=C["baseline"], hatch="///", label=names["override"]))
    ax.legend(handles=handles, loc="lower right", fontsize=11)
    save(fig, out)

    comp = [(label(a), a.imported.in_kev, contributions(a, cfg)) for a in rows]
    kev_block = [c["epss"] + c["kev"] for _, k, c in comp if k]
    factor_block = [c["privacy"] + c["regulatory"] for _, _, c in comp]
    return {"rows": comp, "kev_block_min": min(kev_block, default=0),
            "kev_block_max": max(kev_block, default=0), "n_kev": len(kev_block),
            "factor_block_max": max(factor_block, default=0)}


# --------------------------------------------------------------------------
# 3. EPSS saturation
# --------------------------------------------------------------------------


def fig_epss(first, pilot, out):
    fig, axes = plt.subplots(1, 2, figsize=(10, 5.6), sharey=True,
                             gridspec_kw={"width_ratios": [1, 3.2], "wspace": 0.08})
    stats = {}
    for ax, (name, rows) in zip(axes, (("First sample", first), ("Pilot sample", pilot))):
        rows = sorted(rows, key=lambda a: (-(a.imported.epss_score or 0), a.finding.finding_id))
        for i, a in enumerate(rows):
            kev = a.imported.in_kev
            ax.scatter(i + 1, a.imported.epss_score or 0, s=46,
                       color=C["kev"] if kev else C["epss"], edgecolors="white",
                       linewidths=1.5, zorder=3)
        ax.set_xlabel(f"{name}\n({len(rows)} findings, sorted by EPSS)")
        ax.set_xticks([])
        ax.yaxis.grid(True)
        ax.set_axisbelow(True)
        kev_e = [a.imported.epss_score or 0 for a in rows if a.imported.in_kev]
        stats[name] = {"n": len(rows), "n_kev": len(kev_e),
                       "kev_min": min(kev_e, default=0), "kev_max": max(kev_e, default=0),
                       "n_above_09": sum(1 for a in rows if (a.imported.epss_score or 0) >= 0.9)}
    axes[0].set_ylabel("EPSS score")
    axes[0].set_ylim(-0.03, 1.05)
    axes[1].legend(handles=[
        plt.Line2D([], [], marker="o", ls="", color=C["kev"], markersize=8, label="In CISA KEV"),
        plt.Line2D([], [], marker="o", ls="", color=C["epss"], markersize=8, label="Not in KEV")],
        loc="upper right")
    save(fig, out)
    return stats


# --------------------------------------------------------------------------
# 4. Consistency
# --------------------------------------------------------------------------


def fig_consistency(runs, out):
    order = rank_by_system(runs[-1])
    fig, axes = plt.subplots(2, 1, figsize=(10, 5.6), sharex=True,
                             gridspec_kw={"hspace": 0.55})
    counts = {"privacy": Counter(), "regulatory": Counter()}
    for ax, factor in zip(axes, ("privacy", "regulatory")):
        name = f"{factor}_exposure"
        base = to_rgb(C[factor])
        ramp = [tuple(1 - (1 - c) * t for c in base) for t in (0.08, 0.38, 0.68, 1.0)]
        for j, run in enumerate(runs):
            by = {a.finding.finding_id: a for a in run}
            for i, fid in enumerate(order):
                fv = by[fid].factor(name)
                if fv:
                    counts[factor][fv.value.value] += 1
                color = ramp[fv.value.ordinal] if fv else "#ffffff"
                ax.add_patch(plt.Rectangle((i, j), 1, 1, facecolor=color,
                                           edgecolor="white", linewidth=1.0))
        # The figure is about the exception, so the exception is marked: every
        # column where this factor's value is not the same in all runs.
        for i, fid in enumerate(order):
            vals = {next(a for a in run if a.finding.finding_id == fid).factor(name).value.value
                    for run in runs}
            if len(vals) > 1:
                ax.add_patch(plt.Rectangle((i, 0), 1, len(runs), fill=False,
                                           edgecolor=C["text"], linewidth=1.8, zorder=5))
                ax.text(i + 0.5, -0.25, fid, ha="center", va="bottom", fontsize=10,
                        color=C["text"], clip_on=False)
        ax.set_xlim(0, len(order))
        ax.set_ylim(len(runs), 0)
        ax.set_yticks([j + 0.5 for j in range(len(runs))])
        ax.set_yticklabels([f"Run {j + 1}" for j in range(len(runs))], fontsize=11)
        ax.set_ylabel(factor.capitalize(), rotation=0, ha="right", va="center")
        ax.tick_params(axis="both", length=0)
        for s in ax.spines.values():
            s.set_visible(False)
        ax.legend(handles=[Patch(facecolor=ramp[k], label=LEVELS[k]) for k in range(4)]
                  + [Patch(facecolor="white", edgecolor=C["text"], linewidth=1.8,
                           label="differs across runs")],
                  loc="upper left", bbox_to_anchor=(1.0, 1.1), fontsize=11)
    axes[-1].set_xticks([])
    axes[-1].set_xlabel(f"Findings, in system rank order ({len(order)})")
    save(fig, out)
    full, tail = consistency(runs), consistency(runs[1:])
    return {"n": full.n_findings, "runs": len(runs),
            "identical": full.n_findings - len(full.unstable), "unstable": full.unstable,
            "identical_excl_run1": tail.n_findings - len(tail.unstable),
            "sd": full.mean_score_sd, "flips": full.tier_flip_rate,
            "counts": {k: dict(v) for k, v in counts.items()},
            "n_ratings": len(order) * len(runs)}


# --------------------------------------------------------------------------
# 5. Citation audit
# --------------------------------------------------------------------------

CITE_CATS = ["Asset record, made-up ID", "CVE ID", "Copied prompt example",
             "Real chunk, not retrieved", "Fabricated or malformed"]


def prompt_examples(version: str) -> set[str]:
    sources = "|".join(sorted(SOURCE_FRAMEWORK))
    out: set[str] = set()
    for path in PROMPTS.glob(f"*_{version}.md"):
        out.update(re.findall(rf"\b(?:{sources}):[^\s\"'`,\]\)]+", path.read_text(encoding="utf-8")))
    return out


def classify_bad(c: str, examples: set[str], real: set[str], assets: set[str]) -> str:
    """Order matters: a copied example is checked first because it may also
    resolve. The asset test looks at the identifier's prefix, not at whether
    the word "asset" appears anywhere: a fabricated CSF ID such as
    pr.ac-01-asset-management must not be counted as an asset citation."""
    if c in examples:
        return CITE_CATS[2]
    if c in real:
        return CITE_CATS[3]
    head = c.split(":")[0].strip()
    low = c.strip().lower()
    if head in assets or low.startswith("asset") or "affected asset" in low:
        return CITE_CATS[0]
    if re.fullmatch(r"(nvd:)?CVE-\d{4}-\d+", c.strip(), re.I):
        return CITE_CATS[1]
    return CITE_CATS[4]


def citation_breakdown(latest, version):
    real = {ch.evidence_id for ch in load_corpus()}
    examples = prompt_examples(version)
    assets = {a.finding.asset_id for a in latest}
    counts = Counter()
    n_legal = n_fact = 0
    for a in latest:
        ret = {e.evidence_id: e.source for e in a.evidence}
        for fv in a.factors:
            for c in fv.citations:
                if c in ret:
                    if ret[c] in FACT_SOURCES:
                        n_fact += 1
                    else:
                        n_legal += 1
                else:
                    counts[classify_bad(c, examples, real, assets)] += 1
    rep = audit(latest)
    return {"total": rep.n_citations, "legal": n_legal, "fact": n_fact,
            "bad": dict(counts), "n_bad": sum(counts.values()),
            "facts_only": len(rep.facts_only), "facts_only_above_none": len(rep.facts_only_above_none),
            "n_factors": rep.n_factors}


def fig_citations(groups, out):
    """groups: [(label, stats, colour)], oldest first. Grouped so a category
    that went to zero reads as a change, not as an empty bar."""
    fig, ax = plt.subplots(figsize=(10, 5.6))
    y = list(range(len(CITE_CATS)))
    h = 0.8 / len(groups)
    for g, (label, stats, color) in enumerate(groups):
        off = (g - (len(groups) - 1) / 2) * h
        vals = [stats["bad"].get(c, 0) for c in CITE_CATS]
        ax.barh([i + off for i in y], vals, height=h * 0.92, color=color,
                edgecolor="white", linewidth=1.5)
        for i, v in zip(y, vals):
            ax.text(v + 0.06, i + off, str(v), va="center", fontsize=11, color=C["text2"])
    ax.set_yticks(y)
    ax.set_yticklabels(CITE_CATS)
    ax.invert_yaxis()
    ax.set_xlabel("Unsupported citations (cited ID not in that query's evidence)")
    vmax = max(max(st["bad"].values(), default=0) for _, st, _ in groups)
    ax.set_xlim(0, vmax + 1.2)
    ax.xaxis.grid(True)
    ax.set_axisbelow(True)
    ax.xaxis.get_major_locator().set_params(integer=True)
    handles = []
    for label, st, color in groups:
        echo = st["bad"].get(CITE_CATS[2], 0)
        handles.append(Patch(facecolor=color, label=(
            f"{label}: {st['n_bad']} of {st['total']} unsupported, "
            f"{st['n_bad'] - echo} excluding copied examples")))
    ax.legend(handles=handles, loc="lower left", bbox_to_anchor=(0.0, 1.0))
    save(fig, out)


# --------------------------------------------------------------------------
# 6. Model comparison
# --------------------------------------------------------------------------


def model_stats(latest):
    rep = audit(latest)
    return {
        "n_factors_expected": 2 * len(latest),
        "ungrounded": len(rep.missing_factors),
        "schema": sum(1 for a in latest for f in a.flags if "schema_failure" in f),
        "citation_rate": rep.citation_rate,
        "bad": rep.n_bad_citations, "cites": rep.n_citations,
        "confidence": rep.mean_confidence,
    }


def fig_models(a_name, a, b_name, b, out):
    panels = [
        ("ungrounded", f"Ungrounded\n(of {a['n_factors_expected']})", None),
        ("schema", "Schema\nfailures", None),
        ("citation_rate", "Unsupported\ncitations", "pct"),
        ("confidence", "Mean\nconfidence", "dec"),
    ]
    fig, axes = plt.subplots(1, 4, figsize=(10, 5.6), gridspec_kw={"wspace": 0.55})
    for ax, (key, title, fmt) in zip(axes, panels):
        vals = [a[key], b[key]]
        ax.bar([0, 1], vals, width=0.62, color=[C["system"], C["baseline"]],
               edgecolor="white", linewidth=1.5)
        top = max(vals) or 1
        for x, v in zip((0, 1), vals):
            txt = f"{v:.0%}" if fmt == "pct" else f"{v:.2f}" if fmt == "dec" else f"{v}"
            ax.text(x, v + top * 0.03, txt, ha="center", fontsize=12, color=C["text"])
        ax.set_ylim(0, (1.0 if fmt else top) * 1.18)
        ax.set_xticks([0, 1])
        ax.set_xticklabels([a_name, b_name], fontsize=12)
        ax.set_yticks([])
        ax.spines["left"].set_visible(False)
        ax.set_xlabel(title, fontsize=13)
    fig.text(0.5, -0.06, "8-finding sample organization, one run per model, prompt v2. "
             "Not the 52-finding pilot.", ha="center", fontsize=12, color=C["text2"])
    save(fig, out)


# --------------------------------------------------------------------------
# 7. Weight sensitivity
# --------------------------------------------------------------------------


def fig_sweep(sweep, out):
    rows = sweep["rows"]
    x = [r["impact_share"] for r in rows]
    fig, axes = plt.subplots(2, 1, figsize=(10, 5.6), sharex=True, gridspec_kw={"hspace": 0.18})
    series = [
        ("kendall_tau", "Kendall tau\nvs baseline"),
        ("non_kev_above_lowest_kev", "Non-KEV findings\nabove lowest KEV"),
    ]
    for ax, (key, name) in zip(axes, series):
        y = [r[key] for r in rows]
        ax.plot(x, y, color=C["system"], lw=2, zorder=3)
        ax.scatter(x, y, s=26, color=C["system"], zorder=4, edgecolors="white", linewidths=1.2)
        ax.set_ylabel(name)
        ax.yaxis.grid(True)
        ax.set_axisbelow(True)
        for share, tag in ((0.35, "default 65/35"), (0.50, "parity 50/50")):
            ax.axvline(share, color=C["baseline"], lw=1, zorder=1)
            if ax is axes[0]:
                left = share < 0.4
                ax.text(share + (-0.008 if left else 0.008), 1.02, tag,
                        transform=ax.get_xaxis_transform(), fontsize=11,
                        color=C["text2"], va="bottom", ha="right" if left else "left")
    axes[0].set_ylim(0, 1)
    axes[1].set_xlabel("Weight on the two scored factors (privacy + regulatory)")
    axes[1].set_xlim(-0.02, 1.02)
    save(fig, out)


# --------------------------------------------------------------------------


# Fixed at the committed 20-finding reference. The eight findings inserted
# later were selected for maximum disagreement, so pooling them would bias
# tau; this figure is never to be redrawn for a larger set.
AGREEMENT_N = 20

AGREEMENT_ROWS = ["EPSS+KEV baseline", "criticality only", "system parity", "system default"]
AGREEMENT_LABELS = {"EPSS+KEV baseline": "baseline", "criticality only": "criticality only",
                    "system parity": "system parity", "system default": "system default"}
# (minuend, subtrahend, label), top to bottom.
AGREEMENT_DIFFS = [
    ("criticality only", "EPSS+KEV baseline", "criticality only\nminus baseline"),
    ("system default", "criticality only", "system\nminus criticality only"),
    ("system default", "EPSS+KEV baseline", "system\nminus baseline"),
]


def tied_difference(ra, minuend, subtrahend):
    for d in ra.differences_rater_ties:
        if (d.a, d.b) == (minuend, subtrahend):
            return d.diff, d.jackknife_se
        if (d.a, d.b) == (subtrahend, minuend):
            return -d.diff, d.jackknife_se
    raise KeyError((minuend, subtrahend))


def fig_agreement(ra, out):
    if ra.n != AGREEMENT_N:
        raise SystemExit(f"agreement figure is fixed at n={AGREEMENT_N}; got n={ra.n}")
    # Wider than the other figures (about 2.6:1) so it shares a 16:9 slide
    # with text. Fonts are a step up because the image is shown about 1600px
    # wide, which is smaller per inch than the 10-inch figures.
    fig, (axa, axb) = plt.subplots(1, 2, figsize=(13.4, 4.6),
                                   gridspec_kw={"width_ratios": [1, 1.25], "wspace": 0.42})
    big = {"fontsize": 14}

    def colour(name):
        return C["baseline"] if name == "EPSS+KEV baseline" else C["system"]

    # Panel A: tie-corrected tau per ordering. Rows are labelled directly, so
    # colour only separates the baseline from the three asset-aware orderings.
    ys = list(range(len(AGREEMENT_ROWS)))[::-1]
    for y, name in zip(ys, AGREEMENT_ROWS):
        v = ra.tau_rater_ties[name]
        axa.plot([0, v], [y, y], color=C["grid"], lw=1, zorder=1)
        axa.scatter([v], [y], s=110, facecolors="white", edgecolors=colour(name),
                    linewidths=2.2, zorder=3)
        axa.text(v + 0.04, y, f"{v:.2f}", va="center", color=C["text"], **big)
    axa.set_yticks(ys, [AGREEMENT_LABELS[n] for n in AGREEMENT_ROWS])
    axa.set_xlim(0, 1)
    axa.set_ylim(-0.6, len(ys) - 0.4)
    axa.set_xlabel("Kendall tau-b against the reference", fontsize=15)
    axa.xaxis.grid(True)
    axa.set_axisbelow(True)
    axa.tick_params(axis="y", length=0, labelsize=14)
    axa.tick_params(axis="x", labelsize=13)
    axa.text(-0.02, 1.04, "A", transform=axa.transAxes, fontsize=14, fontweight="bold",
             ha="right", va="bottom")

    # Panel B: differences with +-1 SE (thick) and +-2 SE (thin, capped).
    # The region below zero is shaded so a whisker crossing it reads at once.
    rows = [(lab, *tied_difference(ra, m, s)) for m, s, lab in AGREEMENT_DIFFS]
    lo = min(d - 2 * se for _, d, se in rows)
    hi = max(d + 2 * se for _, d, se in rows)
    pad = 0.06
    axb.axvspan(lo - pad, 0, color=C["grid"], zorder=0, lw=0)
    axb.axvline(0, color=C["text"], lw=1.6, zorder=2)
    yb = list(range(len(rows)))[::-1]
    for y, (lab, d, se) in zip(yb, rows):
        axb.errorbar(d, y, xerr=2 * se, fmt="none", ecolor=C["system"], elinewidth=1.3,
                     capsize=7, capthick=1.3, zorder=3)
        axb.errorbar(d, y, xerr=se, fmt="none", ecolor=C["system"], elinewidth=5,
                     capsize=0, zorder=4)
        axb.scatter([d], [y], s=110, facecolors="white", edgecolors=C["system"],
                    linewidths=2.2, zorder=5)
        # Labelled past the right cap so the zero line never crosses the text.
        axb.text(d + 2 * se + 0.04, y, f"{d:+.2f}\n{d / se:.2f} SE", ha="left", va="center",
                 color=C["text"], linespacing=1.1, **big)
    axb.set_yticks(yb, [r[0] for r in rows])
    axb.set_xlim(lo - pad, hi + 0.3)
    axb.set_ylim(-0.6, len(yb) - 0.3)
    axb.set_xlabel("Difference in tau-b", fontsize=15)
    axb.tick_params(axis="y", length=0, labelsize=14)
    axb.tick_params(axis="x", labelsize=13)
    axb.text(-0.02, 1.04, "B", transform=axb.transAxes, fontsize=14, fontweight="bold",
             ha="right", va="bottom")
    axb.legend(handles=[
        plt.Line2D([], [], color=C["system"], lw=5, label="±1 SE"),
        plt.Line2D([], [], color=C["system"], lw=1.3, marker="|", markersize=12,
                   label="±2 SE"),
    ], loc="lower right", bbox_to_anchor=(1.0, 1.0), ncol=2, handlelength=1.6,
        borderaxespad=0.2, fontsize=14)
    # No caption inside the figure: the slide carries it (n=20, single rater,
    # order only), as with every other figure's title.
    save(fig, out)
    return rows


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", default="outputs/pilot-v3.json")
    ap.add_argument("--sweep", default="outputs/pilot-v3-sweep.json")
    ap.add_argument("--before", default="outputs/pilot-v2.json",
                    help="earlier run for the grouped citation figure")
    ap.add_argument("--org", default="data/org/pilot_org.yaml")
    ap.add_argument("--first-sample", default="outputs/live-demo.json")
    ap.add_argument("--model-a", default="outputs/smoke-v2.json")
    ap.add_argument("--model-b", default="outputs/smoke-3b.json")
    ap.add_argument("--reference", default="data/reference/ranking.csv")
    ap.add_argument("--out", default="figures")
    args = ap.parse_args(argv)

    import json

    from crisp.cli import load_org

    out = ROOT / args.out
    out.mkdir(exist_ok=True)
    runs, cfg = load_saved(ROOT / args.run)
    latest = runs[-1]
    if latest[0].model.startswith("stub"):
        raise SystemExit("refusing to plot a stub run (invariant 8)")
    assets, _ = load_org(ROOT / args.org)
    first, _ = load_saved(ROOT / args.first_sample)
    ma, _ = load_saved(ROOT / args.model_a)
    mb, _ = load_saved(ROOT / args.model_b)
    sweep = json.loads((ROOT / args.sweep).read_text(encoding="utf-8"))
    if sweep["source"] != Path(args.run).name:
        raise SystemExit(f"sweep was computed from {sweep['source']}, not {args.run}")

    r1 = fig_rank_movement(latest, out / "rank_movement.png")
    r2 = fig_score_composition(latest, cfg, out / "score_composition.png")
    r3 = fig_epss(first[-1], latest, out / "epss_saturation.png")
    r4 = fig_consistency(runs, out / "consistency.png")
    before_runs, before_cfg = load_saved(ROOT / args.before)
    full_b, tail_b = consistency(before_runs), consistency(before_runs[1:])
    r4["before"] = {"name": Path(args.before).stem, "n": full_b.n_findings,
                    "identical": full_b.n_findings - len(full_b.unstable),
                    "identical_excl_run1": tail_b.n_findings - len(tail_b.unstable)}
    cb = citation_breakdown(before_runs[-1], before_cfg.prompt_version)
    ca = citation_breakdown(latest, cfg.prompt_version)
    fig_citations([(Path(args.before).stem, cb, C["baseline"]),
                   (Path(args.run).stem, ca, C["system"])], out / "citation_audit.png")
    sa, sb = model_stats(ma[-1]), model_stats(mb[-1])
    fig_models(ma[-1][0].model.rsplit(":", 1)[-1], sa, mb[-1][0].model.rsplit(":", 1)[-1], sb,
               out / "model_comparison.png")
    fig_sweep(sweep, out / "weight_sensitivity.png")

    parity = with_weights(cfg, "parity")
    par_rows = score_all([a.model_copy(deep=True) for a in latest], parity)
    par_rm = rank_movement(rank_by_epss_kev(latest), rank_by_system(par_rows), k=5)
    hits, n_np = privacy_without_personal_data(latest, assets)
    override = sorted(a.finding.finding_id for a in latest if hits_override(a))
    ref, ties = load_reference(ROOT / args.reference)
    ra = reference_agreement(ref, reference_orderings(latest, cfg, ref), ties)
    fig_agreement(ra, out / "reference_agreement.png")
    write_md(out / "FIGURES.md", args, cfg, r1, r2, r3, r4, cb, ca, sa, sb,
             ma[-1][0].model, mb[-1][0].model, sweep, par_rm, override, hits, n_np, assets,
             {a.finding.finding_id: a for a in latest}, ra, privacy_grounding(runs))
    return 0


def privacy_grounding(runs) -> dict[str, int]:
    """How many privacy ratings, across all runs, rest on the privacy corpus.
    Every privacy source in the corpus is PIPEDA or PIPEDA-derived, so this is
    how far a wrong in_scope_frameworks entry reaches."""
    n = legal = legal_ok = 0
    for r in runs:
        for a in r:
            fv = a.factor("privacy_exposure")
            if fv is None:
                continue
            n += 1
            cites = [c for c in fv.citations if not c.startswith(("asset:", "nvd:"))]
            ret = {e.evidence_id for e in a.evidence}
            legal += bool(cites)
            legal_ok += bool(cites) and all(c in ret for c in fv.citations)
    return {"n": n, "legal": legal, "legal_ok": legal_ok, "facts_only": n - legal}


# Judgement recorded per asset after reading the inventory, not computed.
# Kept beside the code that prints it so a reader sees which part is opinion.
INVENTORY_REVIEW = {
    "AD-001": (
        "the inventory is inconsistent. Directory services and authentication "
        "for all staff means staff names and employee identifiers, which are "
        "personal information, and IDP-001, which also authenticates staff, is "
        "classed personal with 52,000 records. The rating is defensible from the "
        "business function, so the inventory is the weaker party. The recorded "
        "rationales do not make that argument, though: they describe the internal "
        "and confidential classes themselves as personal information."),
    "VPN-001": (
        "the same argument applies less directly (staff accounts on a remote "
        "access gateway), and the rationales again call internal data sensitive "
        "rather than reasoning from the function. Left unresolved."),
}


# The worked example for the applicability limitation. Chosen by reading the
# inventory; the citations printed for it are computed from the run.
APPLICABILITY_EXAMPLE = "AD-001"


def agreement_sweep(latest, cfg, ref, shares):
    """Tau against the reference at each impact share. Separate from the
    weight sweep, which measures movement against the baseline."""
    from crisp.config import with_impact_share
    from crisp.evaluation import kendall_tau

    keep = set(ref)
    out = {}
    for s in shares:
        scored = score_all([a.model_copy(deep=True) for a in latest], with_impact_share(cfg, s))
        out[s] = kendall_tau(ref, [f for f in rank_by_system(scored) if f in keep])
    return out


def write_md(path, args, cfg, r1, r2, r3, r4, cb, ca, sa, sb, ma, mb, sweep, par_rm,
             override, hits, n_np, assets, by, ra, priv):
    rows = {r["impact_share"]: r for r in sweep["rows"]}
    shares = sorted(rows)
    ref_order, _ = load_reference(ROOT / args.reference)
    agr = agreement_sweep(list(by.values()), cfg, ref_order, shares)
    # The first share after which agreement stops rising.
    peak = next(s for s, t in zip(shares, shares[1:]) if agr[t] <= agr[s])
    tail = [agr[s] for s in shares if s >= peak]
    n_kev20 = sum(by[f].imported.in_kev for f in ref_order)
    n_sat20 = sum((by[f].imported.epss_score or 0) >= 0.99 for f in ref_order)
    tau_rows = "\n".join(
        f"| {k} | {ra.tau[k]:.3f} | {ra.tau_rater_ties[k]:.3f} | "
        f"{ra.top_k[k][5]}/5 | {ra.top_k[k][10]}/10 |" for k in ra.tau)
    def diff_table(diffs):
        return "\n".join(
            f"| {d.b} minus {d.a} | {-d.diff:+.3f} | {d.jackknife_se:.3f} | "
            f"{'n/a' if d.se_ratio is None else f'{-d.se_ratio:+.2f}'} |" for d in diffs)

    diff_rows = diff_table(ra.differences)
    diff_rows_tied = diff_table(ra.differences_rater_ties)
    inc = next(d for d in ra.differences_rater_ties
               if (d.a, d.b) == ("criticality only", "system default"))
    tb = ra.tau_rater_ties
    fig_rows = {lab.replace("\n", " "): (dv, se) for lab, dv, se in
                [(lab, *tied_difference(ra, m, s)) for m, s, lab in AGREEMENT_DIFFS]}
    fig_diffs = "\n".join(f"  - {lab}: {dv:+.3f}, SE {se:.3f}, {dv / se:.2f} SE; "
                          f"two-SE interval {dv - 2 * se:+.3f} to {dv + 2 * se:+.3f}"
                          for lab, (dv, se) in fig_rows.items())
    all_pos = all(dv > 0 for dv, _ in fig_rows.values())
    all_cross = all(dv - 2 * se < 0 for dv, se in fig_rows.values())
    ramp = ", ".join(f"{agr[s]:.3f} at {s:.2f}" for s in shares if s <= peak)
    d, p = rows[0.35], rows[0.5]
    flat = [s for s, r in rows.items() if r["non_kev_above_lowest_kev"] == d["non_kev_above_lowest_kev"]]
    pct = lambda n, t: f"{n}/{t} ({n / t:.1%})" if t else "0"  # noqa: E731
    personal = lambda fid: holds_personal_data(assets[by[fid].finding.asset_id])  # noqa: E731
    movers = "\n".join(
        f"  - {n}: baseline #{b} to system #{s} ({'+' if m > 0 else ''}{m})"
        f"{'' if personal(n.split()[0]) else ', asset holds no personal data'}"
        for n, b, s, m in r1["movers"])
    up = [n.split()[0] for n, _, _, m in r1["movers"] if m > 0]
    down = [n.split()[0] for n, _, _, m in r1["movers"] if m < 0]
    up_personal = sum(personal(f) for f in up)
    down_np = sum(not personal(f) for f in down)
    comp = "\n".join(
        f"  - {n}{' (KEV)' if k else ''}: EPSS {c['epss']:.3f}, KEV {c['kev']:.3f}, "
        f"privacy {c['privacy']:.3f}, regulatory {c['regulatory']:.3f}"
        + (f", override floor +{c['override']:.3f}" if c["override"] > 1e-9 else "")
        for n, k, c in r2["rows"])
    first, pilot = r3["First sample"], r3["Pilot sample"]
    hit_ids = {f for f, _, _ in hits}
    override_flagged = [f for f in override if f in hit_ids]
    echo = ca["bad"].get(CITE_CATS[2], 0)
    genuine = ca["n_bad"] - echo
    bad = "\n".join(f"  - {c}: {ca['bad'].get(c, 0)}" for c in CITE_CATS)
    hits_txt = ", ".join(f"{f} {a} {v}" for f, a, v in hits) or "none"
    by_asset: dict[str, list[str]] = {}
    for f, a, _ in hits:
        by_asset.setdefault(a, []).append(f)
    review = "\n".join(
        f"- {a} ({assets[a].name}; business function \"{assets[a].business_function}\"; "
        f"data classes {', '.join(d.value for d in assets[a].data_classes)}; "
        f"{', '.join(fs)}): {INVENTORY_REVIEW.get(a, 'no review recorded.')}"
        for a, fs in by_asset.items())
    cc = r4["counts"]
    ex = APPLICABILITY_EXAMPLE
    ex_lines, ex_all_ok = [], True
    for fid, a in by.items():
        if a.finding.asset_id != ex or a.factor("privacy_exposure") is None:
            continue
        fv = a.factor("privacy_exposure")
        ret = {e.evidence_id for e in a.evidence}
        legal = [c for c in fv.citations if not c.startswith(("asset:", "nvd:"))]
        ex_all_ok &= all(c in ret for c in fv.citations)
        ex_lines.append(f"  - {fid} privacy `{fv.value.value}`: "
                        + ", ".join(f"`{c}`" for c in legal))
    ex_cites = "\n".join(ex_lines)
    ex_status = ("every one resolves and was retrieved, so the audit passes them all"
                 if ex_all_ok else "not all of them were retrieved; see the audit")
    bad_b = "\n".join(f"  - {c}: {cb['bad'].get(c, 0)}" for c in CITE_CATS)

    text = f"""# Figures

Generated by `scripts/make_figures.py` from committed data: `{args.run}`
(model {cfg.model}, prompt {cfg.prompt_version}, criticality
`{cfg.criticality}`, weights `{cfg.weight_preset}`, {r4['runs']} runs), its sweep
`{args.sweep}`, and the feed snapshot `data/cache/snapshot_20261127/`. All
numbers below are computed by the script from the same data as the figure
unless marked as quoted. Ranks are from the last run, as in `crisp report`.

## A caveat on figures 1 and 2: model and inventory disagree

The asset-record check flags {len(hits)} of {n_np} privacy ratings on assets
classed without personal data as above `none`: {hits_txt}. These ratings cite
real retrieved law, so only the check against the asset record surfaces them.
Reading the inventory, the check surfaced a disagreement between model and
inventory that, for AD-001, the inventory loses:

{review}

{len(override_flagged)} of the {len(override)} findings that hit the KEV privacy override do
so on one of these ratings ({', '.join(override_flagged) or 'none'}). Neither the
run nor the inventory was changed afterwards, and the fixture
(`tests/fixtures/pilot-v3-sample.json`) keeps F-0004 and F-0031 as recorded:
the inconsistency is more useful documented than removed.

## The limitation nothing in the pipeline catches: the method cannot tell whether a statute applies

Citation failures fall into three categories. Only the first two are caught.

1. The cited ID does not resolve to any corpus chunk. The audit catches it.
2. The ID resolves, but was not in the evidence retrieved for that query.
   The audit catches it.
3. The ID resolves, was retrieved, and the text is real, but the statute does
   not apply to this organization or this data subject. Nothing in the
   pipeline catches it.

Category 3 has two distinct levels. Both rest on the rater's reading of the
statutes, which has not been legally reviewed. The finding is about the
method, that it cannot tell whether a statute applies; it is not a conclusion
about PIPEDA.

**(a) Framework level.** The pilot organization's `in_scope_frameworks`
includes PIPEDA. On the rater's reading of SOR/2005-399, PIPEDA is
inapplicable to an Ontario health information custodian for every finding in
this sample; the rubric reasons from PHIPA instead. Nothing validates that
field against jurisdiction or sector, so the entry propagated into every
privacy rating: all {priv['n']} in this run file ({r4['runs']} runs) were retrieved from a
privacy corpus that is entirely PIPEDA or PIPEDA-derived (the Act, the
SOR/2018-64 breach regulations, OPC guidance). {priv['legal']} of them cite that corpus,
and {'all' if priv['legal_ok'] == priv['legal'] else priv['legal_ok']} of those {priv['legal']} pass the audit; the other {priv['facts_only']} cite only the asset
record or CVE description.

Worked example of (a), {ex} (staff directory and authentication). Its privacy
ratings in the last run cite:

{ex_cites}

and {ex_status}. Under the reading above these citations fail at the
framework level, before any question of whose data it is.

**(b) Data-subject level.** Even with the framework set correct,
applicability can vary by data subject within one organization: one statute
can reach patient records and not staff records held by the same custodian.
`in_scope_frameworks` narrows retrieval per framework, so it cannot express
that, and this level stays uncatchable after (a) is fixed. There is no worked
example yet. {ex} belongs to (a); (b) needs a case where the framework is
correctly in scope and the data subject falls outside it.

Future work: for (a), validate `in_scope_frameworks` against the
organization's jurisdiction and sector, and add the operative statute to the
corpus; for (b), record data-subject categories on each asset and narrow
retrieval by framework and data subject together.

VPN-001 is left unresolved: whether its privacy ratings are defensible at
all is open.

## reference_agreement.png

A hand ranking, `data/reference/ranking.csv`, compared with four orderings of
the same findings from the last run of `{args.run}`. Panel A: tie-corrected
tau per ordering. Panel B: three differences with one- and two-SE bars and a
line at zero. No caption in the figure; the slide should carry: n={ra.n}, single
rater, order only.

**The slide uses the tie-corrected values (tau-b, with the rater's seven
tied groups as ties).** The plain taus reported earlier (0.189, 0.389, 0.537,
0.505) ignore those ties and are kept below for the record only.

- Tau-b: baseline {tb['EPSS+KEV baseline']:.3f}, criticality only {tb['criticality only']:.3f}, system parity
  {tb['system parity']:.3f}, system default {tb['system default']:.3f}.
- Panel B, each difference jackknifed directly:
{fig_diffs}
- {'Every difference is positive' if all_pos else 'Not every difference is positive'} and {'every two-SE interval crosses zero' if all_cross else 'not every two-SE interval crosses zero'}.
- Fixed at n={ra.n}. The eight findings added later by insertion were selected
  for maximum disagreement, so they are not pooled into tau; no 28-item tau
  is computed and this figure is not redrawn for a larger set.

- Ranked blind against `docs/reference-worksheet.md`, which carries no score,
  tier, rank, factor value, rationale, citation or flag. The rubric
  (`docs/reference-rubric.md`) was committed before the worksheet was
  generated.
- Single rater, who is also the system's author and had seen the pilot-v3
  figures before ranking. No second rater, no agreement statistic between
  raters.
- {ra.n} findings: the union of the system's and the EPSS + KEV baseline's top
  20 under the default weights. The two top 20s were the same set, so only
  the order within it is tested, not which findings each method selects.
- {n_kev20} of the {ra.n} are in KEV and {n_sat20} have EPSS >= 0.99, so the baseline's order
  inside this set is mostly small EPSS differences.
- The rubric reasons from PHIPA; the system's corpus contains PIPEDA.

| Ordering | Kendall tau | tau-b, rater's ties | Top 5 | Top 10 |
|---|---|---|---|---|
{tau_rows}

"Criticality only" is impact share 0.00: EPSS and KEV times the data-derived
criticality multiplier, with no LLM factor in the score.

Pairwise differences, each with its own leave-one-finding-out jackknife SE
(drop one finding, recompute both taus on the rest, repeat for every
finding). A direct difference is jackknifed directly: it cannot be built
from the intermediate steps, which are dependent. The last column is the
difference in SEs; no p-values are computed.

Tie-corrected (tau-b, the slide values):

| Difference | tau-b | Jackknife SE | Difference / SE |
|---|---|---|---|
{diff_rows_tied}

Plain tau, ties ignored (record only):

| Difference | tau | Jackknife SE | Difference / SE |
|---|---|---|---|
{diff_rows}

- The increment the LLM factors add over criticality alone, at the default
  weights, is {-inc.diff:+.3f} in tau-b (jackknife SE {inc.jackknife_se:.3f}). The null-independence SE
  of a single tau at n=20 is not the SE of a difference between two
  dependent taus and must not be used to judge it.
- Agreement across impact shares (plain tau against the reference, not rank
  movement against the baseline): {ramp}; from {peak:.2f} to 1.00 it sits
  between {min(tail):.3f} and {max(tail):.3f}. The impact term behaves as a switch rather than a
  dial. This is a separate measurement from the weight sweep in
  weight_sensitivity.png, which measured rank movement against the baseline,
  and it is not presented as confirming that one.
- The rubric reasoned from PHIPA and the system from PIPEDA, and they still
  agreed at tau-b {tb['system default']:.3f} (plain tau {ra.tau['system default']:.3f}). Together with regulatory exposure
  never reaching `severe` in {r4['n_ratings']} ratings, this suggests the scored factors do
  coarse work and the ordering is robust to the statute being wrong.

Supports: an ordering that uses asset information agrees more with a blind
hand ranking than EPSS + KEV does (tau-b {tb['EPSS+KEV baseline']:.3f} to {tb['system default']:.3f}); most of that
comes from the data-derived criticality ({tb['criticality only']:.3f}), and the LLM factors add
{-inc.diff:+.3f} on top.{' Every difference in panel B is positive and every two-SE interval crosses zero, so none is established at n=' + str(ra.n) + '.' if all_pos and all_cross else ''}

## rank_movement.png

Slope chart: each finding's rank under the EPSS + KEV baseline (left) and
under the system (right). The {len(r1['movers'])} largest movers are highlighted.

- Kendall tau {r1['tau']:.3f}; mean shift {r1['mean_shift']:.1f} places; top 5
  entered by {len(r1['entered'])}: {', '.join(r1['entered'])}.
- Largest movers:
{movers}

Supports: adding the two factors reorders the list substantially (tau
{r1['tau']:.2f}). Of the {len(up)} largest risers, {up_personal} sit on assets
holding personal data; of the {len(down)} largest fallers, {down_np} sit on
assets holding none.

## score_composition.png

Stacked weighted contributions for the top {len(r2['rows'])} findings under the
default weights. The hatched segment is the KEV privacy override floor (score
raised to 0.75), which is not a weighted contribution.

- Across the {r2['n_kev']} KEV findings shown, EPSS + KEV contribute
  {r2['kev_block_min']:.3f} to {r2['kev_block_max']:.3f}.
{comp}

- The largest privacy + regulatory contribution among them is
  {r2['factor_block_max']:.3f}.

Supports: under 65/35 the smallest exploitation block on a KEV finding
({r2['kev_block_min']:.2f}) is larger than the most the two factors contribute
({r2['factor_block_max']:.2f}), so KEV status, not the factors, decides who
is at the top.

## epss_saturation.png

EPSS per finding, KEV and non-KEV distinguished. Left: the first sample
(`{args.first_sample}`). Right: the pilot sample.

- First sample: {first['n_kev']} of {first['n']} in KEV, KEV EPSS
  {first['kev_min']:.3f} to {first['kev_max']:.3f}; {first['n_above_09']} findings at
  EPSS >= 0.9.
- Pilot: {pilot['n_kev']} of {pilot['n']} in KEV, KEV EPSS {pilot['kev_min']:.3f} to
  {pilot['kev_max']:.3f}; {pilot['n_above_09']} at EPSS >= 0.9.

Supports: EPSS saturates near 1.0 for KEV findings, so an EPSS + KEV sort
cannot order them; the pilot sample adds low and mid EPSS findings so the
baseline discriminates.

## consistency.png

Factor value per finding (columns, system rank order) and run (rows).

- This run: {r4['identical']} of {r4['n']} findings identical across all
  {r4['runs']} runs; {r4['identical_excl_run1']} of {r4['n']} across runs 2 to
  {r4['runs']}. Unstable: {', '.join(r4['unstable']) or 'none'}, each differing in
  run 1 only. Mean score sd {r4['sd']:.4f}; tier flips {r4['flips']:.0%}.
- {r4['before']['name']} (`{args.before}`, committed): {r4['before']['identical']}/{r4['before']['n']}
  including run 1, {r4['before']['identical_excl_run1']}/{r4['before']['n']} across runs 2 to 5.
  Quoted from CLAUDE.md (run file not committed): pilot-v4 51/52 and 52/52.
- Outlined columns are the findings whose value differs across runs.
- Regulatory exposure never reaches `severe` in any run
  ({cc['regulatory'].get('severe', 0)} of {r4['n_ratings']} ratings; significant
  {cc['regulatory'].get('significant', 0)}, limited {cc['regulatory'].get('limited', 0)},
  none {cc['regulatory'].get('none', 0)}). Privacy reaches it
  {cc['privacy'].get('severe', 0)} times. The top regulatory level is unused, so
  that scale has three working levels in this sample.
- Inputs to run 1 were identical to runs 2 to 5 in all three pilots. A
  discarded warm-up call before run 1 (pilot-v4) did not remove the effect.
  The cause is unexplained.

Supports: report two numbers. Across runs 2 to 5 the ratings were identical
for every finding in all three pilots; including run 1, {r4['identical']} to 51
of 52, for a reason not yet identified.

## citation_audit.png

Unsupported citations by cause, `{args.before}` (prompt v2, facts not
citable) beside `{args.run}`. A citation is unsupported when its ID is not in
the evidence given for that query. Classified automatically, in this order:
an ID that appears in that run's prompt as an example, then a real chunk not
retrieved, then an asset-shaped ID, then a CVE-shaped ID, else fabricated or
malformed.

- {Path(args.before).stem}: {pct(cb['n_bad'], cb['total'])} unsupported.
{bad_b}
- {Path(args.run).stem}: {pct(ca['n_bad'], ca['total'])} unsupported.
{bad}
- The asset-record and CVE categories go from {cb['bad'].get(CITE_CATS[0], 0)} and
  {cb['bad'].get(CITE_CATS[1], 0)} to {ca['bad'].get(CITE_CATS[0], 0)} and
  {ca['bad'].get(CITE_CATS[1], 0)}. That part is mechanical: those citations now
  have real identifiers (`asset:<id>`, `nvd:<cve>`). No other change between
  the two bars is attributable to the code: the runs also differ in EPSS feed
  (31 of 52 scores) and in 19 factor values.
- In {Path(args.run).stem}, {echo} of the {ca['n_bad']} are the prompt's own example
  IDs copied back. Model errors excluding those: {pct(genuine, ca['total'])}.
- Supported in {Path(args.run).stem}: {ca['legal']} citations to legal or control
  text, {ca['fact']} to facts (asset record, CVE description).
- Facts-only ratings (supported, no legal source): {pct(ca['facts_only'], ca['n_factors'])};
  above `none`: {ca['facts_only_above_none']}{' (so all are `none`)' if ca['facts_only'] and not ca['facts_only_above_none'] else ''}.

Supports: in {Path(args.run).stem}, {genuine} of {ca['total']} citations
({genuine / ca['total']:.1%}) are model errors; {echo} more trace to the prompt's
own examples. Read beside the facts-only rate, since making facts citable
lowers the unsupported rate by construction.

## model_comparison.png

`{args.model_a}` ({ma}) against `{args.model_b}` ({mb}). Sample: the
8-finding sample organization, one run per model, prompt v2. The figure says
so. Its 8b citation rate ({sa['citation_rate']:.1%}) is not comparable with the
pilot's 2.3%: different findings, a single run, and the 2.3% excludes traced
prompt echo.

- Ungrounded factors: {sa['ungrounded']} vs {sb['ungrounded']} of {sa['n_factors_expected']}.
- Schema failures: {sa['schema']} vs {sb['schema']}.
- Unsupported citation rate: {pct(sa['bad'], sa['cites'])} vs {pct(sb['bad'], sb['cites'])}.
  An earlier figure of 50% for 3b was bad ratings over findings (4 of 8),
  the same metric error as the 6%-as-19% bug.
- Mean confidence: {sa['confidence']:.2f} vs {sb['confidence']:.2f}.

Supports: the 3b model fails too often to ground a rating; the 8b model is
the smallest that works.

## weight_sensitivity.png

The pilot run rescored at every weight on the two scored factors from 0.00 to
1.00 in steps of 0.05, inside-block ratios fixed. Factor values are identical
at every point: one model run, scored many ways.

- Default (0.35): tau {d['kendall_tau']:.3f}, {d['non_kev_above_lowest_kev']} non-KEV
  findings above the lowest KEV finding.
- Parity (0.50): tau {p['kendall_tau']:.3f}, {p['non_kev_above_lowest_kev']} non-KEV
  findings above the lowest KEV finding. Top 5 entered at parity:
  {len(par_rm.entered)}.
- The crossing count stays at {d['non_kev_above_lowest_kev']} for shares
  {min(flat):.2f} to {max(flat):.2f}, then rises to {rows[1.0]['non_kev_above_lowest_kev']}
  at 1.00. Tau falls from {rows[0.0]['kendall_tau']:.3f} at 0.00 to
  {rows[1.0]['kendall_tau']:.3f} at 1.00.
- {len(override)} findings hit the KEV privacy override and stay critical at every
  share, which damps the measured effect.

Supports: whether the factors can outrank exploitation status depends on the
weights, and the dependence is a step rather than a slope. This is reported as
a finding, not tuned away.

## Inputs and their limits

- pilot-v2 and pilot-v3 used different EPSS data: the cache expires after 24
  hours, and 31 of 52 EPSS scores changed between them. No pilot-v2 to
  pilot-v3 difference is presented as caused by the code changes. Within
  pilot-v3 the feed is fixed and snapshotted.
- The first-sample and model-comparison runs are single runs on the 8-finding
  sample organization.
"""
    path.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {path}")


if __name__ == "__main__":
    raise SystemExit(main())

"""Command line entry point.

    crisp fetch [--freeze]   refresh KEV and EPSS into the cache
    crisp corpus-report      chunk counts per regulatory source
    crisp demo [--runs N]    offline end-to-end run on the sample organization
    crisp run --org FILE     the real pipeline, needs a model and a corpus
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import sys
import time
from pathlib import Path
from collections import Counter
from typing import Any

import yaml

from .config import ORG, OUTPUTS, WEIGHT_PRESETS, RunConfig, with_weights
from .corpus import coverage_report, load_corpus
from .evaluation import (audit, baseline_health, consistency, lowest_kev_position,
                         privacy_without_personal_data, rank_movement, tier_counts,
                         weight_sweep)
from .factors import extract_factor, get_provider
from .models import Asset, Assessment, Finding, ImportedSignals
from .retrieval import KeywordIndex
from .scoring import (chaining_baseline, derive_criticality, hits_override, rank_by_epss_kev,
                      rank_by_system, score_all)

# Config fields added after pilot-v2. A saved run that predates a field was
# produced with the old behaviour, so replay must assume that rather than the
# current default, or the report would describe the run wrongly.
LEGACY_CONFIG = {"cite_facts": False, "criticality": "network_exposure",
                 "weight_preset": "default"}


def nvd_key_status() -> str:
    """Whether the NVD key was picked up, and what it costs if not.

    Worth printing rather than leaving to inference: without a key the fetch
    path sleeps 6.5s per uncached CVE, and a .env that failed to load looks
    exactly like a slow network.
    """
    import os  # noqa: PLC0415

    key = os.getenv("NVD_API_KEY", "").strip()
    if key:
        return f"NVD_API_KEY loaded (...{key[-4:]}), 0.6s between requests"
    return "NVD_API_KEY not set, 6.5s between requests. See .env.example"


def load_org(path: Path) -> tuple[dict[str, Asset], list[Finding]]:
    raw = yaml.safe_load(path.read_text())
    assets = {a["asset_id"]: Asset(**a) for a in raw["assets"]}
    findings = [Finding(**f) for f in raw.get("findings", [])]
    return assets, findings


def org_scope(path: Path) -> list[str]:
    """The frameworks this organization is subject to, from the org file.

    Retrieval is narrowed to these, so a loaded corpus source cannot ground a
    rating for an organization the instrument does not apply to.
    """
    raw = yaml.safe_load(path.read_text())
    return [str(f) for f in raw.get("in_scope_frameworks", [])]


def imported_for(
    finding: Finding, asset: Asset, offline: bool, cfg: RunConfig
) -> tuple[ImportedSignals, list[str]]:
    """Build the imported signal block. Returns (signals, flags).

    Offline mode uses placeholder values so the pipeline is runnable without
    network access. Never report results from offline mode.
    """
    criticality, flags = derive_criticality(asset, cfg.criticality)
    signals = _signals(finding, offline, criticality)
    return signals, flags


def _signals(finding: Finding, offline: bool, criticality: int) -> ImportedSignals:
    if offline:
        stub = {
            "CVE-2021-44228": (10.0, 0.94, True),
            "CVE-2023-4863": (8.8, 0.71, True),
            "CVE-2014-0160": (7.5, 0.88, True),
            "CVE-2017-5638": (10.0, 0.97, True),
            "CVE-2019-0708": (9.8, 0.92, True),
            "CVE-2020-1472": (10.0, 0.96, True),
            "CVE-2023-44487": (7.5, 0.08, False),
            "CVE-2022-40674": (8.1, 0.004, False),
        }
        cvss, epss, kev = stub.get(finding.cve_id, (5.0, 0.01, False))
        return ImportedSignals(
            cvss_base_score=cvss, epss_score=epss, in_kev=kev, asset_criticality=criticality
        )

    from .sources import load_cve, load_epss, load_kev, parse_cvss

    record = load_cve(finding.cve_id)
    score, vector = parse_cvss(record)
    epss = load_epss([finding.cve_id]).get(finding.cve_id, {})
    kev = load_kev()
    return ImportedSignals(
        cvss_base_score=score,
        cvss_vector=vector,
        epss_score=epss.get("score"),
        epss_percentile=epss.get("percentile"),
        in_kev=finding.cve_id in kev,
        kev_date_added=kev.get(finding.cve_id),
        asset_criticality=criticality,
    )


def describe(finding: Finding, offline: bool) -> str:
    if offline:
        return f"{finding.product} {finding.version or ''} remote code execution or data exposure".strip()
    from .sources import description, load_cve

    return description(load_cve(finding.cve_id)) or finding.product


def one_run(org_path: Path, cfg: RunConfig, offline: bool, run_id: str) -> list[Assessment]:
    assets, findings = load_org(org_path)
    in_scope = org_scope(org_path)
    chunks = load_corpus()
    if not chunks:
        print(
            "[crisp] no corpus chunks found. See data/corpus/README.md", file=sys.stderr)
    index = KeywordIndex(chunks)
    provider = get_provider("stub" if offline else cfg.model)

    # A real run is slow and silent: NVD sleeps 6.5s per uncached CVE without an
    # API key, and each finding costs two model calls. Progress goes to stderr so
    # it never contaminates stdout, and is skipped offline where the run is
    # instant and the demo transcript should stay clean.
    show = not offline
    n = len(findings)
    if show:
        print(f"[crisp] {run_id}: {n} findings, model={provider.name}, "
              f"prompt={cfg.prompt_version}, scope={','.join(in_scope) or 'unrestricted'}",
              file=sys.stderr, flush=True)

    results: list[Assessment] = []
    for i, finding in enumerate(findings, 1):
        started = time.monotonic()
        asset = assets[finding.asset_id]
        if show:
            print(f"[crisp]   {i}/{n} {finding.finding_id} {finding.cve_id} "
                  f"{finding.asset_id} ...", end="", file=sys.stderr, flush=True)
        desc = describe(finding, offline)
        imported, crit_flags = imported_for(finding, asset, offline, cfg)
        assessment = Assessment(
            finding=finding,
            imported=imported,
            model=provider.name,
            prompt_version=cfg.prompt_version,
            run_id=run_id,
            flags=crit_flags,
        )
        for factor in ("privacy_exposure", "regulatory_exposure"):
            value, evidence, flags = extract_factor(
                factor, finding, asset, desc, index, cfg, provider=provider,
                in_scope=in_scope,
            )
            if value:
                assessment.factors.append(value)
            assessment.evidence.extend(
                e for e in evidence if e.evidence_id not in {x.evidence_id for x in assessment.evidence}
            )
            assessment.flags.extend(flags)
        results.append(assessment)
        if show:
            got = {f.factor: f.value.value for f in assessment.factors}
            summary = " ".join(
                f"{k.split('_')[0]}={got.get(k, 'UNGROUNDED')}"
                for k in ("privacy_exposure", "regulatory_exposure")
            )
            print(f" {summary}  {time.monotonic() - started:.1f}s",
                  file=sys.stderr, flush=True)

    return score_all(results, cfg)


def print_report(runs: list[list[Assessment]], cfg: RunConfig, offline: bool,
                 assets: dict[str, Asset] | None = None) -> None:
    """The console report. Shared by `demo` and `run` so a real run is never
    less informative than the offline stub."""
    latest = runs[-1]
    baseline = rank_by_epss_kev(latest)
    system = rank_by_system(latest)

    print("\n=== Ranked worklist (system) ===")
    by_id = {a.finding.finding_id: a for a in latest}
    for i, fid in enumerate(system, 1):
        a = by_id[fid]
        p = a.factor("privacy_exposure")
        r = a.factor("regulatory_exposure")
        print(
            f"{i:2}. {fid}  {a.finding.cve_id:<16} {a.finding.asset_id:<8} "
            f"score {a.composite_score:.3f}  {a.tier:<8} "
            f"privacy={p.value.value if p else '-':<12} reg={r.value.value if r else '-'}"
        )

    print("\n=== Rank movement vs EPSS + KEV baseline ===")
    health = baseline_health(latest)
    print(rank_movement(baseline, system, k=min(5, len(system))).summary())
    if health.degenerate:
        print(f"  WARNING: {health.reason}")
        print("  Do not report the figures above as evidence of improvement.")
    else:
        print(f"  ({health.summary()})")
    lowest, crossed = lowest_kev_position(system, latest)
    n_override = sum(1 for a in latest if hits_override(a))
    print(f"  lowest KEV finding at #{lowest}; non-KEV findings above it: {crossed}")
    print(f"  KEV privacy override (critical under any weights): {n_override} findings")
    tiers = tier_counts(latest)
    print("  tiers: " + ", ".join(f"{t} {n}" for t, n in tiers.items()))

    print("\n=== Chaining decision tree baseline (arXiv:2506.01220) ===")
    for d in chaining_baseline(latest)[:5]:
        print(f"  {d.finding_id}  {d.category:<9} {d.action:<28} {d.rationale}")

    if len(runs) > 1:
        print("\n=== Consistency ===")
        print(consistency(runs).summary())
        if len(runs) > 2:
            # Both pilots before the warm-up call disagreed only in run 1, with
            # identical inputs. Reporting both numbers keeps that visible
            # instead of quietly dropping the first run.
            print("  excluding run 1: " + consistency(runs[1:]).summary())

    print("\n=== Explanation audit ===")
    rep = audit(latest)
    print(f"  citations not retrieved: {rep.n_bad_citations}/{rep.n_citations} "
          f"({rep.citation_rate:.0%})")
    print(f"  ratings affected:        {len(rep.unsupported)}/{rep.n_factors} "
          f"({rep.factor_rate:.0%})   findings affected: {rep.finding_rate:.0%}")
    print(f"  facts-only ratings:      {len(rep.facts_only)}/{rep.n_factors} "
          f"({rep.facts_only_rate:.0%})   citations to facts: "
          f"{rep.n_fact_citations}/{rep.n_citations}")
    print(f"  facts-only above none:   {len(rep.facts_only_above_none)}"
          + (f"   NEEDS REVIEW: {rep.facts_only_above_none}" if rep.facts_only_above_none else ""))
    print(f"  mean confidence:         {rep.mean_confidence:.2f}")
    if assets is None:
        # Said out loud: an absent check must not read as a passed one.
        print("  privacy above none, no personal data: not checked (pass --org)")
    else:
        hits, n = privacy_without_personal_data(latest, assets)
        print(f"  privacy above none, no personal data: {len(hits)}/{n}"
              + (f"   NEEDS REVIEW: {[f'{f} {a} {v}' for f, a, v in hits]}" if hits else ""))
    if rep.missing_factors:
        missing = Counter(f for _, f in rep.missing_factors)
        for factor, n in sorted(missing.items()):
            print(f"  ungrounded: {factor} missing on {n} of {rep.n} findings")

    # Flags are the interesting half of a real run and are always empty offline.
    flags = Counter(f.split(":", 2)[1] if ":" in f else f
                    for a in latest for f in a.flags)
    print("\n=== Flags ===")
    if flags:
        for name, n in sorted(flags.items(), key=lambda kv: -kv[1]):
            print(f"  {name}: {n}")
    else:
        print("  none")

    w = cfg.weights()
    print(
        f"\nmodel={latest[0].model}  prompt={cfg.prompt_version}  runs={len(runs)}  "
        f"criticality={cfg.criticality}  cite_facts={cfg.cite_facts}")
    print(f"weights={cfg.weight_preset}  " + " ".join(f"{k[2:]}={v:.3f}" for k, v in w.items()))
    if offline:
        print("Offline demo: imported signals and factor values are placeholders. Not results.")


def cmd_demo(args: argparse.Namespace) -> int:
    cfg = RunConfig(repeats=args.runs)
    org_path = Path(args.org)
    runs = [one_run(org_path, cfg, offline=True,
                    run_id=f"demo-{i}") for i in range(args.runs)]
    print_report(runs, cfg, offline=True, assets=load_org(org_path)[0])
    out = OUTPUTS / "demo_results.json"
    out.write_text(json.dumps(
        [json.loads(a.model_dump_json()) for a in runs[-1]], indent=1))
    print(f"Wrote {out}")
    return 0


def cmd_fetch(args: argparse.Namespace) -> int:
    from .sources import freeze_snapshot, load_epss, load_kev

    print(f"[crisp] {nvd_key_status()}", file=sys.stderr)
    assets, findings = load_org(Path(args.org))
    kev = load_kev(refresh=True)
    print(f"KEV entries: {len(kev)}")
    cves = sorted({f.cve_id for f in findings})
    epss = load_epss(cves, refresh=True)
    print(
        f"EPSS scores fetched: {sum(1 for v in epss.values() if v)}/{len(cves)}")
    if args.freeze:
        print(f"Snapshot written to {freeze_snapshot()}")
    return 0


def cmd_corpus_report(args: argparse.Namespace) -> int:
    chunks = load_corpus()
    counts = coverage_report(chunks)
    print(f"{len(chunks)} chunks total\n")
    for source, n in counts.items():
        mark = "ok " if n else "EMPTY"
        print(f"  [{mark}] {source:<14} {n:>4}")
    if any(n == 0 for n in counts.values()):
        print("\nEmpty sources cannot ground a factor. See data/corpus/README.md")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    """Re-print the full report from a saved run, with no model and no network.

    Evaluation code changes more often than experiments do. Without this, every
    fix to a metric means re-running the model, which costs time and produces
    different data, so a metric fix and a data change land together and neither
    can be verified against the other. Reading the saved JSON keeps the
    experiment fixed while the analysis moves.
    """
    loaded = load_saved(Path(args.path))
    if loaded is None:
        return 1
    runs, cfg = loaded
    model = runs[-1][0].model if runs[-1] else "unknown"
    print(f"[crisp] {Path(args.path).name}: {len(runs)} run(s) x "
          f"{len(runs[-1])} findings, model={model}, prompt={cfg.prompt_version}",
          file=sys.stderr)

    # Rescoring under the recorded config must reproduce the saved scores. If
    # it does not, scoring.py has changed since the run, and a replay would
    # quietly report numbers the run never produced.
    drift = replay_drift(runs, cfg)
    if drift:
        print(f"[crisp] WARNING: rescoring under the recorded config changes {drift} "
              "scores. scoring.py has changed since this run.", file=sys.stderr)

    if args.weights and args.weights != cfg.weight_preset:
        recorded = cfg.weight_preset
        cfg = with_weights(cfg, args.weights)
        for r in runs:
            score_all(r, cfg)
        print(f"[crisp] RESCORED under weights '{args.weights}' (run recorded "
              f"'{recorded}'). Factor values unchanged.", file=sys.stderr)
    assets = load_org(Path(args.org))[0] if args.org else None
    print_report(runs, cfg, offline=model.startswith("stub"), assets=assets)
    return 0


def load_saved(path: Path) -> tuple[list[list[Assessment]], RunConfig] | None:
    blob = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(blob, list):          # demo_results.json: one bare run
        raw_runs, saved_cfg = [blob], {}
    else:
        raw_runs, saved_cfg = blob.get("runs", []), blob.get("config", {})
    if not raw_runs:
        print(f"[crisp] no runs found in {path}", file=sys.stderr)
        return None
    fields = {f.name for f in dataclasses.fields(RunConfig)}
    merged = {**LEGACY_CONFIG, **saved_cfg}
    cfg = RunConfig(**{k: v for k, v in merged.items() if k in fields})
    runs = [[Assessment.model_validate(a) for a in r] for r in raw_runs]
    return runs, cfg


def load_reference(path: Path) -> tuple[list[str], dict[str, str]]:
    """The hand reference ranking: findings in priority order, and the rater's
    tied groups. Ranks must be exactly 1..N, so a gap or a duplicate from a
    hand edit fails here rather than reordering the reference silently."""
    import csv

    with path.open(encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    ranks = sorted(int(r["rank"]) for r in rows)
    if ranks != list(range(1, len(rows) + 1)):
        raise ValueError(f"{path}: ranks are not exactly 1..{len(rows)}")
    ids = [r["finding_id"] for r in rows]
    if len(set(ids)) != len(ids):
        raise ValueError(f"{path}: a finding is listed twice")
    rows.sort(key=lambda r: int(r["rank"]))
    order = [r["finding_id"] for r in rows]
    ties = {r["finding_id"]: r["tie_group"] for r in rows if r.get("tie_group")}
    return order, ties


def replay_drift(runs: list[list[Assessment]], cfg: RunConfig, tol: float = 1e-9) -> int:
    n = 0
    for r in runs:
        for a in r:
            if a.composite_score is None:
                continue
            fresh = score_all([a.model_copy(deep=True)], cfg)[0]
            if abs((fresh.composite_score or 0) - a.composite_score) > tol or fresh.tier != a.tier:
                n += 1
    return n


SWEEP_SHARES = [round(i * 0.05, 2) for i in range(21)]


def cmd_sweep(args: argparse.Namespace) -> int:
    """Score one saved run across impact-block shares 0.00 to 1.00.

    The full range rather than a chosen window, so there is no range to
    defend. 0.35 is the default preset and 0.50 is parity. Uses the last run,
    as the report does; factor values barely vary across runs (see the
    consistency figures), and the weights never reach the model.
    """
    path = Path(args.path)
    loaded = load_saved(path)
    if loaded is None:
        return 1
    runs, cfg = loaded
    rows = weight_sweep(runs[-1], cfg, SWEEP_SHARES, k=5)
    print(f"{'share':>6} {'tau':>6} {'shift':>6} {'top5 in':>8} {'lowKEV':>7} "
          f"{'nonKEV>':>8} {'override':>9}  tiers c/h/m/l")
    for row in rows:
        mark = {0.35: " default", 0.5: " parity"}.get(row["impact_share"], "")
        t = row["tiers"]
        print(f"{row['impact_share']:>6.2f} {row['kendall_tau']:>6.3f} "
              f"{row['mean_abs_shift']:>6.1f} {len(row['top_k_entered']):>8} "
              f"{row['lowest_kev_rank']:>7} {row['non_kev_above_lowest_kev']:>8} "
              f"{row['n_override']:>9}  {t['critical']}/{t['high']}/{t['medium']}/{t['low']}{mark}")
    out = path.with_name(f"{path.stem}-sweep.json")
    out.write_text(json.dumps({"source": path.name, "config": cfg.to_dict(),
                               "baseline_rank": rank_by_epss_kev(runs[-1]),
                               "rows": rows}, indent=1), encoding="utf-8")
    print(f"Wrote {out}")
    return 0


def warm_up(org_path: Path, cfg: RunConfig) -> None:
    """One discarded extraction per factor before run 1.

    In pilot-v2 and pilot-v3 every finding that disagreed across the five
    runs disagreed in run 1 only; runs 2 to 5 were identical, and the inputs
    (evidence text, imported signals) were identical in all five. The cause is
    on the serving side, not in the pipeline. The output is thrown away and
    never written to results. Whether this removes the effect is checked by
    the "excluding run 1" consistency line, which should then match.
    """
    assets, findings = load_org(org_path)
    if not findings:
        return
    finding = findings[0]
    asset = assets[finding.asset_id]
    index = KeywordIndex(load_corpus())
    provider = get_provider(cfg.model)
    desc = describe(finding, offline=False)
    began = time.monotonic()
    for factor in ("privacy_exposure", "regulatory_exposure"):
        extract_factor(factor, finding, asset, desc, index, cfg, provider=provider,
                       in_scope=org_scope(org_path))
    print(f"[crisp] warm-up: 2 discarded calls on {finding.finding_id} "
          f"({time.monotonic() - began:.1f}s), not recorded", file=sys.stderr, flush=True)


def cmd_run(args: argparse.Namespace) -> int:
    cfg = with_weights(RunConfig(repeats=args.runs, prompt_version=args.prompt), args.weights)
    began = time.monotonic()
    print(f"[crisp] {nvd_key_status()}", file=sys.stderr)
    warm_up(Path(args.org), cfg)
    runs = []
    for i in range(args.runs):
        if args.runs > 1:
            print(
                f"[crisp] === run {i + 1} of {args.runs} ===", file=sys.stderr, flush=True)
        runs.append(one_run(Path(args.org), cfg,
                    offline=False, run_id=f"{args.name}-{i}"))
    print(f"[crisp] done in {time.monotonic() - began:.0f}s",
          file=sys.stderr, flush=True)
    payload: dict[str, Any] = {
        "config": cfg.to_dict(),
        "runs": [[json.loads(a.model_dump_json()) for a in r] for r in runs],
    }
    out = OUTPUTS / f"{args.name}.json"
    out.write_text(json.dumps(payload, indent=1))
    print_report(runs, cfg, offline=False, assets=load_org(Path(args.org))[0])
    print(f"Wrote {out}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="crisp")
    sub = parser.add_subparsers(dest="cmd", required=True)
    default_org = str(ORG / "sample_org.yaml")

    p = sub.add_parser(
        "demo", help="offline end-to-end run, no model or network needed")
    p.add_argument("--org", default=default_org)
    p.add_argument("--runs", type=int, default=1)
    p.set_defaults(func=cmd_demo)

    p = sub.add_parser("fetch", help="refresh KEV and EPSS into the cache")
    p.add_argument("--org", default=default_org)
    p.add_argument("--freeze", action="store_true",
                   help="snapshot the cache with today's date")
    p.set_defaults(func=cmd_fetch)

    p = sub.add_parser(
        "corpus-report", help="chunk counts per regulatory source")
    p.set_defaults(func=cmd_corpus_report)

    p = sub.add_parser(
        "report", help="re-print the report from a saved run, no model needed")
    p.add_argument(
        "path", help="a JSON file written by `crisp run` or `crisp demo`")
    p.add_argument("--weights", choices=sorted(WEIGHT_PRESETS), default=None,
                   help="rescore the saved factor values under this preset")
    p.add_argument("--org", default=None,
                   help="org file the run used; enables checks against the asset record")
    p.set_defaults(func=cmd_report)

    p = sub.add_parser(
        "sweep", help="rescore a saved run across weightings, no model needed")
    p.add_argument("path", help="a JSON file written by `crisp run`")
    p.set_defaults(func=cmd_sweep)

    p = sub.add_parser(
        "run", help="the real pipeline: live data and a real model")
    p.add_argument("--org", default=default_org)
    p.add_argument("--runs", type=int, default=1)
    p.add_argument("--name", default="run")
    p.add_argument("--prompt", default=RunConfig().prompt_version,
                   help="prompt version, e.g. v1 or v2")
    p.add_argument("--weights", choices=sorted(WEIGHT_PRESETS), default="default",
                   help="weight preset; weights never reach the model, so prefer "
                        "one run and `crisp report --weights` or `crisp sweep`")
    p.set_defaults(func=cmd_run)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

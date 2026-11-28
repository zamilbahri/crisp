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

from .config import ORG, OUTPUTS, RunConfig
from .corpus import coverage_report, load_corpus
from .evaluation import audit, baseline_health, consistency, rank_movement
from .factors import extract_factor, get_provider
from .models import Asset, Assessment, Finding, ImportedSignals
from .retrieval import KeywordIndex
from .scoring import (chaining_baseline, derive_criticality, rank_by_epss_kev,
                      rank_by_system, score_all)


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


def print_report(runs: list[list[Assessment]], cfg: RunConfig, offline: bool) -> None:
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

    print("\n=== Chaining decision tree baseline (arXiv:2506.01220) ===")
    for d in chaining_baseline(latest)[:5]:
        print(f"  {d.finding_id}  {d.category:<9} {d.action:<28} {d.rationale}")

    if len(runs) > 1:
        print("\n=== Consistency ===")
        print(consistency(runs).summary())

    print("\n=== Explanation audit ===")
    rep = audit(latest)
    print(f"  citations not retrieved: {rep.n_bad_citations}/{rep.n_citations} "
          f"({rep.citation_rate:.0%})")
    print(f"  ratings affected:        {len(rep.unsupported)}/{rep.n_factors} "
          f"({rep.factor_rate:.0%})   findings affected: {rep.finding_rate:.0%}")
    print(f"  facts-only ratings:      {len(rep.facts_only)}/{rep.n_factors} "
          f"({rep.facts_only_rate:.0%})   citations to facts: "
          f"{rep.n_fact_citations}/{rep.n_citations}")
    print(f"  mean confidence:         {rep.mean_confidence:.2f}")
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

    print(
        f"\nmodel={latest[0].model}  prompt={cfg.prompt_version}  runs={len(runs)}  "
        f"criticality={cfg.criticality}  cite_facts={cfg.cite_facts}")
    if offline:
        print("Offline demo: imported signals and factor values are placeholders. Not results.")


def cmd_demo(args: argparse.Namespace) -> int:
    cfg = RunConfig(repeats=args.runs)
    org_path = Path(args.org)
    runs = [one_run(org_path, cfg, offline=True,
                    run_id=f"demo-{i}") for i in range(args.runs)]
    print_report(runs, cfg, offline=True)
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
    blob = json.loads(Path(args.path).read_text(encoding="utf-8"))

    if isinstance(blob, list):          # demo_results.json: one bare run
        raw_runs, saved_cfg = [blob], {}
    else:
        raw_runs, saved_cfg = blob.get("runs", []), blob.get("config", {})
    if not raw_runs:
        print(f"[crisp] no runs found in {args.path}", file=sys.stderr)
        return 1

    fields = {f.name for f in dataclasses.fields(RunConfig)}
    cfg = RunConfig(**{k: v for k, v in saved_cfg.items() if k in fields})

    runs = [[Assessment.model_validate(a) for a in r] for r in raw_runs]
    model = runs[-1][0].model if runs[-1] else "unknown"
    print(f"[crisp] {Path(args.path).name}: {len(runs)} run(s) x "
          f"{len(runs[-1])} findings, model={model}, prompt={cfg.prompt_version}",
          file=sys.stderr)
    print_report(runs, cfg, offline=model.startswith("stub"))
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    cfg = RunConfig(repeats=args.runs, prompt_version=args.prompt)
    began = time.monotonic()
    print(f"[crisp] {nvd_key_status()}", file=sys.stderr)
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
    print_report(runs, cfg, offline=False)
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
    p.set_defaults(func=cmd_report)

    p = sub.add_parser(
        "run", help="the real pipeline: live data and a real model")
    p.add_argument("--org", default=default_org)
    p.add_argument("--runs", type=int, default=1)
    p.add_argument("--name", default="run")
    p.add_argument("--prompt", default=RunConfig().prompt_version,
                   help="prompt version, e.g. v1 or v2")
    p.set_defaults(func=cmd_run)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

# CRISP

Retrieval-grounded LLM scoring of **privacy exposure** and **regulatory
exposure** for vulnerability prioritization.

CIS\*6560 Cybersecurity Project, University of Guelph MCTI, Fall 2026.
Zamil Bahri, supervised by Dr. Dilli Prasad Sharma.

This is research code. Its job is to produce a result that can be defended, so
reproducibility and auditability come before features or speed. The full write-up
is the project report; `figures/FIGURES.md` has every number behind the figures.

## The question

Can a retrieval-grounded LLM assign consistent, evidence-backed privacy exposure
and regulatory exposure ratings to vulnerability findings, and does adding those
two factors to an EPSS plus KEV ranking change which findings reach the top of
the list?

Both halves are results. If the ratings are inconsistent, the tool is unusable,
and that is the finding. If they are consistent but never move the ranking, then
these factors do not affect prioritization, and that is also the finding.

## What is scored and what is imported

Three signals are imported and never predicted, because the literature already
does them better than a one-semester project could:

| Signal | Source | In the composite score |
|---|---|---|
| Technical severity | CVSS v3.1 vector from NVD | No (display and the decision-tree baseline only) |
| Exploitation likelihood | EPSS score | Yes |
| Confirmed exploitation | CISA KEV membership | Yes |
| Asset criticality | Derived from the asset record (data classes, record count, exposure) | Scales the total |

The model scores exactly two factors, on a four-level scale (none, limited,
significant, severe):

| Factor | Grounded in |
|---|---|
| Privacy exposure | PIPEDA, the Breach of Security Safeguards Regulations (SOR/2018-64), OPC breach guidance |
| Regulatory exposure | NIST CSF 2.0 subcategories |

ISO/IEC 27001 was dropped because its licence forbids redistributing Annex A
text. GDPR has a corpus directory, but the pilot organization is not in scope for
it, so retrieval excludes it.

## The design rule

**The LLM never produces a score, a rank or a tier.** It returns a factor value,
a confidence, a rationale and citations to retrieved evidence. `FactorValue` has
no score field, so the model has nowhere to put one. A pure function in
`scoring.py` turns factor values into a number.

`scoring.py` and `evaluation.py` are pure functions: no network, no file access,
no randomness, no clock. Any variation between repeated runs therefore has to
come from the model, which is what makes the consistency numbers mean anything.

The other invariants (citations must be retrieved, each factor cites only its own
sources, retrieval is narrowed to the org's in-scope frameworks, prompts are
versioned, runs are cached and seeded, nothing from a stub run is reported) are
listed in `CLAUDE.md`, along with the reasons for each.

## Results in brief

All from `pilot-v3`: 52 findings on an 18-asset synthetic Ontario health
provider, 5 repeats, Llama 3.1 8B at temperature 0, prompt v2, against a
committed feed snapshot.

| Measure | Result |
|---|---|
| Identical factor values, runs 2 to 5 | 52 of 52 findings |
| Identical factor values, all 5 runs | 49 of 52 (every disagreement in run 1, cause unknown) |
| Citations not in the retrieved evidence | 9 of 173 (5.2%); 4 of 173 (2.3%) once copied prompt examples are excluded |
| Ratings that cite only the asset record or CVE text | 12 of 104, all privacy `none` |
| Kendall tau against EPSS + KEV | 0.685, mean shift 6.3 places, 3 of the top 5 new |
| Tau-b against a 20-finding hand ranking | baseline 0.225, criticality only 0.411, system 0.521 |

Most of the improvement over the baseline in the last row comes from the
deterministic criticality multiplier, not from the two model factors. The
increment the factors add (+0.110, jackknife SE 0.114) cannot be told apart from
zero at n=20. See "Limitations" below before quoting any of this.

## Setup

The project uses [uv](https://docs.astral.sh/uv/). `uv run` creates the
environment and syncs it before each command, so nothing needs activating.

    uv sync                         # core package plus pytest and ruff
    uv sync --extra analysis        # adds matplotlib, pandas, scipy for figures
    cp .env.example .env            # optional: NVD API key, model settings

The core pipeline and the whole test suite need only pydantic, requests, pyyaml
and python-dotenv. A `Makefile` wraps the common commands for anyone with
`make`; on Windows, run the `uv run` commands directly.

## Reproducing the reported results

Everything below runs offline against committed data. No model, no network.

    uv run pytest -q
    uv run crisp corpus-report
    uv run crisp report outputs/pilot-v3.json --org data/org/pilot_org.yaml
    uv run crisp report outputs/pilot-v3.json --weights parity
    uv run crisp sweep outputs/pilot-v3.json
    uv run python scripts/make_figures.py

`make_figures.py` rewrites `figures/*.png` and `figures/FIGURES.md`. The output
is deterministic, so on a clean clone `git status` should show no change.

## Running a new pilot

You need [Ollama](https://ollama.com) with the model pulled, and ideally a free
NVD API key in `.env`.

    ollama pull llama3.1:8b
    uv run crisp fetch --org data/org/pilot_org.yaml
    uv run crisp run --org data/org/pilot_org.yaml --runs 5 --name <name>

A GPU matters. On a laptop CPU one finding took about 197 seconds; on an RTX 3080
the whole 52-finding, 5-run pilot took 754 seconds.

KEV and EPSS cache entries expire after 24 hours, so two runs on different days
silently use different feeds. To tie a run to its inputs, snapshot the cache
straight after the run with `freeze_snapshot()` in `crisp.sources`. Note that
`crisp fetch --freeze` refreshes the feeds before snapshotting, so it records
today's feed, not the one the run used.

`uv run crisp demo --runs 2` runs the whole pipeline with a stub model and no
network. It exists to check the wiring. **Nothing from a demo is a result**, and
`make_figures.py` refuses to plot a stub run.

## Layout

    src/crisp/
      models.py       Pydantic schemas. FactorValue has no score field.
      config.py       RunConfig: model, prompt version, retrieval k, repeats,
                      weight preset and weights, criticality method. Anything
                      that changes results lives here and is saved with the run.
      sources.py      NVD, EPSS and KEV clients with an on-disk cache.
      corpus.py       Loads data/corpus/<source>/*.md, one chunk per heading.
      retrieval.py    Keyword index (no dependencies) and an untested embedding
                      index. FACTOR_SOURCES and sources_for() enforce which
                      sources each factor may cite.
      factors.py      The only file that calls an LLM.
      scoring.py      composite(), the KEV privacy override, derive_criticality(),
                      and the baselines (EPSS + KEV, CVSS, decision tree).
      evaluation.py   Rank movement, consistency, citation audit, weight sweep,
                      reference agreement.
      cli.py          crisp fetch | corpus-report | demo | run | report | sweep
    scripts/          Analysis and helper scripts, described below.
    prompts/          privacy_exposure_v{1,2,3}.md, regulatory_exposure_v{1,2,3}.md
    data/org/         sample_org.yaml (8 findings, test fixture),
                      pilot_org.yaml (18 assets, 52 findings, the real sample)
    data/corpus/      193 chunks: pipeda 72, obligations 15, nist_csf 106
    data/reference/   ranking.csv, the hand reference ranking
    data/cache/       Feed cache. Only snapshot_20261127/ is committed.
    docs/             The reference rubric, worksheet and ranking.
    figures/          The eight presentation figures and FIGURES.md.
    outputs/          Saved runs. Most are ignored; see below.
    tests/            91 tests, all offline.

Prompts are versioned and never edited in place. v2 produced the reported pilot.
v1 is kept as a record only. v3 is a documented negative result (pilot-v4).

## Outputs

Committed run files:

| File | What it is | Used by |
|---|---|---|
| `outputs/pilot-v3.json` | The reported pilot, 5 runs x 52 findings | Everything in the results |
| `outputs/pilot-v3-sweep.json` | pilot-v3 rescored at impact share 0.00 to 1.00 | `weight_sensitivity.png` |
| `outputs/pilot-v2.json` | The previous pilot, older EPSS feed, facts not citable | `citation_audit.png`, consistency comparison |
| `outputs/live-demo.json` | The first 8-finding sample | `epss_saturation.png` |
| `outputs/smoke-v2.json`, `smoke-3b.json` | 8B against 3B on the sample org | `model_comparison.png` |
| `outputs/reference-worksheet-movers.md` | Blank insertion worksheet, committed before ranking | Not used in any reported number |

A run file is `{"config": {...}, "runs": [[assessment, ...], ...]}`. Each
assessment holds the finding, the imported signals, the two factor values with
rationale and citations, the evidence that was retrieved, the composite score,
the tier and any flags. The config records everything needed to rescore it.

pilot-v4 is described in the report and in `CLAUDE.md`, but its run file is not
committed, so its numbers can only be quoted.

### Reading `crisp report`

`crisp report <run>.json` replays a saved run without a model. Its sections:

- **Ranked worklist.** The system order for the last run, with score, tier and
  both factor values.
- **Rank movement vs EPSS + KEV.** Kendall tau (1.0 means the same order),
  mean absolute shift and how many of the top 5 changed. It also checks that
  the baseline can discriminate at all, and refuses to report movement against
  a degenerate one. "Non-KEV findings above the lowest KEV finding" counts how
  often the factors beat KEV status.
- **Chaining decision tree.** The secondary baseline, adapted from Shimizu and
  Hashimoto (arXiv:2506.01220), with EPSS >= 0.10 and five categories. Its
  pilot-v3 output is stale: NVD retagged its own CVSS entries for Zerologon and
  ProxyLogon, and pilot-v3 recorded vendor scores for both. It is not reported.
- **Consistency.** Agreement across all runs and again without run 1. Report
  both numbers. "Unstable" lists findings whose values changed between runs.
- **Explanation audit.** Citations that point at evidence not retrieved for that
  query, facts-only ratings (supported, but with no legal source), mean
  confidence, and, with `--org`, privacy ratings above `none` on assets with no
  personal data. That last check is a disagreement to look at, not a verdict.
- **Flags.** Per-rating flags raised during the run.

`--weights parity` rescores the saved factor values under 50/50 weights. The
weights never reach the model, so this needs no new run. If rescoring under the
recorded config does not reproduce the saved scores, `report` warns.

### Looking at individual findings

    uv run python scripts/show_finding.py outputs/pilot-v3.json F-0001
    uv run python scripts/show_finding.py outputs/pilot-v3.json --asset AD-001
    uv run python scripts/inspect_run.py outputs/pilot-v3.json --unsupported
    uv run python scripts/check_signals.py outputs/pilot-v3.json

`show_finding.py` prints what the model returned and resolves each citation back
to the clause text. `inspect_run.py --unsupported` lists the citations the audit
rejected. `check_signals.py` prints the imported CVSS, EPSS and KEV values behind
a run.

## Figures

`scripts/make_figures.py` builds eight figures from the committed outputs.
`figures/FIGURES.md` gives the exact numbers in each and the one sentence each
supports, so slide text never has to be written from raw JSON.

| Figure | What to look at |
|---|---|
| `rank_movement.png` | Baseline rank on the left, system rank on the right. The 5 largest risers all sit on assets holding personal data. |
| `score_composition.png` | Weighted contribution of each signal for the top 15. The smallest EPSS + KEV block on a KEV finding (0.41) is larger than anything the two factors contribute (0.27), so KEV status decides the top of the list. |
| `epss_saturation.png` | EPSS saturates near 1.0 for KEV findings, which is why the first sample could not be ordered by the baseline and the pilot sample was rebuilt. |
| `consistency.png` | Factor value per finding and run. Outlined columns differ across runs, all of them in run 1 only. Regulatory exposure never reaches `severe`. |
| `citation_audit.png` | Unsupported citations by cause, pilot-v2 against pilot-v3. Five of pilot-v3's nine are the prompt's own example IDs copied back. |
| `model_comparison.png` | 8B against 3B on the 8-finding sample. The 3B model fails too often to ground a rating. Not comparable with the pilot's rates. |
| `weight_sensitivity.png` | The full weight sweep. The effect of the weights is a step between impact share 0.45 and 0.55, not a slope; the default (0.35) sits below it. |
| `reference_agreement.png` | Tau-b against the hand ranking per ordering, and the three differences with one- and two-SE jackknife bars. Every difference is positive and every two-SE interval crosses zero. Fixed at n=20. |

## The reference ranking

To say whether the new order is better and not just different, 20 findings were
ranked by hand. The rubric (`docs/reference-rubric.md`) was committed before the
worksheet (`docs/reference-worksheet.md`) was generated, and the commit order is
the evidence of that. The worksheet carries no score, tier, rank, factor value,
rationale, citation or flag. The ranking and its reasons are in
`docs/reference-ranking.md`; the machine-readable copy is
`data/reference/ranking.csv`, whose SHA-256 is pinned in a test.

The 20 are the union of the system's and the baseline's top 20, which turned out
to be the same set, so only order is tested. A second worksheet of the eight
largest movers exists, but those were picked for disagreement, so they are never
pooled into the tau.

## Tests

    uv run pytest -q        # 91 tests, about 2 seconds, no network

Almost every real bug in this project produced normal-looking output and threw
no exception, so most tests encode an invariant or a past failure, not the
behaviour of one function. When adding a feature, the question to ask is what its
silent failure would look like, and write that test.

| File | What it guards |
|---|---|
| `test_scoring.py` | Scoring is deterministic; KEV plus privacy forces critical; the baseline is flagged when it cannot discriminate; audit rates use the right denominators. |
| `test_weights.py` | Weight presets, a label that disagrees with its weights, replay and sweep reproducing recorded numbers. |
| `test_criticality.py` | Criticality is derived from the asset record, not network exposure renamed. |
| `test_retrieval.py` | Queries use statutory vocabulary; out-of-scope frameworks are not retrievable and the scope filter is actually applied; notes files never become evidence; prompt examples stay unresolvable from v3 on. |
| `test_facts.py` | Asset and CVE facts are citable only for their own finding and can never ground a rating alone. |
| `test_guards.py` | Privacy above `none` on an asset with no personal data is flagged. |
| `test_models.py` | Schema validation: CVE ids normalized, a factor value must carry a citation. |
| `test_cache.py` | Interrupted or empty feed responses are never cached as data; NVD's own CVSS is chosen by source. |
| `test_fixture.py` | Assertions against real recorded model output in `tests/fixtures/pilot-v3-sample.json`. |
| `test_reference.py` | The reference file hash, the selection rule, and every reported agreement number. |

## Limitations

- **The method cannot tell whether a statute applies.** A citation can resolve,
  have been retrieved, and quote real law that does not reach the organization
  or the data subject. Nothing catches that. The pilot org lists PIPEDA as in
  scope; on the author's reading of SOR/2005-399 (not legally reviewed), PIPEDA
  does not apply to an Ontario health information custodian at all.
- One synthetic organization, one model, one prompt version.
- One rater for the reference ranking, who is also the author and had seen the
  pilot figures. n=20, order only.
- No reachability or blast-radius model, which is the largest source of
  disagreement with the hand ranking.
- The run-1 disagreement is unexplained, and a warm-up call did not remove it.
- Two inventory defects are left in the fixture on purpose and documented: the
  domain controller is classed without personal data, and the remote access
  gateway carries findings for two different vendors' products.

## Reproducibility rules

1. Cache every feed response, and snapshot the cache a result depends on.
2. Version prompts; never edit one in place.
3. Temperature 0 and a fixed seed. A seed does not pin output across different
   hardware.
4. Save the RunConfig with every run. `crisp run` does this.
5. Never report a number from a stub or offline run.

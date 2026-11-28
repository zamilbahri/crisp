# CRISP — project context

Read this before touching anything. It explains what the project is, what has
been deliberately ruled out, the invariants that must not break, and what is
left to do.

## What this is

A graduate research project (CIS\*6560, University of Guelph MCTI, Fall 2026),
supervised by Dr. Dilli Prasad Sharma. It is **research code that must produce a
defensible result**, not a product. Reproducibility and auditability matter more
than features, performance, or convenience.

**Research question.** Can a retrieval-grounded LLM assign consistent,
evidence-backed **privacy exposure** and **regulatory exposure** ratings to
vulnerability findings, and does adding those two factors to an EPSS plus KEV
ranking change which findings reach the top of the list?

Both halves are results. If the ratings are inconsistent, the tool is unusable
and that is the finding. If they are consistent but never move the ranking, then
these factors do not affect prioritization, and that is also the finding. Do not
write code that assumes a positive outcome.

## Scope, and what was cut

Three factors are **imported, never predicted**:

| Factor                         | Source                          | Why not predicted                                                           |
| ------------------------------ | ------------------------------- | --------------------------------------------------------------------------- |
| Technical severity             | CVSS vector from NVD            | Four recent papers already do LLM severity prediction                       |
| Exploitation likelihood        | EPSS score, CISA KEV membership | EPSS v4 and ThreatLens (CIKM 2026) are far ahead of anything buildable here |
| Asset and business criticality | Derived from the org profile    | Needs a real asset inventory to do well                                     |

The project scores exactly two factors, chosen because no paper in the review
scores them at all:

- `privacy_exposure` — grounded in PIPEDA and breach notification duties
- `regulatory_exposure` — grounded in NIST CSF 2.0 subcategories and breach
  notification duties
  ISO/IEC 27001 was dropped: licensing forbids redistributing Annex A text, and
  CSF 2.0 is public domain. GDPR has a corpus directory but the pilot org is not
  in scope for it, so retrieval excludes it (invariant 5).

**Do not reintroduce the cut factors as things the model predicts.**

## Hard invariants

Breaking one invalidates the research. Raise it rather than working around it.

1. **The LLM never produces a score, a rank, or a tier.** It fills in factor
   values only: value, confidence, rationale, citations. `scoring.py` turns
   those into numbers. `FactorValue` has no score field, so this is
   structurally enforced. Do not add one.
2. **`scoring.py` and `evaluation.py` are pure functions.** No network, no I/O,
   no randomness, no clock. This is what makes the consistency numbers mean
   anything.
3. **Every factor value must cite retrieved evidence.** A value citing an
   evidence ID that was never retrieved is flagged, not scored.
4. **Each factor may only cite its own sources.** See `FACTOR_SOURCES` in
   `retrieval.py`. This stops a privacy rating being justified by a CSF control.
5. **Retrieval is narrowed to the org's `in_scope_frameworks`.** See
   `sources_for()`. An out-of-scope citation resolves to real text, so the audit
   cannot catch it. Only scope can.
6. **Prompts are versioned, never edited in place.** Results reference the
   version that produced them. `regulatory_exposure_v1.md` still contains a dead
   `iso_27001:` example citation and is kept only as a record. Do not run v1 for
   regulatory results.
7. **Temperature 0, seed fixed, every feed response cached.** Note that a seed
   does not pin output across different hardware: one factor value changed
   between a CPU and a GPU run of identical config.
8. **Nothing from an offline or stub run is ever reported as a result.**

## The working principle this project learned

Almost every real bug here has been a **silent failure**: output that looked
confident and normal while being wrong. None of them threw an exception.

- A placeholder reading "replace this with the real control text" sat in the
  corpus as retrievable evidence.
- NIST's CSF export carries all 185 subcategories ever defined, including the 79
  withdrawn in 2.0. Loading those lets the model cite a retired control, and the
  citation _resolves_, so the audit passes it. This actually happened: the pilot
  produced a citation to PR.AC-01, caught only because the loader filters them.
- Ollama's default context window was smaller than the prompt, silently
  truncating the system prompt away.
- An empty NVD response was cached permanently, silently dropping a CVSS score.
- `parse_cvss` took whichever scoring NVD listed first, giving Zerologon 5.5
  instead of 10.0.
- The citation metric divided factor-claims by findings and printed it under a
  citation label, reporting 6% as 19%.
- A `scope` parameter was accepted by `extract_factor` and never passed through,
  so the filter was dead code behind a green test suite.
  Most of the 38 tests encode an invariant rather than checking a function,
  because each of the above already happened once. **When adding a feature, ask
  what its silent failure mode is and write that test.**

## Code map

    src/crisp/
      models.py       Pydantic schemas. FactorValue has no score field (inv. 1).
      config.py       Paths, RunConfig (model, prompt version, retrieval_k,
                      repeats, the four aggregation weights). Anything that
                      changes results belongs here. Loads .env.
      sources.py      NVD, EPSS, KEV clients. Atomic cache writes, damaged
                      entries treated as a miss, empty records never cached.
                      parse_cvss prefers NVD's Primary scoring.
      corpus.py       Loads data/corpus/<source>/*.md, splits on headings.
                      is_source_file() skips README/NOTES/underscore files so a
                      note can never become citable evidence.
      retrieval.py    KeywordIndex (BM25-ish, zero deps) and EmbeddingIndex
                      (optional extra, UNTESTED). FACTOR_SOURCES and
                      sources_for() enforce invariants 4 and 5.
      factors.py      The ONLY file that calls an LLM. Prompt assembly,
                      providers, schema validation with retry, citation
                      checking. NUM_CTX set explicitly.
      scoring.py      composite() plus baselines: rank_by_cvss, rank_by_epss,
                      rank_by_epss_kev (primary baseline), rank_by_system,
                      chaining_baseline (non-AI decision tree, arXiv:2506.01220).
      evaluation.py   rank_movement, baseline_health (refuses to report movement
                      against a degenerate baseline), consistency, audit.
      cli.py          fetch, corpus-report, demo, run, report.

    scripts/
      load_csf.py     CPRT JSON to corpus markdown. Filters withdrawn 1.1
                      subcategories, verifies the 22 canonical categories.
      inspect_run.py  Per-factor rationales and citations from a saved run.
                      --unsupported and --mismatch filters.
      check_signals.py Imported signals behind a saved run, plus a per-term
                      discrimination table.

    prompts/          privacy_exposure_{v1,v2}.md, regulatory_exposure_{v1,v2}.md
    data/org/         sample_org.yaml (8 findings, test fixture)
                      pilot_org.yaml (18 assets, 52 findings, the real sample)
    data/corpus/      193 chunks: pipeda 72, obligations 15, nist_csf 106
    tests/            38 tests, all offline

## Commands

    uv sync                                     installs dev tools too
    uv run pytest -q                            38 tests, must stay green
    uv run crisp corpus-report                  chunk counts per source
    uv run crisp demo --runs 2                  offline, stub model, no network
    uv run crisp fetch --org <file> --freeze    refresh and snapshot the cache
    uv run crisp run --org <file> --runs 5 --name <name>
    uv run crisp report outputs/<name>.json     replay analysis, no model needed
    uv run python scripts/inspect_run.py outputs/<name>.json --unsupported
    uv run python scripts/check_signals.py outputs/<name>.json

`crisp report` exists because evaluation code changes more often than
experiments do. Use it to verify a metric change against data recorded earlier
rather than re-running the model and changing both at once.

## Current state

The pipeline runs end to end. The first real pilot is complete.

**Pilot (`pilot-v2`, 52 findings, 18 assets, 5 runs, llama3.1:8b, 713s):**

- Consistency: 51 of 52 findings identical across all 5 runs, score sd 0.001,
  0 tier flips.
- Citations: 10 of 158 pointed at unretrieved evidence (6%). On inspection:
  6 were the model citing the asset record (which has no citable identifier),
  3 were real chunks not in that query's retrieved set, 1 was a genuine
  fabrication of a withdrawn CSF 1.1 control.
- Rank movement vs EPSS+KEV: tau 0.733, mean shift 5.8 places, 3 of top 5
  entered. 18 of 52 in KEV, so the baseline is no longer degenerate.
- Mean confidence 0.78.
  **Comparisons already run:**

- llama3.2:3b on identical inputs: 7 of 16 factors ungrounded, 7 schema
  failures, 50% bad citations, confidence 0.41, and it rated 142,000 records of
  personal data as `none` privacy exposure. Only 1.6x faster. 8b is justified.
- CPU 197s per finding, RTX 3080 5.0s per finding. Prefill-dominated.

## Known problem: the aggregation undoes the factors

The main open defect, visible in the pilot output. Row 12 is a DoS on a public
marketing site with no personal data, scored 0.700 `high`. Row 35 is a
vulnerability on the clinical records database holding 310,000 sensitive
records, scored 0.200 `low`.

The factors were not wrong. Two aggregation causes:

1. **`asset_criticality` is `network_exposure` renamed.** See `imported_for()`
   in `cli.py`: `{internet: 5, partner: 4, internal: 3, isolated: 1}`. It never
   reads `record_count` or `data_classes`.
2. **Structural weight ceiling.** `w_epss + w_kev = 0.65` against
   `w_privacy + w_regulatory = 0.35`. A KEV finding floors at 0.645 with both
   factors at `none`; a low-EPSS non-KEV finding ceilings at 0.361 with both at
   `severe`. The factors cannot cross KEV status.
   Fixing (1) alone does not solve (2): it moves that finding from 0.200 to 0.244,
   still under the `high` cut. They are separate problems.

## What to work on next

In order. Items 1 to 3 all require re-running the pilot, so do them together and
re-run once.

1. **Derive `asset_criticality` from data classes and record count**, with
   network exposure as one input rather than the whole thing. Keep it
   deterministic from the asset record: it is imported, not predicted. The
   baseline does not use criticality, so this does not touch the comparison.
2. **Make the asset record citable.** Emit a synthetic Evidence entry such as
   `asset:WEB-002` alongside the retrieved chunks, so "the asset holds only
   public data" becomes a legitimate citation. Expected to clear 6 of the 10 bad
   citations.
3. **Weight sensitivity analysis.** Add a way to override weights per run (a
   `--weights` preset or CLI flags), then run the pilot under the current 65/35
   and at least one split where the factors can cross KEV status. Report both.
   **Do not simply retune the weights to get a better result.** The dependence
   on the weights is a finding to report, not a choice to hide.
4. **Re-run the pilot** after 1 to 3, 5 repeats, both weightings.
5. **v1 vs v2 prompt comparison.** Never run. About 45 minutes of compute, no
   code. Privacy only: regulatory v1 carries a dead citation (invariant 6).
6. **Generate the presentation figures.** See the spec below.
7. **Reference ranking.** Rubric written first, ranked blind to system output,
   single-rater limitation stated explicitly. This is the only way to say
   anything about whether the ranking is _right_ rather than merely different.
8. **Embedding retriever vs keyword.** `EmbeddingIndex` exists and is untested.
   3 of the 10 bad citations were retrieval gaps, which is the motivation.

## Presentation figures

A later task builds the final presentation from these. Write
`scripts/make_figures.py`, reading saved run JSON and writing to `figures/`.
Regenerable from committed data, no model calls, deterministic.

**Shared style.** One visual system across all figures.

- 300 DPI PNG, figsize about 10 x 5.6 inches (slide-shaped).
- Base font 13pt minimum, axis labels 14pt. These get projected.
- Colourblind-safe palette, consistent across figures: one colour per concept
  (baseline, system, privacy, regulatory, EPSS, KEV) reused everywhere.
- **No title inside the figure.** The slide supplies it. Do label axes and
  include a legend where there is more than one series.
- Light background, dark text, minimal gridlines, no chartjunk.
  **Figures to produce:**

1. `rank_movement.png` — slope chart. Baseline rank on the left axis, system
   rank on the right, one line per finding. Highlight the largest movers in the
   accent colour and grey the rest. The headline result figure.
2. `score_composition.png` — horizontal stacked bars for the top ~15 findings.
   Segments are the weighted contributions: EPSS, KEV, privacy, regulatory.
   Makes the weight ceiling visible: the EPSS+KEV block is near-constant across
   KEV findings.
3. `epss_saturation.png` — EPSS score per finding, KEV and non-KEV
   distinguished. Shows the saturation cluster near 1.0 and why the baseline
   could not order the first sample.
4. `consistency.png` — heatmap, findings on one axis and the 5 runs on the
   other, cell colour by factor value. One panel per factor. 51 of 52 identical
   should be visually obvious.
5. `citation_audit.png` — the 158 citations split into supported and the three
   unsupported categories (asset-record, retrieval gap, fabrication). Stacked
   bar or waffle, label the counts.
6. `model_comparison.png` — grouped bars, 8b vs 3b: ungrounded factors, schema
   failures, unsupported citation rate, mean confidence. Different units, so
   normalise or use small multiples.
7. `weight_sensitivity.png` — after item 3. Each finding's rank under the
   current weights against its rank under the rebalanced weights.
   **Also write `figures/FIGURES.md`**: one short section per figure giving what it
   shows, the exact numbers in it, and the single sentence it supports. The
   presentation author needs those values to write slide text without re-reading
   raw JSON.

## Conventions

- Python 3.12, type hints throughout, `from __future__ import annotations`.
- Pydantic v2 for anything crossing a boundary.
- Comments explain _why_, especially where a choice defends a research claim.
  Do not add comments restating what the code does.
- Keep heavy dependencies optional. The core pipeline and all tests must run
  with only pydantic, requests, pyyaml and python-dotenv. matplotlib lives in
  the `analysis` extra.
- Tests must not touch the network.
- Writing style for docs, comments and commit messages: plain, direct, no em
  dashes, no marketing tone. The author is a student, not a vendor.
- The user runs **PowerShell on Windows**. No `make`. Avoid `\"` escapes in
  `python -c` one-liners; write a file instead.

## Things that are not wanted

- A web UI, a dashboard, or a REST API. The output is a ranked list and a report.
- Async, multiprocessing, or performance work. The dataset is tiny.
- Learned weights as the default. That is an experiment to compare against.
- Automatic remediation or anything acting on a finding. This is decision
  support for a human analyst.
- Silently handling an error that should be visible. A factor that cannot be
  scored is flagged and surfaced, never defaulted to `none`.

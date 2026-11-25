# CRISP — project context

Read this before touching anything. It explains what the project is, what has
been deliberately ruled out, and the invariants that must not break.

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

The project originally scored five factors. After a literature review the scope
was narrowed, with supervisor approval. Three factors are now **imported, never
predicted**:

| Factor | Source | Why not predicted |
|---|---|---|
| Technical severity | CVSS vector from NVD | Four recent papers already do LLM severity prediction |
| Exploitation likelihood | EPSS score, CISA KEV membership | EPSS v3 and ThreatLens (CIKM 2026) are far ahead of anything buildable here |
| Asset and business criticality | Derived from the synthetic org profile | Needs a real asset inventory to do well; none available |

The project scores exactly two factors, chosen because no paper in the review
scores them at all:

- `privacy_exposure` — grounded in PIPEDA, GDPR, breach notification duties
- `regulatory_exposure` — grounded in NIST CSF 2.0 subcategories and breach
  notification duties. ISO/IEC 27001 was dropped: licensing forbids
  redistributing the control text, and CSF is public domain.

**Do not reintroduce the cut factors as things the model predicts.** If a task
seems to need severity prediction, the answer is a lookup from NVD.

## Hard invariants

These are design commitments defended in the proposal. Breaking one invalidates
the research, so raise it rather than working around it.

1. **The LLM never produces a score, a rank, or a tier.** It fills in factor
   values only: value, confidence, rationale, citations. `scoring.py` turns those
   into numbers. If you are tempted to add a model call to `scoring.py` or
   `evaluation.py`, stop and say so.
2. **`scoring.py` and `evaluation.py` are pure functions.** No network, no I/O,
   no randomness, no clock. Same input, same output, forever. This is what makes
   the consistency numbers mean anything.
3. **Every factor value must cite retrieved evidence.** A value citing an
   evidence ID that was never retrieved gets flagged, not scored. See
   `FactorValue.supported_by` and `Assessment.unsupported_claims`.
4. **Each factor may only cite its own sources.** Privacy cites
   pipeda/gdpr/obligations; regulatory cites nist_csf/obligations. See
   `FACTOR_SOURCES` in `retrieval.py`. This stops a privacy rating being
   justified by a CSF control.
5. **Prompts are versioned, never edited in place.** `privacy_exposure_v1.md`
   becomes `_v2.md`. Results reference the version that produced them.
6. **Temperature 0, seed fixed, every feed response cached.** Any variation
   observed must be a property of the model, not of sampling or of NVD changing
   overnight.
7. **Nothing from an offline or stub run is ever reported as a result.** The
   stub provider and the placeholder signals exist so the pipeline stays
   runnable, nothing more.

## Code map

    src/crisp/
      models.py       Pydantic schemas: Asset, Finding, ImportedSignals, Evidence,
                      FactorValue, Assessment. ExposureLevel is the shared
                      none/limited/significant/severe scale with an ordinal.
      config.py       Paths plus RunConfig: model, temperature, prompt version,
                      retrieval_k, repeats, and the four aggregation weights.
                      Anything that changes results belongs here.
      sources.py      NVD, EPSS, KEV clients. All responses cached to data/cache.
                      kev_as_of(cutoff) exists for time-split work: never score a
                      past decision with today's KEV.
      corpus.py       Loads data/corpus/<source>/*.md, splits on headings, one
                      clause per chunk. Heading becomes the citation locator, so
                      "pipeda:principle-4.7-safeguards" is the citation ID.
      retrieval.py    KeywordIndex (BM25-ish, zero deps, used in tests) and
                      EmbeddingIndex (sentence-transformers, optional extra).
                      FACTOR_SOURCES enforces invariant 4.
      factors.py      The ONLY file that calls an LLM. Prompt assembly, providers
                      (OllamaProvider, EchoProvider stub), schema validation with
                      retry, citation checking.
      scoring.py      composite() plus the baselines: rank_by_cvss,
                      rank_by_epss, rank_by_epss_kev (the primary baseline),
                      rank_by_system, and chaining_baseline (the non-AI decision
                      tree from arXiv:2506.01220).
      evaluation.py   rank_movement (the headline measure), consistency across
                      repeated runs, audit of citation support.
      cli.py          fetch, corpus-report, demo, run.

    prompts/          privacy_exposure_v1.md, regulatory_exposure_v1.md
    data/org/         sample_org.yaml — synthetic org, 6 assets, 6 findings
    data/corpus/      Regulatory corpus. CURRENTLY PLACEHOLDERS.
    tests/            12 tests, all offline

## Commands

    make install    pip install -e ".[dev,analysis]"
    make test       pytest, must stay green
    make demo       full pipeline offline, stub model, no network or API key
    make fetch      refresh KEV and EPSS into data/cache
    crisp corpus-report    chunk counts per source, flags empty ones
    crisp run --runs 5 --name pilot    the real thing

## Current state

Week 3 of 13. The scaffold is complete and `make demo` runs end to end offline.
Twelve tests pass. What exists is structure, not results.

Known gaps, in priority order:

1. **`data/corpus/` is placeholders.** Two stub files, three empty source
   directories. Nothing downstream is meaningful until this is real. This is the
   single highest-value task.
2. **`sample_org.yaml` has 6 assets.** Target is 40 to 60 with consistent
   owners, data classes and dependencies.
3. **Only the keyword index is exercised.** `EmbeddingIndex` is written but
   untested, and there is no retrieval quality check.
4. **No real model has been run.** Only `EchoProvider`.
5. **No reference ranking exists yet**, so rank movement has nothing to be
   validated against.

## What to work on next

Roughly in order. Confirm before starting anything not on this list.

1. **Corpus ingestion tooling.** A command that takes source text and produces
   properly split, correctly located chunks. Getting locators right matters more
   than volume: `pipeda:principle-4.7-safeguards` is checkable, `pipeda:chunk-12`
   is not. Add tests for the splitter against tricky headings.
2. **Expand the synthetic organization**, ideally with a generator plus a
   hand-curated core, so asset properties stay internally consistent
   (a public marketing site must not hold sensitive personal data).
3. **Retrieval quality check.** A small set of hand-written queries with the
   chunks that should come back, so retrieval can be judged before any factor
   output is trusted. Compare keyword against embedding.
4. **First real run** against a local model through Ollama. Expect schema
   failures and unsupported citations at first; those are data, so log them.
5. **Consistency experiment**: 5+ repeats per finding, report via
   `evaluation.consistency`.
6. **Implement the reference ranking workflow**: a CSV or YAML of hand-ranked
   findings with written reasons, plus loader and comparison.

## Conventions

- Python 3.10+, type hints throughout, `from __future__ import annotations`.
- Pydantic v2 for anything crossing a boundary.
- Comments explain *why*, especially where a choice defends a research claim.
  Do not add comments restating what the code does.
- Keep heavy dependencies optional. The core pipeline and all tests must run
  with only pydantic, requests and pyyaml.
- Tests must not touch the network. Cache fixtures instead.
- Writing style for docs, comments and commit messages: plain, direct, no em
  dashes, no marketing tone.

## Things that are not wanted

- A web UI, a dashboard, or a REST API. The output is a ranked list and a report.
- Async, multiprocessing, or performance work. The dataset is tiny and clarity
  is worth more than speed.
- Swapping the hand-set weights for learned ones as the default. The learned
  variant is an experiment to compare against, not the shipping design.
- Automatic remediation, patch suggestion, or anything acting on a finding. This
  is decision support for a human analyst.
- Silently handling an error that should be visible. A factor that cannot be
  scored should be flagged and surfaced, not defaulted to `none`.

## Open questions

Do not resolve these unilaterally; they are for the supervisor.

1. Does `regulatory_exposure` need a separate binary "reporting duty engaged"
   flag alongside the four-level scale?
2. The synthetic org is an Ontario healthcare provider, so PHIPA is arguably in
   scope alongside PIPEDA. Undecided.
3. Second rater coverage: a subset, or the whole reference set?

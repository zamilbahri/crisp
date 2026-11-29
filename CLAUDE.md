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
   evidence ID that was never retrieved is flagged, not scored. Two facts are
   also citable, appended to every prompt rather than retrieved:
   `asset:<asset_id>` (the inventory record) and `nvd:<cve_id>` (the CVE
   description). A rating citing only facts is supported but has no legal
   grounding, so the audit reports it as a separate facts-only rate. Facts are
   added only after retrieval succeeds, so they can never ground a rating alone.
4. **Each factor may only cite its own sources.** See `FACTOR_SOURCES` in
   `retrieval.py`. This stops a privacy rating being justified by a CSF control.
   The fact sources (`FACT_SOURCES` in `models.py`) are the one exception:
   either factor may cite them, and only for its own finding.
5. **Retrieval is narrowed to the org's `in_scope_frameworks`.** See
   `sources_for()`. An out-of-scope citation resolves to real text, so the audit
   cannot catch it. Only scope can. But nothing validates the field itself
   against the organization's jurisdiction and sector, and it works at
   framework granularity, so it cannot express that a framework reaches some
   data subjects in an organization and not others. Both gaps are the
   project's most important limitation; see the citation-failure categories
   below.
6. **Prompts are versioned, never edited in place.** Results reference the
   version that produced them. `regulatory_exposure_v1.md` still contains a dead
   `iso_27001:` example citation and is kept only as a record. Do not run v1 for
   regulatory results. v2 shows real, resolvable corpus IDs as examples; it
   produced pilot-v3, which backs the presentation. v3 uses unresolvable
   placeholders such as `nist_csf:<subcategory-id-here>` and is a documented
   negative result (pilot-v4, see Current state). `RunConfig.prompt_version`
   defaults to v2. The placeholder test checks every version from v3 on by
   name, not the default.
7. **Temperature 0, seed fixed, every feed response cached.** Cached is not
   frozen: KEV and EPSS expire after 24 hours (`_read_cache(max_age_hours=24)`),
   so runs on different days silently use different feeds. 31 of 52 EPSS
   scores changed between pilot-v2 and pilot-v3. A result is tied to its feed
   only by a snapshot under `data/cache/snapshot_*`, taken with
   `freeze_snapshot()` and not `crisp fetch --freeze`, which refreshes first.
   Note that a seed
   does not pin output across different hardware: one factor value changed
   between a CPU and a GPU run of identical config. In pilot-v2 and pilot-v3
   every unstable finding differed in run 1 only, with identical inputs; runs
   2 to 5 were 52/52 identical in both. `cmd_run` makes one discarded
   warm-up extraction per factor before run 1. **It did not remove the
   effect:** pilot-v4 still had one finding (F-0037) differ in run 1 only, and
   runs 2 to 5 were again 52/52. The cause is not a single cold call, and
   remains unexplained. Inputs are identical across runs. The report prints
   consistency with and without run 1; report both.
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
  instead of 10.0. The fix preferred NVD's Primary entry, and then NVD
  retagged its own v3.1 scoring as Secondary for Zerologon and ProxyLogon,
  so the vendor scores came back (5.5 and 9.1, against 9.8). Both pilot-v2
  and pilot-v3 recorded them. CVSS is not in the composite or the EPSS+KEV
  baseline, so their ranks are unaffected; `rank_by_cvss` and
  `chaining_baseline` were, and any output of theirs from those runs is
  stale. Found while building the reference worksheet.
  `parse_cvss` now keys on the source, not the tag.
- The citation metric divided factor-claims by findings and printed it under a
  citation label, reporting 6% as 19%.
- A `scope` parameter was accepted by `extract_factor` and never passed through,
  so the filter was dead code behind a green test suite.
- When a factor had no in-scope source, `sources_for` returned `[]` and the
  index read an empty list as "no filter", searching every source including
  out-of-scope ones. The pilot never hit it because both its frameworks are in
  scope. Found and fixed while adding citable facts.
- Few-shot example identifiers fail silently in both directions.
  - **Examples that resolve hide copying.** The v2 prompts showed real corpus
    IDs. The model copied them, and where the copied chunk happened to be
    retrieved the citation passed the audit while being ungrounded for that
    query. pilot-v2's three "retrieval gaps" and 5 of pilot-v3's 9 bad
    citations were this.
  - **Placeholders make copying visible but cost rating quality.** Prompt v3
    (pilot-v4) used `nist_csf:<subcategory-id-here>`. Copied placeholders were
    caught (5), but invented IDs in CSF 1.1 and SP 800-53 format rose from 3
    to 10, and privacy above `none` on assets with no personal data rose from
    6 to 11 of 23. Those wrong ratings cite real retrieved law and pass the
    audit. A visible failure was traded for an invisible one.
  - Cause of the second is unattributed: v3 also added a sentence telling the
    model to replace the placeholders, which confounds it. Prefer the visible
    failure. `test_prompt_examples_cite_unresolvable_placeholders` checks the
    prompt version in use, prose included.
- A privacy rating can contradict the asset record while citing real law,
  and the citation audit cannot see it. `privacy_without_personal_data()`
  checks ratings against the record, live as a flag and on replay via
  `crisp report --org`. Replayed: pilot-v2 5/23, pilot-v3 6/23, pilot-v4
  11/23. A flag is a disagreement, not a verdict: on pilot-v3 it surfaced an
  inconsistent inventory. AD-001's function is "authentication for all
  staff" (staff names and identifiers) but it is classed internal and
  confidential, while IDP-001, which also authenticates staff, is classed
  personal. The inventory loses that one. The rationales still relabel the
  data classes rather than reasoning from the function, and VPN-001 is a
  weaker case left unresolved.
- The KEV and EPSS cache expires after 24 hours, so two pilots described as
  using the same feed did not: 31 of 52 EPSS scores changed between pilot-v2
  and pilot-v3. Found only by diffing the recorded imported signals.
- **Citation failures come in three categories, and only two are caught.**
  1. The ID does not resolve to any corpus chunk. The audit catches it.
  2. The ID resolves but was not retrieved for that query. The audit catches
     it.
  3. The ID resolves, was retrieved, and the text is real, but the statute
     does not apply to this organization or this data subject. Nothing
     catches it.

  The finding is that the method cannot tell whether a statute applies, not
  a conclusion about PIPEDA. Category 3 has two levels, both on the
  author's reading of the statutes and not legally reviewed:
  - (a) Framework level. pilot_org's `in_scope_frameworks` includes PIPEDA.
    On the author's reading of SOR/2005-399, PIPEDA is inapplicable to an
    Ontario health information custodian for every finding; the reference
    rubric reasons from PHIPA. Nothing validates that field against
    jurisdiction and sector, so it propagated into all 260 privacy ratings
    in pilot-v3 (the privacy corpus is entirely PIPEDA or PIPEDA-derived:
    the Act, SOR/2018-64, OPC guidance). 200 cite that corpus and all 200
    pass the audit; 60 cite only facts. Worked example: AD-001, whose three
    privacy ratings cite PIPEDA s. 10.1 and OPC guidance, all resolved and
    retrieved.
  - (b) Data-subject level. Even with the framework set correct,
    applicability can vary by data subject within one organization (patients
    but not staff), and per-framework retrieval cannot express that. Stays
    uncatchable after (a) is fixed. No worked example yet: AD-001 belongs to
    (a), and (b) needs a case where the framework is correctly in scope.

  VPN-001 is unresolved: whether its ratings are defensible at all is open.
- The KEV privacy override comment said "internet-facing" while the code
  checked no exposure. The code was right (Zerologon on an internal domain
  controller should qualify); the comment was fixed.
  Most of the tests encode an invariant rather than checking a function,
  because each of the above already happened once. **When adding a feature, ask
  what its silent failure mode is and write that test.**

## Code map

    src/crisp/
      models.py       Pydantic schemas. FactorValue has no score field (inv. 1).
      config.py       Paths, RunConfig (model, prompt version, retrieval_k,
                      repeats, weight preset and the four weights,
                      criticality method, cite_facts). WEIGHT_PRESETS
                      (default 65/35, parity 50/50), block_weights(). A
                      preset label that disagrees with the weights raises.
                      Anything that changes results belongs here. Loads .env.
      sources.py      NVD, EPSS, KEV clients. Atomic cache writes, damaged
                      entries treated as a miss, empty records never cached.
                      parse_cvss prefers NVD's own scoring (by source).
      corpus.py       Loads data/corpus/<source>/*.md, splits on headings.
                      is_source_file() skips README/NOTES/underscore files so a
                      note can never become citable evidence.
      retrieval.py    KeywordIndex (BM25-ish, zero deps) and EmbeddingIndex
                      (optional extra, UNTESTED). FACTOR_SOURCES and
                      sources_for() enforce invariants 4 and 5.
      factors.py      The ONLY file that calls an LLM. Prompt assembly,
                      providers, schema validation with retry, citation
                      checking, fact_evidence() and facts_only(). NUM_CTX set
                      explicitly.
      scoring.py      composite(), hits_override(), derive_criticality()
                      (imported, from data classes, record count and
                      exposure), plus baselines: rank_by_cvss, rank_by_epss,
                      rank_by_epss_kev (primary baseline), rank_by_system,
                      chaining_baseline (non-AI decision tree, arXiv:2506.01220).
      evaluation.py   rank_movement, baseline_health (refuses to report movement
                      against a degenerate baseline), consistency, audit
                      (citation, factor, finding and facts-only rates),
                      privacy_without_personal_data, tier_counts, weight_sweep,
                      reference_agreement (tau, rater ties, top-k, pairwise
                      differences with jackknife SEs), reference_orderings.
      cli.py          fetch, corpus-report, demo, run, report, sweep. report
                      warns if rescoring under the recorded config does not
                      reproduce the saved scores, and fills config fields a
                      run predates with the old behaviour (LEGACY_CONFIG).
                      load_reference() reads the hand ranking.

    scripts/
      load_csf.py     CPRT JSON to corpus markdown. Filters withdrawn 1.1
                      subcategories, verifies the 22 canonical categories.
      inspect_run.py  Per-factor rationales and citations from a saved run.
                      --unsupported and --mismatch filters.
      check_signals.py Imported signals behind a saved run, plus a per-term
                      discrimination table.
      make_figures.py The eight presentation figures and figures/FIGURES.md
                      from committed data. Defaults to pilot-v3.
      make_fixture.py Cuts tests/fixtures/pilot-v3-sample.json from a run.
      make_worksheet.py The blind reference worksheet. Without --write it
                      prints only the union size and tie checks.

    prompts/          privacy_exposure_{v1,v2,v3}.md, regulatory_exposure_{v1,v2,v3}.md
    data/org/         sample_org.yaml (8 findings, test fixture)
                      pilot_org.yaml (18 assets, 52 findings, the real sample)
    data/corpus/      193 chunks: pipeda 72, obligations 15, nist_csf 106
    data/reference/   ranking.csv, the hand reference ranking. SHA-256 pinned
                      in tests/test_reference.py; binary in .gitattributes so
                      autocrlf cannot change the hash.
    docs/             reference-rubric.md, reference-worksheet.md,
                      reference-ranking.md (item 7). Commit order is the
                      evidence the rubric predates the worksheet.
    tests/            91 tests, all offline. fixtures/pilot-v3-sample.json is
                      real model output (9 findings x 5 runs, evidence text
                      clipped) so audit tests work on a clean clone.
    outputs/          ignored, except force-added pilot-v3.json and
                      pilot-v3-sweep.json, plus pilot-v2.json (figure 5),
                      live-demo.json, smoke-v2.json and smoke-3b.json
                      (figures 3 and 6)
    data/cache/       ignored, except force-added snapshot_20261127/, the feed
                      state pilot-v3 used (verified: EPSS matches all 52)

## Commands

    uv sync                                     installs dev tools too
    uv run pytest -q                            91 tests, must stay green
    uv run crisp corpus-report                  chunk counts per source
    uv run crisp demo --runs 2                  offline, stub model, no network
    uv run crisp fetch --org <file> --freeze    refresh and snapshot the cache
    uv run crisp run --org <file> --runs 5 --name <name>
    uv run crisp report outputs/<name>.json     replay analysis, no model needed
    uv run crisp report outputs/<name>.json --weights parity
                                                rescore saved factors, no model
    uv run crisp report outputs/<name>.json --org data/org/pilot_org.yaml
                                                adds checks against the asset record
    uv run crisp sweep outputs/<name>.json      impact share 0.00 to 1.00,
                                                writes <name>-sweep.json
    uv sync --extra analysis; uv run python scripts/make_figures.py
    uv run python scripts/inspect_run.py outputs/<name>.json --unsupported
    uv run python scripts/check_signals.py outputs/<name>.json

`crisp report` exists because evaluation code changes more often than
experiments do. Use it to verify a metric change against data recorded earlier
rather than re-running the model and changing both at once.

## Current state

The pipeline runs end to end. **pilot-v3 backs the presentation.** Its run,
sweep and feed snapshot are committed, and `figures/` is generated from them.

**Pilot (`pilot-v2`, 52 findings, 18 assets, 5 runs, llama3.1:8b, 713s):**

- Consistency: 51 of 52 findings identical across all 5 runs, score sd 0.001,
  0 tier flips.
- Citations: 10 of 158 pointed at unretrieved evidence (6%). On inspection:
  4 cited the asset record under a made-up identifier (`WEB-002:data_classes`
  three times, `affected asset: data_classes` once), 2 cited a bare CVE id,
  3 were real chunks not in that query's retrieved set, 1 was a genuine
  fabrication of a withdrawn CSF 1.1 control.
- Tiers: critical 10, high 7, medium 17, low 18. 10 findings hit the KEV
  privacy override.
- Rank movement vs EPSS+KEV: tau 0.733, mean shift 5.8 places, 3 of top 5
  entered. 18 of 52 in KEV, so the baseline is no longer degenerate.
- Mean confidence 0.78.

**Pilot (`pilot-v3`, same findings and org as pilot-v2 but a newer EPSS feed
(31 of 52 scores changed), data-derived criticality, citable facts, prompt v2,
5 runs, 754s on RTX 3080).** Scored under both presets from the one run
(`crisp report --weights parity`, `crisp sweep`).

| | v2 65/35 | v3 65/35 | v3 parity |
|---|---|---|---|
| Kendall tau vs EPSS+KEV | 0.733 | 0.685 | 0.652 |
| Mean shift / top-5 entered | 5.8 / 3 | 6.3 / 3 | 7.1 / 4 |
| Non-KEV above lowest KEV | 4 | 2 | 13 |
| Override findings | 10 | 11 | 11 |
| Tiers c/h/m/l | 10/7/17/18 | 11/6/17/18 | 11/2/23/16 |
| Identical across 5 runs / tier flips | 51/52 / 0% | 49/52 / 2% | same |
| Unsupported citations | 10/158 | 9/173 | same |
| Facts-only ratings | 0/104 | 12/104 | same |
| Mean confidence | 0.78 | 0.84 | same |

- 19 factor values changed v2 to v3. The prompt input changed only in the
  evidence block (facts appended), but the EPSS feed also changed, so v2 to v3
  rank movement mixes three things: criticality, factor values and EPSS.
  Criticality alone, rescoring v2's factors on v2's EPSS, gives tau 0.716.
- All 6 asset and CVE bad citations cleared. The 9 remaining are all CSF: 5
  cite `pr.ps-02-platform-security` or `id.ra-01-risk-assessment`, which are
  exactly the example citations in `regulatory_exposure_v2.md`. The model is
  copying the prompt example, not hitting a retrieval gap. The same holds for
  pilot-v2: its 3 "retrieval gaps" were `pr.ps-02` twice and
  `section-10.1-7-definition-of-significant-harm`, the privacy prompt's
  example. 4 are fabricated or malformed ids (`pr.ac-01-asset-management`, a
  withdrawn 1.1 control again; `pr.ds-01`, truncated; `id.sa-04-...`;
  `pr.ds-01-protection-against-malicious-code`). Excluding the traced echo,
  model citation errors are 4/173 (2.3%).
- Privacy above `none` on assets classed without personal data: 6/23, on
  AD-001 (3) and VPN-001 (3). 4 are KEV findings and trigger the override.
  For AD-001 this is a model/inventory disagreement the inventory loses (see
  the silent-failure entry); VPN-001 is unresolved. Neither the run, the
  inventory nor the fixture was changed: the inconsistency is more useful
  documented than removed. Stated in figures/FIGURES.md as a caveat on
  figures 1 and 2.
- Regulatory exposure never reaches `severe` (0 of 260 ratings); privacy does
  35 times. The regulatory scale has three working levels in this sample.
- The 12 facts-only ratings are all privacy `none` on assets with no personal
  data (DEV-001, LAB-003, one API-001). Facts-only on `none` is legitimate
  reasoning. Facts-only above `none` would be a legal conclusion with no legal
  basis; it gets its own flag (`facts_only_above_none`) and audit count. 0 here.
- Consistency: 49/52 across all 5 runs, 52/52 across runs 2 to 5. pilot-v2:
  51/52 and 52/52. Every disagreement was in run 1.
- Sweep: non-KEV findings above the lowest KEV sit at 2 for impact share 0.00
  to 0.40, then jump to 13 at 0.50 and 34 at 1.00. The default sits in a flat
  region; the effect of the weights is a step between 0.45 and 0.55.

**Pilot (`pilot-v4`, prompt v3, warm-up, otherwise as pilot-v3 including
the feed, 724s). Documented negative result; not used for the presentation.**
Run file not committed.

| | v3 (prompt v2) | v4 (prompt v3) 65/35 | v4 parity |
|---|---|---|---|
| Kendall tau | 0.685 | 0.677 | 0.640 |
| Non-KEV above lowest KEV | 2 | 3 | 14 |
| Override findings | 11 | 15 | 15 |
| Identical, all runs / runs 2-5 | 49/52 / 52/52 | 51/52 / 52/52 | same |
| Unsupported citations | 9/173 | 15/186 | same |
| Facts-only ratings | 12/104 | 0/104 | same |
| Mean confidence | 0.84 | 0.89 | same |

**Prompt v3 traded a visible failure for an invisible one.**
- Copying is now visible as intended: 5 of 15 unsupported citations are
  placeholders copied literally (`pipeda:<clause-id-here>`).
- The other 10 are invented IDs in NIST CSF 1.1 or SP 800-53 format
  (`ID.AM-2`, `PR.AC-1`, `PR.DS-5`, `AC-2(1)`). Without a concrete example of
  the corpus locator format, the model falls back on IDs from training data.
  pilot-v3 had 3 such invented IDs (plus one truncated ID).
- Privacy ratings regressed on assets with no personal data. Privacy above
  `none` on those assets: v2 5/23, v3 6/23, v4 11/23. DEV-001 (synthetic,
  `internal` only) went from `none` to `severe` on F-0014 and F-0016, with
  rationales calling internal data "personal information" and citing
  `pipeda:section-10.1-1-report-to-commissioner`. Those citations are real
  and retrieved, so the audit passes them. The 12 correct facts-only `none`
  ratings disappeared and were replaced by legally cited wrong ratings.
- Knock-on: override findings rose from 11 to 15 (KEV plus privacy at
  significant or above), so v4 rank results are partly driven by those
  wrong ratings.
- Confound: v3 changed two things at once, the placeholder examples and an
  added sentence telling the model to replace them with IDs from the evidence
  block. Which one caused the regression is not known.

**Reference ranking (item 7).** Rubric `116d123`, blind worksheet
`02e8fe3`, ranking `8fb6f3e` (remediation-cost clauses removed in
`9549bee`, no rank changed). 20 findings: the union of the system's and the
baseline's top 20 under default weights, which were the same set, so only
order is tested. 18 of 20 in KEV, 14 at EPSS >= 0.99. Single rater, who is
the system's author and had seen the pilot-v3 figures. Computed by
`reference_agreement()`; numbers pinned in `tests/test_reference.py`.

| Ordering | tau | tau-b, rater ties | Top 5 | Top 10 |
|---|---|---|---|---|
| EPSS+KEV baseline | 0.189 | 0.225 | 4/5 | 6/10 |
| Criticality only (impact share 0.00) | 0.389 | 0.411 | 3/5 | 9/10 |
| System default | 0.537 | 0.521 | 3/5 | 9/10 |
| System parity | 0.505 | 0.488 | 2/5 | 9/10 |

- **The reported values are the tie-corrected ones (tau-b, the rater's seven
  tied groups as ties).** The reference contains ties; plain tau ignores
  them and is kept for the record only.
- Differences, each with its own leave-one-finding-out jackknife SE,
  computed with the same metric as the difference. The direct baseline to
  system-default row is jackknifed directly, not derived from the two
  steps, which are dependent. No p-values.

  | Difference | tau-b | SE | Diff / SE | plain tau | SE | Diff / SE |
  |---|---|---|---|---|---|---|
  | System default minus baseline | +0.296 | 0.240 | +1.23 | +0.347 | 0.236 | +1.47 |
  | Criticality only minus baseline | +0.186 | 0.182 | +1.02 | +0.200 | 0.180 | +1.11 |
  | System default minus criticality only | +0.110 | 0.114 | +0.96 | +0.147 | 0.109 | +1.36 |
  | System default minus system parity | +0.033 | 0.030 | +1.11 | +0.032 | 0.028 | +1.11 |

  In tau-b every difference over the baseline or criticality is positive
  and every two-SE interval crosses zero. The null-independence SE of a
  single tau at n=20 is not the SE of a difference between two dependent
  taus and must not be used to judge it.
- **n=20 only.** The eight findings in the insertion worksheet
  (`outputs/reference-worksheet-movers.md`, committed blank in `824ee4a`)
  were selected as the largest rank movers, for maximum disagreement.
  Pooling them would bias tau, so no 28-item tau is computed and
  `reference_agreement.png` is fixed at n=20 (`AGREEMENT_N` in
  `make_figures.py` refuses anything else). Their ranking speaks only to
  where those eight sit, not to overall agreement.
- Agreement across impact shares: 0.389 at 0.00, 0.463 at 0.05, 0.516 at
  0.10, 0.547 at 0.15, then between 0.495 and 0.568 from 0.15 to 1.00. The
  impact term behaves as a switch rather than a dial. This is separate from
  the weight sweep, which measured rank movement against the baseline, and
  does not confirm it.
- The rubric reasoned from PHIPA and the system from PIPEDA, and they still
  agreed at 0.537. With regulatory exposure never reaching `severe` in 260
  ratings, this suggests the scored factors do coarse work and the ordering
  is robust to the statute being wrong.
- Largest disagreements trace to criteria the system has no input for:
  VPN-001 (reference 1 and 2, system 10 and 11) on blast radius, and
  F-0048, F-0010, F-0011 on exploit preconditions and isolation.
- The rater's inventory note: VPN-001 carries both a FortiOS and a Pulse
  Connect Secure finding, so either it is two gateways or one finding is
  mapped to the wrong asset.

  **Comparisons already run:**

- llama3.2:3b on identical inputs (`smoke-3b.json` against `smoke-v2.json`):
  7 of 16 factors ungrounded, 7 schema failures, 4 of 11 citations
  unsupported (36%; the 50% recorded earlier was 4 bad ratings over 8
  findings, the same metric error as 6%-as-19%), confidence 0.41, and it rated 142,000 records of
  personal data as `none` privacy exposure. Only 1.6x faster. 8b is justified.
- CPU 197s per finding, RTX 3080 5.0s per finding. Prefill-dominated.

## Known problem: the aggregation undoes the factors

The main open defect, visible in the pilot output. Row 12 is a DoS on a public
marketing site with no personal data, scored 0.700 `high`. Row 35 is a
vulnerability on the clinical records database holding 310,000 sensitive
records, scored 0.200 `low`.

The factors were not wrong. Two aggregation causes. After both fixes the
public-site DoS (F-0012) sits at #17, 0.453 `high`, and the clinical database
finding (F-0017) at #29, 0.222 `medium`, in pilot-v3; at parity they are #20
and #28. Narrowed, not reversed: a KEV DoS on a public site still outranks
the clinical database under both weightings.

1. **`asset_criticality` was `network_exposure` renamed** (`{internet: 5,
   partner: 4, internal: 3, isolated: 1}`), never reading `record_count` or
   `data_classes`. Fixed for pilot-v3 by `derive_criticality()`; the old
   lookup survives as `criticality="network_exposure"`.
2. **Structural weight ceiling.** `w_epss + w_kev = 0.65` against
   `w_privacy + w_regulatory = 0.35`. A KEV finding floors at 0.645 with both
   factors at `none`; a low-EPSS non-KEV finding ceilings at 0.361 with both at
   `severe`. The factors cannot cross KEV status.
   Fixing (1) alone does not solve (2): it moves that finding from 0.200 to 0.244,
   still under the `high` cut. They are separate problems.

## What to work on next

In order.

1. **Done.** `asset_criticality` derived from data classes, record count and
   exposure (`derive_criticality()`). Points: data (public/internal 0,
   confidential 1, personal 2, sensitive_personal 3) + volume (>=100k 2, >=10k
   1, else 0; unknown count with personal data is 1 and flagged) + exposure
   (internet 2, partner/internal 1, isolated 0), banded 0..7 onto 1..5. No
   pilot asset reaches 5, so the top multiplier is 0.909 and scores shrink
   against absolute tier cuts: compare ranks, not tier counts, across this
   change. Stated limitations: no control-plane notion (AD-001 scores 2), and
   data sensitivity is partly double-counted with the privacy factor.
2. **Done.** Asset record and CVE description citable as `asset:<id>` and
   `nvd:<cve>`. Can address at most 6 of the 10 pilot-v2 bad citations (4
   asset, 2 CVE), and only if the model adopts the identifiers. The facts-only
   rate is reported beside the citation rate as the guard against reading the
   drop as better grounding.
3. **Done.** Presets `default` (65/35) and `parity` (50/50, within-block ratios
   held at 45:20 and 20:15, so only the block balance changes). `crisp report
   --weights` and `crisp sweep` rescore saved factor values. **Do not simply
   retune the weights to get a better result.** The dependence on the weights
   is a finding to report, not a choice to hide. Override findings stay
   critical under every weighting, which dampens the measured effect; the
   count is reported alongside.
4. **Done.** One 5-repeat run (pilot-v3) scored under both presets and the
   full sweep. The weights never reach the model, so two model runs would
   only add run-to-run model variation to the weight comparison.
5. **v1 vs v2 prompt comparison.** Never run. About 45 minutes of compute, no
   code. Privacy only: regulatory v1 carries a dead citation (invariant 6).
   Both carry resolvable example IDs, so copying is invisible in both and the
   comparison is about rating quality only.
6. **Done.** Figures generated from pilot-v3 by `scripts/make_figures.py`.

Open decisions, not yet acted on:

- Freeze the feed per run: record the snapshot a run used in its config, so
  the 24-hour expiry cannot change inputs between runs unnoticed.
- The run-1 disagreement is unexplained and the warm-up did not fix it.
7. **Done.** Reference ranking; results under Current state.
8. **Statute applicability (future work, the main limitation).** Two
   levels, matching the citation-failure entry. (a) Validate
   `in_scope_frameworks` against the organization's jurisdiction and sector,
   and add the operative statute (PHIPA for this org) to the corpus, then
   re-run privacy: the direct test of whether the statute changes the
   ratings. Check licensing of the statute text first. (b) Record
   data-subject categories on each asset (patients, staff, public) and
   narrow retrieval by framework and data subject together. Both need a
   statement of what each framework covers, written from the statute,
   ideally checked by someone qualified.
9. **Embedding retriever vs keyword. Deprioritised.** `EmbeddingIndex` exists
   and is untested. Its original motivation, 3 of 10 pilot-v2 bad citations as
   retrieval gaps, did not hold up: they were the prompt's example IDs echoed
   back, fixed by prompt v3. What remains is a weaker, honest motivation:
   keyword retrieval depends on hand-translated query vocabulary
   (`DATA_CLASS_TERMS`, `IMPACT_PATTERNS` in `factors.py`), and an embedding
   retriever would test whether that translation matters. Only worth doing if
   a prompt-v3 run still shows real chunks cited outside the retrieved set.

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
   Makes the weight ceiling visible: as built, the smallest EPSS+KEV block on
   a KEV finding (0.41) exceeds the largest factor contribution (0.27).
3. `epss_saturation.png` — EPSS score per finding, KEV and non-KEV
   distinguished. Shows the saturation cluster near 1.0 and why the baseline
   could not order the first sample.
4. `consistency.png` — heatmap, findings on one axis and the 5 runs on the
   other, cell colour by factor value. One panel per factor. As built, the
   columns that differ across runs are outlined and labelled, since the
   exception is what the figure is about.
5. `citation_audit.png` — as built: unsupported citations by cause, grouped
   pilot-v2 against pilot-v3, so the asset-record and CVE categories read as
   going from 4 and 2 to 0. "Copied prompt example" is its own category (5 of
   pilot-v3's 9), so model errors (4/173) are separable. Only the asset and
   CVE change is attributable to code; the runs also differ in EPSS feed.
6. `model_comparison.png` — grouped bars, 8b vs 3b: ungrounded factors, schema
   failures, unsupported citation rate, mean confidence. Different units, so
   small multiples. As built, labelled with its sample (8-finding sample org,
   one run each), because its 7% would otherwise read against the pilot's
   2.3%.
7. `weight_sensitivity.png` — from `outputs/<run>-sweep.json`, the full sweep
   of impact share 0.00 to 1.00, not two points. Kendall tau against the
   baseline and non-KEV findings above the lowest KEV finding, per share, with
   default (0.35) and parity (0.50) marked and the override count stated.
8. `reference_agreement.png`: added after the reference ranking. Panel A:
   tie-corrected tau per ordering against the hand reference. Panel B: three
   differences with one- and two-SE jackknife bars and a line at zero.
   About 2.6:1 to share a slide with text; no caption inside, the slide
   carries n=20, single rater, order only. Fixed at n=20; never redrawn for
   a larger set.
   **Also write `figures/FIGURES.md`**: one short section per figure giving what it
   shows, the exact numbers in it, and the single sentence it supports. The
   presentation author needs those values to write slide text without re-reading
   raw JSON.

## Conventions

- Python 3.10 (what `uv run` resolves; `requires-python >=3.10`), so no
  3.11+ syntax. Type hints throughout, `from __future__ import annotations`.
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

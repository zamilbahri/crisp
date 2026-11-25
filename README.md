# CRISP

Grounded LLM scoring of **privacy exposure** and **regulatory exposure** for
vulnerability prioritization.

CIS\*6560 Cybersecurity Project, University of Guelph MCTI.
Zamil Bahri, supervised by Dr. Dilli Prasad Sharma.

## What this does, and what it deliberately does not

Severity and exploitation likelihood are **imported, not predicted**. CVSS comes
from NVD, exploitation likelihood comes from EPSS and the CISA KEV catalog. The
literature already does both better than a one-semester project could.

The project scores the two factors nobody in the reviewed literature scores:

| Factor | Grounded in |
|---|---|
| Privacy exposure | PIPEDA, GDPR, the asset's data classification, breach notification duties |
| Regulatory and compliance exposure | NIST CSF 2.0 subcategories, breach notification duties |

**Research question.** Can a retrieval-grounded LLM assign consistent,
evidence-backed privacy and compliance exposure ratings, and does adding them to
an EPSS plus KEV ranking change which vulnerabilities reach the top of the list?

Both halves matter. If the ratings are not consistent, the tool is not usable. If
they are consistent but never move the ranking, the finding is that these factors
do not affect prioritization, and that is a reportable result.

## The one design rule

**The LLM never produces a score.** It fills in two factor values, each with a
confidence, a one-sentence rationale, and citations to retrieved evidence. A
separate deterministic function in `scoring.py` turns those into a number. Same
input, same score, every time.

Everything in `scoring.py` and `evaluation.py` is a pure function. If you find
yourself wanting a model call in either file, that is the design breaking.

## Layout

    src/crisp/
      models.py       Pydantic schemas. Invalid factor output is rejected, not scored.
      config.py       Paths and RunConfig. Every setting that affects results.
      sources.py      NVD, EPSS, KEV clients with on-disk caching.
      corpus.py       Regulatory corpus loader. Clause-level chunks with stable locators.
      retrieval.py    Keyword index (no deps) and embedding index (optional extra).
      factors.py      The only place an LLM is involved. Prompts, providers, validation, retry.
      scoring.py      Aggregation, the four baselines, the chaining decision tree.
      evaluation.py   Rank movement, consistency, explanation audit.
      cli.py          fetch, corpus-report, demo, run.
    prompts/          Versioned prompt files. Changing one means a new version, not an edit.
    data/org/         The synthetic organization.
    data/corpus/      The regulatory corpus. See its README.
    tests/

## Quick start

    python -m venv .venv && source .venv/bin/activate
    pip install -e ".[dev,analysis]"
    cp .env.example .env
    make test
    make demo

`make demo` runs the whole pipeline offline with a stub model and placeholder
signals, so the wiring is testable with no API key and no network. **Nothing
from the demo is a result.** It exists so the pipeline never sits broken.

For a real run you need: a populated `data/corpus/`, a model
(`ollama pull llama3.1:8b`), and `crisp fetch` to pull live data.

    crisp corpus-report          # check no source is empty
    crisp fetch --freeze         # snapshot KEV and EPSS for reproducibility
    crisp run --runs 5 --name pilot

## Reproducibility rules

1. **Cache everything from the feeds.** NVD and EPSS change daily. A result you
   cannot re-derive is a result you cannot defend. `crisp fetch --freeze` writes
   a dated snapshot.
2. **Version prompts, never edit them.** `privacy_exposure_v1.md` becomes
   `_v2.md`. Results reference the version that produced them.
3. **Temperature zero, seed fixed.** Any variation observed is a property of the
   model, not of the sampling settings. That is what makes the consistency
   numbers mean anything.
4. **Record the RunConfig with every result set.** `crisp run` does this
   automatically.
5. **Never report numbers from a stub or offline run.** The demo prints a
   reminder for a reason.

## Where this is going

Weeks refer to the Fall 2026 work plan.

- [x] Week 3: repository, schemas, scoring, evaluation harness, offline demo
- [ ] Week 4: expand `sample_org.yaml` from 6 assets to 40 to 60, with owners,
      data classes and dependencies filled in consistently
- [ ] Week 4: build the real regulatory corpus, starting with PIPEDA Schedule 1
      and the breach reporting provisions. The placeholders must go.
- [ ] Week 5: embedding index, and a retrieval quality check before trusting any
      factor output
- [ ] Week 6: first real end-to-end run against a local model. **M2**
- [ ] Week 7: hand-build the reference set and get a second rater on a subset
- [ ] Week 8: wire up the full baseline comparison including `chaining_baseline`
- [ ] Week 9: main experiments, 5+ repeats per finding for the consistency
      numbers. **M3**
- [ ] Week 10: ablations, manual explanation audit on a sample
- [ ] Weeks 11 to 13: report, reproducibility check, final presentation. **M4**

## Open questions for the supervisor

1. Should privacy and regulatory exposure stay on the same four-level scale, or
   does regulatory exposure need a binary "reporting duty engaged" flag
   alongside the level?
2. Is one rater plus a second opinion on a subset enough, or should the second
   rater cover the whole reference set?
3. The synthetic organization is currently a healthcare provider in Ontario,
   which makes PIPEDA and PHIPA both relevant. Is PHIPA in scope or out?

# Regulatory corpus

One directory per source. Drop markdown or plain text in, split by heading, one
clause or control per heading. The heading becomes the citation locator, so
write them the way you want them cited.

    ## Principle 4.7 Safeguards
    Personal information shall be protected by security safeguards...

becomes citation ID `pipeda:principle-4.7-safeguards`.

Sources to build, in priority order:

1. `pipeda/` — Schedule 1 principles, breach of security safeguards provisions,
   and the Ontario health-sector overlay (PHIPA) if scope allows.
2. `obligations/` — notification thresholds and reporting timelines, pulled
   from the statutes and the OPC guidance. Small but load-bearing.
3. `nist_csf/` — subcategory identifiers and outcome statements. Loaded via
   `scripts/load_csf.py`; see `nist_csf/_HOW_TO_LOAD.md`.
4. `gdpr/` — Articles 32 to 34 are the ones that matter here.

ISO/IEC 27001 was dropped. The control text is sold per licence and cannot be
redistributed in this repository, and NIST CSF 2.0 is public domain and covers
the same ground for this factor. Decided with the supervisor.

Check `crisp corpus-report` after each addition. A source with zero chunks is a
factor the model cannot ground, and the pipeline will flag it.

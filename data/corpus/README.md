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
3. `iso_27001/` — Annex A control titles and statements.
4. `nist_csf/` — subcategory identifiers and outcome statements.
5. `gdpr/` — Articles 32 to 34 are the ones that matter here.

Check `crisp corpus-report` after each addition. A source with zero chunks is a
factor the model cannot ground, and the pipeline will flag it.

# NIST Cybersecurity Framework 2.0

Loaded: 106 subcategories, one chunk each, across the 22 CSF 2.0 categories.
Source file was the CPRT JSON export `cprt_CSF_2_0_0_11-23-2026.json`.

To reload or refresh:

1. Go to https://csrc.nist.gov/projects/cprt
2. Open the NIST Cybersecurity Framework (CSF) 2.0 catalogue
3. Download as JSON
4. Then:

       uv run python scripts/load_csf.py --inspect path\to\export.json
       uv run python scripts/load_csf.py path\to\export.json
       uv run crisp corpus-report

Inspect prints the live/withdrawn split and changes nothing. Expect
"live CSF 2.0 subcategories (will be loaded): 106" and "categories
covered: 22 (all canonical)". If either differs, the schema moved and the
converter needs a look before the output is trusted.

## Why the converter filters

The CPRT export is a combined CSF 1.1 + 2.0 catalogue. It carries all 185
subcategories ever defined, including the 79 retired in 2.0, each marked by a
companion `WR-<id>` withdraw_reason element. Loading those would let the model
cite a control that no longer exists, which the citation audit could not catch
because the citation would resolve to a real chunk. The converter drops them
and verifies the surviving categories against the canonical 22.

Implementation examples (363 of them) are also skipped. The subcategory
outcome statement is the unit a control-failure claim should cite, and the
examples would quintuple the chunk count while competing for the same six
retrieval slots.

CSF 2.0 is a US Government work in the public domain, so the control text
itself can live in this repository. This is why CSF replaced ISO/IEC 27001,
whose Annex A text is sold per licence and cannot be redistributed.

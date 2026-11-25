"""Convert the NIST CPRT CSF 2.0 JSON export into corpus markdown.

Usage
-----
    python scripts/load_csf.py --inspect cprt_csf_2_0.json
    python scripts/load_csf.py cprt_csf_2_0.json

Run --inspect first. The CPRT schema is shared across all NIST publications
and its field names have moved between releases, so the inspect pass prints
what is actually in the file and the converter then runs against that rather
than against an assumption.

Output is one markdown file per CSF function (GV, ID, PR, DE, RS, RC) in
data/corpus/nist_csf/, split so that one heading is one subcategory. The
heading becomes the citation locator, exactly as with the PIPEDA sources:

    ## PR.DS-01 Data Security   ->   nist_csf:pr.ds-01-data-security

Subcategories only. CSF also ships implementation examples, which are more
concrete but roughly quintuple the chunk count; with retrieval returning six
passages per factor, adding them would crowd out the clauses that actually
justify a rating. Revisit after the first real run, not before.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = ROOT / "data" / "corpus" / "nist_csf"

FUNCTIONS = {
    "GV": "govern",
    "ID": "identify",
    "PR": "protect",
    "DE": "detect",
    "RS": "respond",
    "RC": "recover",
}

# A CSF subcategory identifier: two-letter function, dot, two-letter category,
# dash, two digits. For example PR.DS-01.
SUBCAT = re.compile(r"^([A-Z]{2})\.([A-Z]{2})-(\d{2})$")

# Field names seen across CPRT releases, most likely first.
ID_KEYS = ("element_identifier", "elementIdentifier", "identifier", "id")
TEXT_KEYS = ("text", "element_text", "description", "statement")
TITLE_KEYS = ("title", "element_title", "name")
TYPE_KEYS = ("element_type", "elementType", "type")


def first(d: dict, keys: tuple[str, ...]) -> str | None:
    for k in keys:
        v = d.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip()
    return None


def unwrap(payload: dict) -> dict:
    """Find the catalogue body.

    The real CPRT download nests it twice: {"response": {"elements": {
    "documents": [...], "elements": [...], "relationships": [...]}}}. Descend
    through single-key wrappers until a dict with an "elements" list appears.
    """
    node = payload
    for _ in range(4):
        if isinstance(node.get("elements"), list):
            return node
        nxt = node.get("response") or node.get("elements")
        if not isinstance(nxt, dict):
            break
        node = nxt
    sys.exit("Could not find an 'elements' list. Run with --inspect and send me the output.")


def load_elements(payload: dict) -> list[dict]:
    return [e for e in unwrap(payload)["elements"] if isinstance(e, dict)]


def load_relationships(payload: dict) -> list[dict]:
    rels = unwrap(payload).get("relationships")
    return [r for r in rels if isinstance(r, dict)] if isinstance(rels, list) else []


# The 22 categories of CSF 2.0, used only to check the withdrawal filter did its
# job. The CPRT export is a combined 1.1 + 2.0 catalogue: it carries all 185
# subcategories ever defined, with the 79 retired in 2.0 marked by a companion
# "WR-<id>" withdraw_reason element. Loading those would let the model cite a
# control that no longer exists, so they are dropped.
CSF_2_0_CATEGORIES = {
    "GV.OC", "GV.RM", "GV.RR", "GV.PO", "GV.OV", "GV.SC",
    "ID.AM", "ID.RA", "ID.IM",
    "PR.AA", "PR.AT", "PR.DS", "PR.PS", "PR.IR",
    "DE.CM", "DE.AE",
    "RS.MA", "RS.AN", "RS.CO", "RS.MI",
    "RC.RP", "RC.CO",
}


def withdrawn_ids(els: list[dict], rels: list[dict]) -> set[str]:
    """Subcategories retired in CSF 2.0.

    Two independent signals, which agree on all 79 in the 2026-11 export: a
    companion element named WR-<id>, and a relationship whose destination is
    such an element. Taking the union means a schema change that breaks one
    signal still leaves the filter working.
    """
    ids = {first(e, ID_KEYS) or "" for e in els}
    by_name = {i for i in ids if i and f"WR-{i}" in ids}
    by_rel = {
        r.get("source_element_identifier", "")
        for r in rels
        if str(r.get("dest_element_identifier", "")).startswith("WR-")
    }
    return {i for i in by_name | by_rel if i}


def inspect(payload: dict) -> None:
    print("top-level keys:", sorted(payload.keys()))
    els = load_elements(payload)
    print(f"elements: {len(els)}")
    if not els:
        return
    print("\nkeys on the first element:")
    for k, v in els[0].items():
        preview = str(v)[:70].replace("\n", " ")
        print(f"  {k:<24} {preview}")
    types = Counter(first(e, TYPE_KEYS) or "(no type field)" for e in els)
    print("\nelement types:")
    for t, n in types.most_common():
        print(f"  {t:<28} {n}")
    hits = [e for e in els if SUBCAT.match(first(e, ID_KEYS) or "")]
    print(f"\nidentifiers matching a subcategory pattern: {len(hits)}")
    for e in hits[:3]:
        print(f"  {first(e, ID_KEYS)}  |  {(first(e, TEXT_KEYS) or '')[:60]}")

    gone = withdrawn_ids(els, load_relationships(payload))
    live = [e for e in hits if (first(e, ID_KEYS) or "") not in gone]
    print(f"\nwithdrawn in 2.0 (will be skipped): {len(hits) - len(live)}")
    print(f"live CSF 2.0 subcategories (will be loaded): {len(live)}")
    cats = {(first(e, ID_KEYS) or "").split("-")[0] for e in live}
    unexpected = sorted(cats - CSF_2_0_CATEGORIES)
    print(f"categories covered: {len(cats)}"
          + (f"   UNEXPECTED: {unexpected}" if unexpected else "   (all canonical)"))


# Dropped from the tail of a trimmed category title so a locator never ends
# on a dangling connective.
STOPWORDS = {"and", "or", "the", "of", "a", "an", "to", "for", "in"}


def short_title(title: str, budget: int = 44) -> str:
    """Trim a category title to fit the 60-character locator slug.

    CSF category names run long ("Identity Management, Authentication, and
    Access Control"), and the slug function truncates hard at 60 characters,
    which cuts mid-word. Trim here, at a word boundary, instead.
    """
    title = title.strip()
    if len(title) <= budget:
        return title
    words: list[str] = []
    used = 0
    for w in title.split():
        if used + len(w) + (1 if words else 0) > budget:
            break
        used += len(w) + (1 if words else 0)
        words.append(w)
    while words and words[-1].strip(",").lower() in STOPWORDS:
        words.pop()
    return " ".join(words).rstrip(",")


def category_titles(els: list[dict]) -> dict[str, str]:
    """Map a category prefix such as 'PR.DS' to its title, for the headings."""
    out: dict[str, str] = {}
    for e in els:
        ident = first(e, ID_KEYS) or ""
        if re.fullmatch(r"[A-Z]{2}\.[A-Z]{2}", ident):
            title = first(e, TITLE_KEYS) or first(e, TEXT_KEYS) or ""
            # Category text is usually "Data Security (PR.DS): ..." — keep the name.
            title = short_title(title.split("(")[0].split(":")[0])
            if title:
                out[ident] = title
    return out


def convert(payload: dict) -> int:
    els = load_elements(payload)
    gone = withdrawn_ids(els, load_relationships(payload))
    cats = category_titles(els)
    by_function: dict[str, list[str]] = defaultdict(list)
    seen: set[str] = set()
    skipped: set[str] = set()  # withdrawn subcategories, for the provenance record
    written = 0

    for e in sorted(els, key=lambda x: first(x, ID_KEYS) or ""):
        ident = first(e, ID_KEYS) or ""
        m = SUBCAT.match(ident)
        if not m or ident in seen:
            continue
        if ident in gone:
            skipped.add(ident)
            continue
        text = first(e, TEXT_KEYS)
        if not text:
            continue
        seen.add(ident)
        func, cat, _ = m.groups()
        if func not in FUNCTIONS:
            continue
        cat_title = cats.get(f"{func}.{cat}", "")
        heading = f"{ident} {cat_title}".strip()
        by_function[func].append(f"## {heading}\n\n{text}\n")
        written += 1

    if not written:
        sys.exit("No subcategories converted. Run with --inspect and check the field names.")

    loaded_cats = {i.split("-")[0] for i in seen}
    unexpected = sorted(loaded_cats - CSF_2_0_CATEGORIES)
    if unexpected:
        print(f"[warn] categories outside CSF 2.0 were loaded: {unexpected}\n"
              "       The withdrawal filter may have missed something. Check before citing.",
              file=sys.stderr)

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for func, blocks in sorted(by_function.items()):
        path = OUT_DIR / f"{func.lower()}-{FUNCTIONS[func]}.md"
        path.write_text("\n".join(blocks), encoding="utf-8")
        print(f"{path.relative_to(ROOT)}  {len(blocks)} subcategories")

    (OUT_DIR / "provenance.yaml").write_text(
        "# Not loaded by the corpus reader: it only reads .md and .txt.\n"
        "source: NIST Cybersecurity Framework (CSF) 2.0\n"
        "retrieved_from: https://csrc.nist.gov/projects/cprt  (CPRT, JSON export)\n"
        "licence: >\n"
        "  US Government work, not subject to copyright in the United States.\n"
        "  NIST publications are in the public domain.\n"
        "files:\n"
        "  '*.md': One file per CSF function, split to subcategory level.\n"
        "omitted: >\n"
        "  Functions, categories and implementation examples. Only subcategories\n"
        "  are loaded: the outcome statement is the unit a control-failure claim\n"
        "  should cite, and the examples would roughly quintuple the chunk count\n"
        "  while competing for the same six retrieval slots.\n"
        "omitted_withdrawn: >\n"
        f"  {len(skipped)} subcategories retired in CSF 2.0 (carried in the CPRT export\n"
        "  as combined 1.1 + 2.0 content, marked by WR-<id> elements) are not loaded.\n"
        "  Citing a withdrawn control would be a factual error.\n"
        f"chunks: {written}\n",
        encoding="utf-8",
    )
    print(f"\n{written} subcategories written. Now run: crisp corpus-report")
    return written


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("json_file", type=Path, help="CPRT JSON export for CSF 2.0")
    ap.add_argument("--inspect", action="store_true",
                    help="print the file's structure and exit, changing nothing")
    args = ap.parse_args()

    payload = json.loads(args.json_file.read_text(encoding="utf-8"))
    if args.inspect:
        inspect(payload)
    else:
        convert(payload)


if __name__ == "__main__":
    main()

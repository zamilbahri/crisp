"""The regulatory corpus: the text the two factors are grounded in.

This is the part of the project that is genuinely mine rather than imported, so
it is worth building carefully. Each source is split into clause-level chunks
with a stable locator, because a citation to "PIPEDA" is useless and a citation
to "PIPEDA Schedule 1, Principle 4.7" is checkable.

Drop plain-text or markdown files into data/corpus/<source>/ and run
`crisp build-index`. One clause or subsection per heading.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from .config import CORPUS
from .models import Evidence

# Sources the privacy and regulatory factors are allowed to cite.
SOURCES = {
    "pipeda": "Personal Information Protection and Electronic Documents Act",
    "gdpr": "General Data Protection Regulation (EU) 2016/679",
    "nist_csf": "NIST Cybersecurity Framework 2.0",
    "iso_27001": "ISO/IEC 27001:2022 Annex A controls",
    "obligations": "Breach notification duties and reporting thresholds",
}

HEADING = re.compile(r"^(#{1,4})\s+(.*)$")

# Notes-to-self that live alongside the source text but must never become
# citable chunks. A file is skipped if its stem starts with an underscore or
# matches one of these names. This rule exists because an ISO placeholder file
# reading "Replace this with the real control text" was briefly retrievable as
# evidence, which is the most embarrassing failure this corpus could have.
NON_SOURCE_STEMS = {"readme", "notes", "todo", "index"}


def is_source_file(path: Path) -> bool:
    if path.suffix.lower() not in {".md", ".txt"}:
        return False
    stem = path.stem.lower()
    return not (stem.startswith("_") or stem in NON_SOURCE_STEMS)


@dataclass
class Chunk:
    source: str
    locator: str
    heading: str
    text: str

    @property
    def evidence_id(self) -> str:
        return f"{self.source}:{self.locator}"

    def to_evidence(self) -> Evidence:
        return Evidence(
            evidence_id=self.evidence_id,
            source=self.source,
            locator=self.locator,
            text=self.text,
        )


def _slug(text: str) -> str:
    s = re.sub(r"[^a-zA-Z0-9.\s-]", "", text).strip().lower()
    return re.sub(r"\s+", "-", s)[:60]


def split_markdown(source: str, path: Path) -> list[Chunk]:
    """Split one document on headings. Each section becomes one citable chunk."""
    chunks: list[Chunk] = []
    heading, buf = path.stem, []

    def flush() -> None:
        body = "\n".join(buf).strip()
        if body:
            chunks.append(
                Chunk(source=source, locator=_slug(
                    heading), heading=heading, text=body)
            )

    for line in path.read_text(encoding="utf-8").splitlines():
        m = HEADING.match(line)
        if m:
            flush()
            heading, buf = m.group(2).strip(), []
        else:
            buf.append(line)
    flush()
    return chunks


def load_corpus(root: Path | None = None) -> list[Chunk]:
    """Load every chunk from data/corpus/<source>/*.md|txt."""
    root = root or CORPUS
    out: list[Chunk] = []
    for source_dir in sorted(p for p in root.iterdir() if p.is_dir()):
        source = source_dir.name
        if source not in SOURCES:
            # Still usable, but flag it so citations stay to known sources.
            print(
                f"[corpus] warning: unregistered source directory '{source}'")
        for f in sorted(source_dir.glob("*")):
            if is_source_file(f):
                out.extend(split_markdown(source, f))
    return out


def coverage_report(chunks: list[Chunk]) -> dict[str, int]:
    """Chunks per source. Run this before trusting any retrieval result:
    an empty source is a factor the model cannot ground."""
    counts = {s: 0 for s in SOURCES}
    for c in chunks:
        counts[c.source] = counts.get(c.source, 0) + 1
    return counts

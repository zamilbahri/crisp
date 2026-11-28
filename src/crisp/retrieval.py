"""Retrieval over the regulatory corpus.

Two backends. The keyword one has no dependencies and always works, which keeps
the pipeline runnable and testable offline. The embedding one is the real thing
and needs the `retrieval` extra installed.

Deliberate design note, from ProveRAG: retrieved passages are summarized per
factor before they reach the model, rather than being pasted in whole. More
retrieved text is not automatically better.
"""

from __future__ import annotations

from collections.abc import Iterable

import math
import re
from collections import Counter
from dataclasses import dataclass

from .corpus import Chunk

TOKEN = re.compile(r"[a-z0-9]+")


def _tokens(text: str) -> list[str]:
    return TOKEN.findall(text.lower())


@dataclass
class Hit:
    chunk: Chunk
    score: float


class KeywordIndex:
    """BM25-ish scoring. Good enough for development and for unit tests."""

    k1 = 1.5
    b = 0.75

    def __init__(self, chunks: list[Chunk]):
        self.chunks = chunks
        self.docs = [_tokens(f"{c.heading} {c.text}") for c in chunks]
        self.lengths = [len(d) for d in self.docs]
        self.avg_len = (sum(self.lengths) / len(self.lengths)) if self.lengths else 0.0
        self.freqs = [Counter(d) for d in self.docs]
        self.df: Counter[str] = Counter()
        for d in self.docs:
            self.df.update(set(d))
        self.n = len(chunks)

    def search(self, query: str, k: int = 6, sources: list[str] | None = None) -> list[Hit]:
        q = _tokens(query)
        hits: list[Hit] = []
        for i, chunk in enumerate(self.chunks):
            # `is not None`, not truthiness: an empty list means no source is in
            # scope, and must return nothing rather than search everything.
            if sources is not None and chunk.source not in sources:
                continue
            score = 0.0
            for term in q:
                tf = self.freqs[i].get(term, 0)
                if not tf:
                    continue
                idf = math.log(1 + (self.n - self.df[term] + 0.5) / (self.df[term] + 0.5))
                denom = tf + self.k1 * (
                    1 - self.b + self.b * (self.lengths[i] / (self.avg_len or 1))
                )
                score += idf * (tf * (self.k1 + 1)) / denom
            if score > 0:
                hits.append(Hit(chunk=chunk, score=score))
        hits.sort(key=lambda h: h.score, reverse=True)
        return hits[:k]


class EmbeddingIndex:
    """sentence-transformers + cosine similarity. Requires the retrieval extra."""

    def __init__(self, chunks: list[Chunk], model_name: str = "all-MiniLM-L6-v2"):
        try:
            from sentence_transformers import SentenceTransformer  # noqa: PLC0415
        except ImportError as exc:  # pragma: no cover
            raise ImportError(
                "pip install -e '.[retrieval]' to use the embedding index"
            ) from exc
        self.chunks = chunks
        self.model = SentenceTransformer(model_name)
        self.matrix = self.model.encode(
            [f"{c.heading}\n{c.text}" for c in chunks],
            normalize_embeddings=True,
            show_progress_bar=False,
        )

    def search(self, query: str, k: int = 6, sources: list[str] | None = None) -> list[Hit]:
        q = self.model.encode([query], normalize_embeddings=True)[0]
        scored = [(float(q @ self.matrix[i]), c) for i, c in enumerate(self.chunks)]
        if sources is not None:
            scored = [(s, c) for s, c in scored if c.source in sources]
        scored.sort(key=lambda t: t[0], reverse=True)
        return [Hit(chunk=c, score=s) for s, c in scored[:k]]


# Which sources each factor is allowed to cite. Keeping these separate stops the
# privacy factor from justifying itself with a NIST CSF control and vice versa.
FACTOR_SOURCES = {
    "privacy_exposure": ["pipeda", "gdpr", "obligations"],
    "regulatory_exposure": ["nist_csf", "obligations"],
}


# Which legal instrument each corpus source belongs to. Needed because source
# names and framework names are not one to one: the breach regulations and the
# Privacy Commissioner guidance in `obligations` are PIPEDA instruments, so an
# organization in scope for PIPEDA is in scope for both.
SOURCE_FRAMEWORK = {
    "pipeda": "pipeda",
    "obligations": "pipeda",
    "gdpr": "gdpr",
    "nist_csf": "nist_csf",
}


def sources_for(factor: str, in_scope: Iterable[str] | None = None) -> list[str]:
    """Sources this factor may cite, narrowed to the frameworks in scope.

    Without this, a corpus source is citable for every organization simply
    because it is loaded. An Ontario-only provider would be able to ground a
    privacy rating in GDPR Article 33, and the citation audit would score it as
    supported, because the citation does resolve to a real chunk with real
    text. The error is in relevance, not in resolution, so only scope can catch
    it. `in_scope_frameworks` in the org file is the authority.
    """
    allowed = FACTOR_SOURCES.get(factor, [])
    if in_scope is None:
        return allowed
    scope = {f.lower() for f in in_scope}
    return [s for s in allowed if SOURCE_FRAMEWORK.get(s, s) in scope]


def retrieve_for_factor(
    index, factor: str, query: str, k: int = 6, in_scope: Iterable[str] | None = None
) -> list[Hit]:
    return index.search(query, k=k, sources=sources_for(factor, in_scope))

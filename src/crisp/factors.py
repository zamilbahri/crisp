"""Factor extraction: the only place an LLM is involved.

The model never sees a score and never produces one. It fills in two factor
values with a confidence, a rationale and citations. Anything that fails schema
validation is retried; anything that cites evidence it was not given is flagged
for human review rather than scored.
"""

from __future__ import annotations

import json
import os
import re
import sys
from typing import Protocol

from pydantic import ValidationError

from .config import PROMPTS, RunConfig
from .models import (FACT_SOURCES, Asset, Evidence, ExposureLevel, Factor, FactorValue, Finding,
                     holds_personal_data)
from .retrieval import Hit, retrieve_for_factor

JSON_BLOCK = re.compile(r"\{.*\}", re.S)


# --------------------------------------------------------------------------
# Providers
# --------------------------------------------------------------------------


class Provider(Protocol):
    name: str

    def complete(self, system: str, user: str, temperature: float) -> str: ...


class OllamaProvider:
    """Local open-weight model. The deployable half of the model comparison."""

    # Ollama defaults num_ctx to 2048 unless told otherwise. The regulatory
    # prompt runs to roughly 2300 tokens, so the default silently truncates it,
    # and Ollama truncates from the START, which is where the system prompt
    # lives. The model would lose its rules and output format and keep only the
    # tail of the evidence. Set this explicitly; llama3.1 supports far more.
    # 4096 fits the largest prompt (~1950 tokens) plus generation with room to
    # spare, without the memory cost of a larger window on a laptop.
    NUM_CTX = int(os.getenv("CRISP_NUM_CTX", "4096"))

    def __init__(self, model: str = "llama3.1:8b"):
        self.name = f"local:{model}"
        self.model = model
        self.host = os.getenv("OLLAMA_HOST", "http://localhost:11434")

    def complete(self, system: str, user: str, temperature: float) -> str:
        import requests  # noqa: PLC0415

        # Rough token estimate. If a prompt ever exceeds the window, Ollama
        # truncates from the start, which silently removes the system prompt:
        # the model loses its rules and output format and nothing reports it.
        # Fail loudly instead of producing confident garbage.
        approx = (len(system) + len(user)) // 4
        if approx > self.NUM_CTX * 0.9:
            print(
                f"[crisp] WARNING: prompt ~{approx} tokens against num_ctx="
                f"{self.NUM_CTX}. Raise CRISP_NUM_CTX or lower retrieval_k; "
                "otherwise the system prompt will be truncated away.",
                file=sys.stderr,
            )

        resp = requests.post(
            f"{self.host}/api/chat",
            json={
                "model": self.model,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
                "options": {
                    "temperature": temperature,
                    "seed": 0,
                    "num_ctx": self.NUM_CTX,
                },
                "format": "json",
                "stream": False,
            },
            timeout=180,
        )
        resp.raise_for_status()
        return resp.json()["message"]["content"]


class EchoProvider:
    """Offline stub so the pipeline runs end to end with no model available.

    It applies a crude deterministic rule so the demo produces something
    sensible. It is not a baseline and must never appear in results.
    """

    name = "stub:echo"

    def complete(self, system: str, user: str, temperature: float) -> str:
        # Look only at the asset block. Reading the whole prompt would pick up
        # the word "personal" from the retrieved regulation text and rate every
        # asset as holding personal data.
        asset_block = user.split("## Affected asset")[-1].split("## Retrieved evidence")[0]
        personal = "personal" in asset_block
        internet = "internet" in asset_block
        if personal and internet:
            value, conf = "severe", 0.5
        elif personal:
            value, conf = "significant", 0.5
        elif internet:
            value, conf = "limited", 0.4
        else:
            value, conf = "none", 0.4
        cite = re.findall(r"\[([a-z0-9_]+:[a-z0-9.\-]+)\]", user)[:1] or ["none:none"]
        return json.dumps(
            {
                "value": value,
                "confidence": conf,
                "rationale": "Offline stub rule based on data classification and network exposure.",
                "citations": cite,
            }
        )


def get_provider(spec: str) -> Provider:
    if spec.startswith("local:"):
        return OllamaProvider(spec.split(":", 1)[1])
    if spec in {"stub", "stub:echo"}:
        return EchoProvider()
    raise ValueError(
        f"unknown model spec '{spec}'. Use 'local:<ollama-model>' or 'stub' for offline runs."
    )


# --------------------------------------------------------------------------
# Prompting
# --------------------------------------------------------------------------


def load_prompt(factor: Factor, version: str = "v1") -> str:
    path = PROMPTS / f"{factor}_{version}.md"
    if not path.exists():
        raise FileNotFoundError(f"missing prompt file: {path}")
    return path.read_text(encoding="utf-8")


# --------------------------------------------------------------------------
# Query construction
# --------------------------------------------------------------------------
#
# Retrieval runs against legal and control text, so the query has to be written
# in that vocabulary rather than in ours. Measured against the PIPEDA corpus,
# the obvious words are useless: "data", "obligation", "internet", "network"
# and "database" appear in zero chunks, while "personal" and "information"
# appear in most of them and so carry almost no discriminating weight. The
# terms that actually separate one clause from another are the rare statutory
# ones: commissioner, notify, unauthorized, significant, sensitivity.
#
# So instead of concatenating our own field values, we translate each field
# into the words the source text uses.

# What the asset holds, in the language of the statute.
DATA_CLASS_TERMS = {
    "sensitive_personal": "sensitive personal information medical records higher level of protection",
    "personal": "personal information about an individual",
    "confidential": "commercial proprietary information",
    "internal": "information that is not personal information",
    "public": "information that is not personal information",
}

# What the vulnerability lets an attacker do, mapped onto the harm vocabulary
# of clause 4.7.1 and section 10.1. Matched against the CVE description.
IMPACT_PATTERNS: list[tuple[str, str]] = [
    (r"unauth|without auth|bypass|improper access|missing auth",
     "unauthorized access to personal information"),
    (r"disclos|leak|expos|read|information disclosure|infoleak",
     "unauthorized disclosure loss or theft of personal information"),
    (r"remote code|rce|command inject|arbitrary code|deserial",
     "unauthorized access use or modification of personal information"),
    (r"sql inject|path travers|directory travers|file read|dump",
     "unauthorized access copying of personal information"),
    (r"modif|tamper|overwrit|integrity|inject",
     "unauthorized modification of personal information"),
    (r"denial of service|dos|crash|exhaust|availab",
     "loss of personal information availability of records"),
    (r"privilege escal|elevat",
     "unauthorized access beyond need-to-know restricted access"),
    (r"credential|password|session|token|authentication",
     "passwords and encryption technological measures"),
]

# Reachability, in terms the sources actually use.
EXPOSURE_TERMS = {
    "internet": "third party unauthorized access by persons outside the organization",
    "partner": "transferred to a third party for processing comparable level of protection",
    "internal": "limiting access on a need-to-know basis security clearances",
    "isolated": "restricted access physical and organizational measures",
}

# Anchors per factor, drawn from vocabulary that is rare in the corpus and
# therefore carries high inverse document frequency.
FACTOR_ANCHORS = {
    "privacy_exposure": (
        "real risk of significant harm sensitivity of the personal information "
        "probability that the information will be misused notify the individual "
        "report to the Commissioner identity theft humiliation financial loss"
    ),
    "regulatory_exposure": (
        "security safeguards technical vulnerability management control "
        "requirement audit finding protect detect respond configuration "
        "access control patch remediation"
    ),
}


def impact_terms(cve_description: str) -> str:
    """Translate a CVE description into the harm vocabulary of the corpus.

    Returns an empty string when nothing matches, which is a signal worth
    seeing rather than hiding: it means the description gave us nothing the
    regulation can be matched against.
    """
    text = cve_description.lower()
    hits = [terms for pattern, terms in IMPACT_PATTERNS if re.search(pattern, text)]
    seen, out = set(), []
    for phrase in hits:
        for word in phrase.split():
            if word not in seen:
                seen.add(word)
                out.append(word)
    return " ".join(out)


def build_query(finding: Finding, asset: Asset, cve_description: str, factor: Factor) -> str:
    """Build the retrieval query for one factor.

    The CVE description is deliberately not included verbatim. Product names,
    version strings and CWE jargon match nothing in legal or control text, and
    they dilute the terms that do match.
    """
    parts = [
        impact_terms(cve_description),
        " ".join(DATA_CLASS_TERMS.get(d.value, "") for d in asset.data_classes),
        EXPOSURE_TERMS.get(asset.network_exposure.value, ""),
        FACTOR_ANCHORS.get(factor, ""),
    ]
    if not asset.data_classes:
        parts.append("information that is not personal information")
    if asset.record_count and asset.record_count > 1000:
        parts.append("amount and distribution of the information")
    return " ".join(p for p in parts if p).strip()


# Longest chunk body sent to the model. Prompt length is the dominant cost on
# CPU inference, where prefill runs at tens of tokens per second, and a handful
# of long statutory chunks drive most of it. The Evidence object keeps the full
# text, so the citation audit is unaffected; only what the model reads is cut.
EVIDENCE_CHAR_CAP = int(os.getenv("CRISP_EVIDENCE_CAP", "1200"))


def _clip(text: str, cap: int = EVIDENCE_CHAR_CAP) -> str:
    text = text.strip()
    if len(text) <= cap:
        return text
    cut = text.rfind(" ", 0, cap)
    return text[: cut if cut > cap * 0.6 else cap].rstrip() + " [...]"


def format_evidence(hits: list[Hit]) -> tuple[str, list[Evidence]]:
    """Render retrieved chunks with their citation keys, and return the
    Evidence objects so citations can be checked afterwards.

    The rendered text is clipped; the returned Evidence is not. A citation is
    checked by identifier, so clipping cannot create a false unsupported flag.
    """
    lines, evidence = [], []
    for hit in hits:
        chunk = hit.chunk
        lines.append(f"[{chunk.evidence_id}] {chunk.heading}\n{_clip(chunk.text)}")
        evidence.append(chunk.to_evidence())
    return "\n\n".join(lines), evidence


def fact_evidence(finding: Finding, asset: Asset, cve_description: str) -> list[Evidence]:
    """The asset record and the CVE description as citable evidence.

    The model already reads both, and in pilot-v2 it cited them under made-up
    identifiers (WEB-002:data_classes, a bare CVE id), which the audit counted
    as unsupported. Giving them real identifiers makes those citations
    checkable. Only this finding's asset and CVE are emitted, so citing a
    different asset still fails the audit. These are never indexed, so they
    cannot be retrieved for another finding.
    """
    classes = ", ".join(d.value for d in asset.data_classes) or "not classified"
    count = f"{asset.record_count:,}" if asset.record_count is not None else "not recorded"
    asset_text = (
        f"{asset.name} ({asset.asset_id}). Business function: {asset.business_function}. "
        f"Data classes: {classes}. Record count: {count}. "
        f"Network exposure: {asset.network_exposure.value}."
    )
    return [
        Evidence(evidence_id=f"asset:{asset.asset_id}", source="asset_inventory",
                 locator=asset.asset_id, text=asset_text),
        Evidence(evidence_id=f"nvd:{finding.cve_id}", source="nvd",
                 locator=finding.cve_id, text=cve_description or finding.product),
    ]


def facts_only(value: FactorValue, evidence: list[Evidence]) -> bool:
    """True when every citation resolves to a fact (asset or CVE) and none to
    a legal or control source. Such a rating is supported but not grounded."""
    source = {e.evidence_id: e.source for e in evidence}
    return all(source.get(c) in FACT_SOURCES for c in value.citations)


def _parse(raw: str) -> dict:
    match = JSON_BLOCK.search(raw)
    if not match:
        raise ValueError("no JSON object in model output")
    return json.loads(match.group(0))


def extract_factor(
    factor: Factor,
    finding: Finding,
    asset: Asset,
    cve_description: str,
    index,
    cfg: RunConfig,
    provider: Provider | None = None,
    max_retries: int = 2,
    in_scope: list[str] | None = None,
) -> tuple[FactorValue | None, list[Evidence], list[str]]:
    """Score one factor. Returns (value, evidence used, flags).

    `in_scope` is the organization's in_scope_frameworks. It narrows which
    corpus sources may be retrieved, so a framework the organization is not
    subject to cannot become the grounds for a rating.
    """
    provider = provider or get_provider(cfg.model)
    flags: list[str] = []

    hits = retrieve_for_factor(
        index,
        factor,
        build_query(finding, asset, cve_description, factor),
        k=cfg.retrieval_k,
        in_scope=in_scope,
    )
    if not hits:
        return None, [], [f"{factor}:no_evidence_retrieved"]

    evidence_block, evidence = format_evidence(hits)
    if cfg.cite_facts:
        facts = fact_evidence(finding, asset, cve_description)
        evidence_block += "\n\n" + "\n\n".join(
            f"[{e.evidence_id}] {'Asset inventory record' if e.source == 'asset_inventory' else 'NVD description'}\n{_clip(e.text)}"
            for e in facts
        )
        evidence = evidence + facts
    system = load_prompt(factor, cfg.prompt_version)
    user = (
        f"## Vulnerability\n{finding.cve_id}: {cve_description}\n\n"
        f"## Affected asset\n{asset.model_dump_json(indent=1)}\n\n"
        f"## Retrieved evidence\n{evidence_block}\n\n"
        "Respond with JSON only."
    )

    last_error = ""
    for attempt in range(max_retries + 1):
        raw = provider.complete(system, user, cfg.temperature)
        try:
            payload = _parse(raw)
            payload["factor"] = factor
            payload.setdefault("value", ExposureLevel.NONE.value)
            value = FactorValue(**payload)
        except (ValidationError, ValueError, json.JSONDecodeError) as exc:
            last_error = str(exc)[:200]
            user += f"\n\nYour previous reply was rejected: {last_error}. Return valid JSON only."
            continue

        # Prompt rule 1: no personal data means `none`. A rating above that on
        # such an asset can cite real, retrieved law and pass the citation
        # audit, so it is checked against the asset record directly. pilot-v4
        # showed this failure on 11 of 23 such findings.
        if (factor == "privacy_exposure" and value.value.ordinal > 0
                and not holds_personal_data(asset)):
            flags.append(f"{factor}:above_none_without_personal_data")
        if not value.supported_by(evidence):
            flags.append(f"{factor}:unsupported_citation")
        elif facts_only(value, evidence):
            flags.append(f"{factor}:facts_only_citation")
            # Facts can show that no personal data is held, so facts-only on
            # `none` is legitimate. Above `none` it is a legal conclusion with
            # no legal source behind it, which is the case that matters.
            if value.value.ordinal > 0:
                flags.append(f"{factor}:facts_only_above_none")
        return value, evidence, flags

    return None, evidence, [f"{factor}:schema_failure:{last_error}"]

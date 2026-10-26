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
from typing import Protocol

from pydantic import ValidationError

from .config import PROMPTS, RunConfig
from .models import Asset, Evidence, ExposureLevel, Factor, FactorValue, Finding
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

    def __init__(self, model: str = "llama3.1:8b"):
        self.name = f"local:{model}"
        self.model = model
        self.host = os.getenv("OLLAMA_HOST", "http://localhost:11434")

    def complete(self, system: str, user: str, temperature: float) -> str:
        import requests  # noqa: PLC0415

        resp = requests.post(
            f"{self.host}/api/chat",
            json={
                "model": self.model,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
                "options": {"temperature": temperature, "seed": 0},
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
        asset_block = user.split(
            "## Affected asset")[-1].split("## Retrieved evidence")[0]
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
        cite = re.findall(r"\[([a-z0-9_]+:[a-z0-9.\-]+)\]",
                          user)[:1] or ["none:none"]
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
    hits = [terms for pattern,
            terms in IMPACT_PATTERNS if re.search(pattern, text)]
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
        " ".join(DATA_CLASS_TERMS.get(d.value, "")
                 for d in asset.data_classes),
        EXPOSURE_TERMS.get(asset.network_exposure.value, ""),
        FACTOR_ANCHORS.get(factor, ""),
    ]
    if not asset.data_classes:
        parts.append("information that is not personal information")
    if asset.record_count and asset.record_count > 1000:
        parts.append("amount and distribution of the information")
    return " ".join(p for p in parts if p).strip()


def format_evidence(hits: list[Hit]) -> tuple[str, list[Evidence]]:
    """Render retrieved chunks with their citation keys, and return the
    Evidence objects so citations can be checked afterwards."""
    lines, evidence = [], []
    for hit in hits:
        chunk = hit.chunk
        lines.append(
            f"[{chunk.evidence_id}] {chunk.heading}\n{chunk.text.strip()}")
        evidence.append(chunk.to_evidence())
    return "\n\n".join(lines), evidence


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
) -> tuple[FactorValue | None, list[Evidence], list[str]]:
    """Score one factor. Returns (value, evidence used, flags)."""
    provider = provider or get_provider(cfg.model)
    flags: list[str] = []

    hits = retrieve_for_factor(index, factor, build_query(
        finding, asset, cve_description, factor), k=cfg.retrieval_k)
    if not hits:
        return None, [], [f"{factor}:no_evidence_retrieved"]

    evidence_block, evidence = format_evidence(hits)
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

        if not value.supported_by(evidence):
            flags.append(f"{factor}:unsupported_citation")
        return value, evidence, flags

    return None, evidence, [f"{factor}:schema_failure:{last_error}"]

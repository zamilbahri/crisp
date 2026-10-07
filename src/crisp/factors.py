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


def build_query(finding: Finding, asset: Asset, cve_description: str, factor: Factor) -> str:
    data = ", ".join(d.value for d in asset.data_classes) or "no classified data"
    focus = (
        "personal data breach notification obligation"
        if factor == "privacy_exposure"
        else "security control failure and compliance obligation"
    )
    return f"{cve_description} {asset.business_function} {data} {asset.network_exposure.value} {focus}"


def format_evidence(hits: list[Hit]) -> tuple[str, list[Evidence]]:
    """Render retrieved chunks with their citation keys, and return the
    Evidence objects so citations can be checked afterwards."""
    lines, evidence = [], []
    for hit in hits:
        chunk = hit.chunk
        lines.append(f"[{chunk.evidence_id}] {chunk.heading}\n{chunk.text.strip()}")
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

    hits = retrieve_for_factor(index, factor, build_query(finding, asset, cve_description, factor), k=cfg.retrieval_k)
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

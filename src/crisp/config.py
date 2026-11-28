"""Paths and run settings. Everything that affects results is recorded here
so a run can be reproduced from its config alone."""

from __future__ import annotations

import os
from dataclasses import dataclass, asdict
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[2]

# Secrets live in .env at the repo root, which .gitignore excludes. Loaded here
# because config is imported before anything that reads an environment variable.
# override=False so a variable already set in the shell wins over the file.
load_dotenv(ROOT / ".env", override=False)
DATA = ROOT / "data"
CACHE = DATA / "cache"
CORPUS = DATA / "corpus"
ORG = DATA / "org"
INDEX = DATA / "index"
PROMPTS = ROOT / "prompts"
OUTPUTS = ROOT / "outputs"

for _p in (CACHE, CORPUS, ORG, INDEX, OUTPUTS):
    _p.mkdir(parents=True, exist_ok=True)

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_API = "https://api.first.org/data/v1/epss"
KEV_FEED = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


# Methods for deriving asset criticality from the asset record. See
# scoring.derive_criticality.
CRITICALITY_METHODS = ("data", "network_exposure")


@dataclass(frozen=True)
class RunConfig:
    """Pinned settings for one experiment run.

    Written alongside every result set. If two runs disagree, the first thing
    to check is whether these differ.
    """

    model: str = os.getenv("CRISP_MODEL", "local:llama3.1:8b")
    temperature: float = 0.0
    prompt_version: str = "v2"
    retrieval_k: int = 6
    repeats: int = 1  # raise to 5+ for the consistency experiment
    seed: int = 0
    # Aggregation weights. Documented, hand-set, and deliberately simple.
    w_epss: float = 0.45
    w_kev: float = 0.20
    w_privacy: float = 0.20
    w_regulatory: float = 0.15
    # Asset criticality derivation. "network_exposure" is the pre-pilot-v3
    # method, kept so the earlier behaviour stays reproducible.
    criticality: str = "data"
    # Append the asset record and the CVE description to the evidence block as
    # citable facts (asset:<id>, nvd:<cve>). Changes what the model sees.
    cite_facts: bool = True

    def __post_init__(self) -> None:
        if self.criticality not in CRITICALITY_METHODS:
            raise ValueError(f"unknown criticality method '{self.criticality}'")

    def to_dict(self) -> dict:
        return asdict(self)

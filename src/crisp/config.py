"""Paths and run settings. Everything that affects results is recorded here
so a run can be reproduced from its config alone."""

from __future__ import annotations

import os
from dataclasses import asdict, dataclass, replace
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


DEFAULT_WEIGHTS = {"w_epss": 0.45, "w_kev": 0.20, "w_privacy": 0.20, "w_regulatory": 0.15}


def block_weights(impact_share: float) -> dict[str, float]:
    """Weights with the impact block (privacy + regulatory) at `impact_share`
    and the exploitation block (EPSS + KEV) at the rest.

    The ratios inside each block are held at the default 45:20 and 20:15. This
    moves exactly one thing, the balance between imported and scored signals,
    so a rank change under a different share has a single cause.
    """
    if not 0.0 <= impact_share <= 1.0:
        raise ValueError(f"impact_share must be in [0, 1], got {impact_share}")
    d = DEFAULT_WEIGHTS
    exploit = d["w_epss"] + d["w_kev"]
    impact = d["w_privacy"] + d["w_regulatory"]
    return {
        "w_epss": d["w_epss"] / exploit * (1 - impact_share),
        "w_kev": d["w_kev"] / exploit * (1 - impact_share),
        "w_privacy": d["w_privacy"] / impact * impact_share,
        "w_regulatory": d["w_regulatory"] / impact * impact_share,
    }


# Named weightings for the sensitivity analysis. `default` is the hand-set
# 65/35 split and stays the default. `parity` puts the two blocks at 50/50, the
# neutral point where neither dominates. It was chosen from that argument, not
# from what it does to the ranking. The dependence on the weights is a finding
# to report, not a choice to tune.
WEIGHT_PRESETS: dict[str, dict[str, float]] = {
    "default": dict(DEFAULT_WEIGHTS),
    "parity": block_weights(0.50),
}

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
    # v2, not v3. v3 replaced v2's resolvable example IDs with placeholders:
    # copying became visible, but rating quality fell (pilot-v4), and those
    # errors pass the citation audit. v2's echo is visible to inspection and
    # traced in the figures. v3 is kept as a documented negative result.
    prompt_version: str = "v2"
    retrieval_k: int = 6
    repeats: int = 1  # raise to 5+ for the consistency experiment
    seed: int = 0
    # Aggregation weights. Documented, hand-set, and deliberately simple.
    # Set them through with_weights() so weight_preset always names them.
    weight_preset: str = "default"
    w_epss: float = DEFAULT_WEIGHTS["w_epss"]
    w_kev: float = DEFAULT_WEIGHTS["w_kev"]
    w_privacy: float = DEFAULT_WEIGHTS["w_privacy"]
    w_regulatory: float = DEFAULT_WEIGHTS["w_regulatory"]
    # Asset criticality derivation. "network_exposure" is the pre-pilot-v3
    # method, kept so the earlier behaviour stays reproducible.
    criticality: str = "data"
    # Append the asset record and the CVE description to the evidence block as
    # citable facts (asset:<id>, nvd:<cve>). Changes what the model sees.
    cite_facts: bool = True

    def __post_init__(self) -> None:
        # A preset label that disagrees with the weights actually used would
        # put a false name on every result written with this config.
        if self.weight_preset != "custom":
            preset = WEIGHT_PRESETS.get(self.weight_preset)
            if preset is None:
                raise ValueError(f"unknown weight preset '{self.weight_preset}'. "
                                 f"Known: {', '.join(WEIGHT_PRESETS)}")
            for key, value in preset.items():
                if abs(getattr(self, key) - value) > 1e-9:
                    raise ValueError(
                        f"weight_preset '{self.weight_preset}' says {key}={value:.4f} "
                        f"but the config has {getattr(self, key):.4f}. Use with_weights().")
        if self.criticality not in CRITICALITY_METHODS:
            raise ValueError(f"unknown criticality method '{self.criticality}'")

    def to_dict(self) -> dict:
        return asdict(self)

    def weights(self) -> dict[str, float]:
        return {k: getattr(self, k) for k in DEFAULT_WEIGHTS}


def with_weights(cfg: RunConfig, preset: str) -> RunConfig:
    """Return cfg under a named weight preset. Unknown names raise rather than
    falling back to the default, which would silently report the wrong run."""
    if preset not in WEIGHT_PRESETS:
        raise ValueError(f"unknown weight preset '{preset}'. Known: {', '.join(WEIGHT_PRESETS)}")
    return replace(cfg, weight_preset=preset, **WEIGHT_PRESETS[preset])


def with_impact_share(cfg: RunConfig, share: float) -> RunConfig:
    """Return cfg with the impact block at `share`. Used by the weight sweep."""
    return replace(cfg, weight_preset="custom", **block_weights(share))

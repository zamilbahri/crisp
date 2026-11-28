"""Data model for the pipeline.

Everything the LLM produces is constrained by these schemas. If a factor value
does not validate, it is rejected and retried rather than silently scored.
"""

from __future__ import annotations

from datetime import date
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field, field_validator

# --------------------------------------------------------------------------
# Scales
# --------------------------------------------------------------------------


class ExposureLevel(str, Enum):
    """Ordinal scale shared by the two factors the LLM scores."""

    NONE = "none"
    LIMITED = "limited"
    SIGNIFICANT = "significant"
    SEVERE = "severe"

    @property
    def ordinal(self) -> int:
        return {"none": 0, "limited": 1, "significant": 2, "severe": 3}[self.value]


class DataClass(str, Enum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    PERSONAL = "personal"
    SENSITIVE_PERSONAL = "sensitive_personal"


class NetworkExposure(str, Enum):
    ISOLATED = "isolated"
    INTERNAL = "internal"
    PARTNER = "partner"
    INTERNET = "internet"


Factor = Literal["privacy_exposure", "regulatory_exposure"]


# --------------------------------------------------------------------------
# Inputs
# --------------------------------------------------------------------------


class Asset(BaseModel):
    """One system in the synthetic organization."""

    asset_id: str
    name: str
    owner: str
    business_function: str
    data_classes: list[DataClass] = Field(default_factory=list)
    network_exposure: NetworkExposure
    record_count: int | None = Field(
        default=None, description="Approximate number of data subjects, if applicable"
    )
    depends_on: list[str] = Field(default_factory=list)
    notes: str = ""


PERSONAL_CLASSES = frozenset({DataClass.PERSONAL, DataClass.SENSITIVE_PERSONAL})


def holds_personal_data(asset: Asset) -> bool:
    return bool(PERSONAL_CLASSES & set(asset.data_classes))


class Finding(BaseModel):
    """A vulnerability observed on an asset."""

    finding_id: str
    cve_id: str
    asset_id: str
    product: str
    version: str | None = None
    first_seen: date | None = None

    @field_validator("cve_id")
    @classmethod
    def _cve_shape(cls, v: str) -> str:
        if not v.upper().startswith("CVE-"):
            raise ValueError(f"not a CVE identifier: {v}")
        return v.upper()


class ImportedSignals(BaseModel):
    """The three factors we take as given rather than predict.

    Severity and exploitation come straight from public feeds. Asset criticality
    is an input from the organization profile. None of these are LLM output.
    """

    cvss_base_score: float | None = Field(default=None, ge=0, le=10)
    cvss_vector: str | None = None
    epss_score: float | None = Field(default=None, ge=0, le=1)
    epss_percentile: float | None = Field(default=None, ge=0, le=1)
    in_kev: bool = False
    kev_date_added: date | None = None
    asset_criticality: int = Field(default=3, ge=1, le=5)


# --------------------------------------------------------------------------
# Evidence and LLM output
# --------------------------------------------------------------------------


# Evidence sources that state facts about the finding rather than law or
# controls: the asset inventory record and the NVD description. They are
# appended to every prompt rather than retrieved, and either factor may cite
# them. Citing them is legitimate, but a rating that cites only facts has no
# legal grounding, so the audit counts those separately. Making facts citable
# lowers the unsupported-citation rate by construction; the facts-only rate is
# the guard against reading that drop as an improvement in grounding.
FACT_SOURCES = ("asset_inventory", "nvd")


class Evidence(BaseModel):
    """A retrieved passage. Every factor claim must point at one of these."""

    evidence_id: str
    source: str  # e.g. "nvd", "pipeda", "gdpr", "nist_csf", "obligations", "asset_inventory"
    locator: str  # section number, CVE id, asset id
    text: str
    retrieved_at: date | None = None


class FactorValue(BaseModel):
    """One scored factor with its justification and citations."""

    factor: Factor
    value: ExposureLevel
    confidence: float = Field(ge=0, le=1)
    rationale: str = Field(min_length=10, max_length=600)
    citations: list[str] = Field(min_length=1)

    @field_validator("citations")
    @classmethod
    def _no_blank_citations(cls, v: list[str]) -> list[str]:
        cleaned = [c.strip() for c in v if c and c.strip()]
        if not cleaned:
            raise ValueError("at least one evidence_id is required")
        return cleaned

    def supported_by(self, evidence: list[Evidence]) -> bool:
        known = {e.evidence_id for e in evidence}
        return all(c in known for c in self.citations)


class Assessment(BaseModel):
    """The full result for one finding."""

    finding: Finding
    imported: ImportedSignals
    factors: list[FactorValue] = Field(default_factory=list)
    evidence: list[Evidence] = Field(default_factory=list)
    composite_score: float | None = None
    tier: Literal["critical", "high", "medium", "low"] | None = None
    model: str | None = None
    prompt_version: str | None = None
    run_id: str | None = None
    flags: list[str] = Field(default_factory=list)

    def factor(self, name: Factor) -> FactorValue | None:
        return next((f for f in self.factors if f.factor == name), None)

    def unsupported_claims(self) -> list[Factor]:
        """Factors citing evidence that was never retrieved. Audit hook."""
        return [f.factor for f in self.factors if not f.supported_by(self.evidence)]

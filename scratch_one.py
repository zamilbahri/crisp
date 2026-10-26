from pathlib import Path
from crisp.config import ORG, RunConfig
from crisp.corpus import load_corpus
from crisp.retrieval import KeywordIndex
from crisp.factors import extract_factor, get_provider
from crisp.cli import load_org, describe

assets, findings = load_org(Path(ORG) / "sample_org.yaml")
f = findings[0]                      # F-0001, Log4j on the patient portal
cfg = RunConfig(model="local:llama3.1:8b", prompt_version="v2")
index = KeywordIndex(load_corpus())

value, evidence, flags = extract_factor(
    "privacy_exposure", f, assets[f.asset_id],
    describe(f, offline=False), index, cfg,
    provider=get_provider(cfg.model),
)

print("flags:", flags)
print("evidence shown:", [e.evidence_id for e in evidence])
if value:
    print(f"\n{value.value.value}  (confidence {value.confidence})")
    print(value.rationale)
    print("cites:", value.citations)

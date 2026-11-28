"""Weight presets and the sensitivity analysis.

The dependence on the weights is a finding, so the main risks are a result
labelled with the wrong weights, a default that drifts, and a replay that
silently reports numbers the run never produced.
"""

from __future__ import annotations

import json

import pytest

from crisp.config import WEIGHT_PRESETS, RunConfig, with_weights
from crisp.models import ExposureLevel
from crisp.evaluation import weight_sweep
from crisp.scoring import composite, rank_by_system, score_all
from test_scoring import make


def test_every_preset_sums_to_one():
    for name, w in WEIGHT_PRESETS.items():
        assert sum(w.values()) == pytest.approx(1.0), name


def test_default_is_still_65_35():
    cfg = RunConfig()
    assert cfg.weight_preset == "default"
    assert cfg.weights() == {"w_epss": 0.45, "w_kev": 0.20, "w_privacy": 0.20, "w_regulatory": 0.15}


def test_parity_changes_only_the_block_balance():
    p = WEIGHT_PRESETS["parity"]
    assert p["w_epss"] + p["w_kev"] == pytest.approx(0.5)
    assert p["w_privacy"] + p["w_regulatory"] == pytest.approx(0.5)
    assert p["w_epss"] / p["w_kev"] == pytest.approx(0.45 / 0.20)
    assert p["w_privacy"] / p["w_regulatory"] == pytest.approx(0.20 / 0.15)


def test_unknown_preset_raises_instead_of_falling_back():
    with pytest.raises(ValueError):
        with_weights(RunConfig(), "balanced")
    with pytest.raises(ValueError):
        RunConfig(weight_preset="balanced")


def test_preset_label_must_match_the_weights():
    """Otherwise every result written with this config carries a false name."""
    with pytest.raises(ValueError):
        RunConfig(weight_preset="parity")


def test_parity_lets_factors_cross_kev_and_default_does_not():
    """The documented ceiling: under 65/35 a KEV finding with both factors at
    none outranks a low-EPSS finding with both at severe. Under parity it
    does not."""
    kev_none = make("K", epss=0.95, kev=True, crit=3, privacy="none", regulatory="none")
    severe = make("S", epss=0.02, kev=False, crit=3, privacy="severe", regulatory="severe")
    default, parity = RunConfig(), with_weights(RunConfig(), "parity")
    assert composite(kev_none, default)[0] > composite(severe, default)[0]
    assert composite(kev_none, parity)[0] < composite(severe, parity)[0]


def _rows():
    rows = [
        make("F-1", epss=0.95, kev=True, privacy="severe", regulatory="significant"),
        make("F-2", epss=0.95, kev=True, privacy="none", regulatory="none"),
        make("F-3", epss=0.02, kev=False, privacy="severe", regulatory="severe"),
        make("F-4", epss=0.30, kev=False, privacy="limited", regulatory="none"),
    ]
    for a in rows:
        a.model = "local:test"
    return rows


def test_sweep_does_not_mutate_and_reproduces_default_at_035():
    rows = score_all(_rows(), RunConfig())
    before = [(a.composite_score, a.tier) for a in rows]
    sweep = weight_sweep(rows, RunConfig(), [0.0, 0.35, 0.5, 1.0])
    assert [(a.composite_score, a.tier) for a in rows] == before
    at_default = next(r for r in sweep if r["impact_share"] == 0.35)
    assert at_default["system_rank"] == rank_by_system(rows)


def test_override_findings_are_counted_and_stay_critical():
    """Override findings keep their tier and their 0.75 floor under every
    weighting. They must be counted, since they dampen the measured effect.
    The floor is not first place: at share 1.0 a severe/severe non-KEV
    finding passes it, so rank is not frozen."""
    from crisp.config import with_impact_share

    rows = score_all(_rows(), RunConfig())
    sweep = weight_sweep(rows, RunConfig(), [0.0, 0.5, 1.0])
    assert all(r["n_override"] == 1 for r in sweep)
    for share in (0.0, 0.5, 1.0):
        score, tier = composite(rows[0], with_impact_share(RunConfig(), share))
        assert tier == "critical" and score >= 0.75
    assert sweep[-1]["system_rank"][0] == "F-3"


def _save(tmp_path, rows, config):
    path = tmp_path / "run.json"
    path.write_text(json.dumps({
        "config": config,
        "runs": [[json.loads(a.model_dump_json()) for a in rows]],
    }), encoding="utf-8")
    return path


def test_report_says_when_it_rescored(tmp_path, capsys):
    from crisp.cli import main

    cfg = RunConfig()
    path = _save(tmp_path, score_all(_rows(), cfg), cfg.to_dict())
    main(["report", str(path), "--weights", "parity"])
    out = capsys.readouterr()
    assert "RESCORED under weights 'parity'" in out.err
    assert "weights=parity" in out.out


def test_report_labels_pre_v3_runs_with_the_old_behaviour(tmp_path, capsys):
    """A saved config without the new fields was produced by the old code.
    Filling them from current defaults would describe the run wrongly."""
    from crisp.cli import main

    old = {k: v for k, v in RunConfig().to_dict().items()
           if k not in ("criticality", "cite_facts", "weight_preset")}
    path = _save(tmp_path, score_all(_rows(), RunConfig()), old)
    main(["report", str(path)])
    assert "criticality=network_exposure  cite_facts=False" in capsys.readouterr().out


def test_report_warns_when_saved_scores_do_not_replay(tmp_path, capsys):
    from crisp.cli import main

    rows = score_all(_rows(), RunConfig())
    rows[0].composite_score = 0.123
    path = _save(tmp_path, rows, RunConfig().to_dict())
    main(["report", str(path)])
    assert "rescoring under the recorded config changes 1 scores" in capsys.readouterr().err


def test_report_shows_consistency_with_and_without_run_1(tmp_path, capsys):
    """Run 1 disagreed alone in both pilots. Both numbers are printed so the
    first run is never dropped silently."""
    from crisp.cli import main

    cfg = RunConfig()
    runs = []
    for i in range(3):
        rows = _rows()
        if i == 0:
            rows[3].factors[0].value = ExposureLevel.SEVERE
        runs.append(score_all(rows, cfg))
    path = tmp_path / "run.json"
    path.write_text(json.dumps({"config": cfg.to_dict(), "runs": [
        [json.loads(a.model_dump_json()) for a in r] for r in runs]}), encoding="utf-8")
    main(["report", str(path)])
    out = capsys.readouterr().out
    assert "3 runs over 4 findings" in out and "1 unstable" in out
    assert "excluding run 1: 2 runs over 4 findings" in out and "0 unstable" in out

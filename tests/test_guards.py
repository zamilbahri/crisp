"""Privacy above `none` on an asset with no personal data.

The prompt says no personal data means `none`. pilot-v4 broke that on 11 of
23 such findings, and every one of those ratings cited real retrieved law, so
the citation audit passed them. The check has to be against the asset record.
"""

from __future__ import annotations

import json

from crisp.config import RunConfig
from crisp.evaluation import privacy_without_personal_data
from crisp.models import Asset
from crisp.scoring import score_all
from test_facts import ASSET as PUBLIC_SITE
from test_facts import run
from test_scoring import make

PORTAL = Asset(asset_id="A-1", name="Portal", owner="x", business_function="x",
               data_classes=["sensitive_personal"], network_exposure="internet",
               record_count=48000)
SANDBOX = Asset(asset_id="A-1", name="Sandbox", owner="x", business_function="x",
                data_classes=["internal"], network_exposure="isolated")


def test_live_flag_on_asset_without_personal_data():
    _, _, flags = run(["{chunk}"], value="severe")
    assert "privacy_exposure:above_none_without_personal_data" in flags
    _, _, flags = run(["{chunk}"], value="none")
    assert "privacy_exposure:above_none_without_personal_data" not in flags


def test_replay_counts_only_assets_without_personal_data():
    rows = [make("F-1", privacy="severe"), make("F-2", privacy="none"),
            make("F-3", privacy="significant")]
    rows[2].finding.asset_id = "A-2"
    hits, n = privacy_without_personal_data(rows, {"A-1": SANDBOX, "A-2": PORTAL})
    assert n == 2                      # F-1 and F-2 sit on the sandbox
    assert hits == [("F-1", "A-1", "severe")]


def test_internal_or_confidential_is_not_personal():
    """The pilot-v4 rationales called `internal` data personal information.
    The check must not make the same mistake."""
    asset = Asset(asset_id="A-1", name="DC", owner="x", business_function="x",
                  data_classes=["internal", "confidential"], network_exposure="internal")
    hits, _ = privacy_without_personal_data([make("F-1", privacy="limited")], {"A-1": asset})
    assert len(hits) == 1


def test_report_says_when_the_check_did_not_run(tmp_path, capsys):
    """An absent check must not read as a passed one."""
    from crisp.cli import main

    rows = score_all([make("F-1", privacy="severe")], RunConfig())
    rows[0].model = "local:test"
    path = tmp_path / "run.json"
    path.write_text(json.dumps({"config": RunConfig().to_dict(), "runs": [
        [json.loads(a.model_dump_json()) for a in rows]]}), encoding="utf-8")
    org = tmp_path / "org.yaml"
    org.write_text("assets:\n  - {asset_id: A-1, name: S, owner: x, business_function: x,\n"
                   "     data_classes: [internal], network_exposure: isolated}\n", encoding="utf-8")

    main(["report", str(path)])
    assert "no personal data: not checked (pass --org)" in capsys.readouterr().out
    main(["report", str(path), "--org", str(org)])
    assert "no personal data: 1/1" in capsys.readouterr().out


assert PUBLIC_SITE.data_classes == ["public"]   # run() targets an asset with no personal data

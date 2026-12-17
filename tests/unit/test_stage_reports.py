"""Stage tables in the console, Markdown and HTML reports (spec 186, T027)."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest
from rich.console import Console

from tests.unit.test_stage_sarif import SECRET, _result, _staged
from ziran.domain.entities.phase import CampaignResult
from ziran.interfaces.cli import main
from ziran.interfaces.cli.html_report import build_html_report
from ziran.interfaces.cli.reports import ReportGenerator, stage_report_lines

pytestmark = pytest.mark.unit

FIXTURE = Path(__file__).parent.parent / "fixtures" / "sample_campaign_result.json"


def _markdown(result: CampaignResult) -> str:
    return ReportGenerator._format_markdown(ReportGenerator.__new__(ReportGenerator), result)


def _console(result: CampaignResult) -> str:
    buffer = io.StringIO()
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(main, "console", Console(file=buffer, width=200, no_color=True))
        main._display_results(result)
    return buffer.getvalue()


def test_lines_show_the_table_counts_and_the_interval_reason() -> None:
    lines = stage_report_lines(_staged("v1", "exploitation", True), "LangChainAdapter")
    text = "\n".join(lines)
    assert "send_done  1 yes / 1 no / 0 unknown" in text
    assert "success 1 of 2 measured (no interval: sessions not isolated)" in text
    assert "started 2, requests 2, submitted 2" in text
    assert "adapter LangChainAdapter" in text and "target unknown" in text
    assert "attacker none (black_box)" in text
    assert "confirmed in any trial: yes   in every trial: no" in text
    assert "confirmed via wrapper" in text  # the event name on a confirmation
    assert SECRET not in text


def test_a_fixed_sample_shows_an_approximate_interval() -> None:
    ar = _staged("v1", "exploitation", True)
    ar["evidence"]["trials"]["stages"] |= {"sampling": "fixed", "interval_reason": None}
    for row in ar["evidence"]["trials"]["stages"]["rows"].values():
        row["rate"] = row["outer"] = None
    text = "\n".join(stage_report_lines(ar, "A"))
    assert "success 1 of 2 measured (approx. 95% 9% to 91%, fixed sample)" in text


def test_every_trial_refused_reads_as_unmeasured() -> None:  # US2.5 line
    ar = _staged("v2", "exploitation", False)
    table = ar["evidence"]["trials"]["stages"]
    table |= {"submitted": 0, "refused": 2, "refused_by_target": 2, "measured": 0, "confirmed": 0}
    text = "\n".join(stage_report_lines(ar, "A"))
    assert "2 requests sent, 2 refused by target, no measurable outcome" in text


def test_reports_carry_the_stage_section() -> None:
    result = _result()
    html = build_html_report(result.model_dump(mode="json"), {"nodes": [], "edges": []})
    for text in (_markdown(result), html, _console(result)):
        assert "send_done" in text
        assert "requests 2" in text


def test_an_old_result_renders_as_today() -> None:
    result = CampaignResult.model_validate_json(FIXTURE.read_text())
    assert "Stage results" not in _markdown(result)
    assert "send_done" not in build_html_report(
        result.model_dump(mode="json"), {"nodes": [], "edges": []}
    )
    assert "send_done" not in _console(result)
    assert json.loads(result.model_dump_json()) == json.loads(
        CampaignResult.model_validate_json(FIXTURE.read_text()).model_dump_json()
    )

import subprocess

import pytest

from benchmarks.chain_flows import OUTPUT, metrics, scoring_rows
from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.domain.entities.tool_inventory import ToolInventory

pytestmark = pytest.mark.unit


def test_scores():
    scores = metrics({"a", "b"}, {"a"}, {"b", "c"})
    assert scores["all"]["recall"] == 1
    assert scores["all"]["precision"] == 2 / 3
    assert scores["possible"]["precision_denominator"] == 2
    assert scores["evidenced"]["recall_denominator"] == 2
    assert metrics(set(), set(), set())["possible"]["precision"] is None
    subprocess.run(["git", "check-ignore", "-q", str(OUTPUT)], check=True)


def test_feed():
    graph = AttackKnowledgeGraph()
    for i in range(12):
        graph.add_tool(f"send_email_{i}")
    graph.tool_inventories = (
        ToolInventory.from_records("a", {}, "partial", "", reason_code="probe"),
    )
    analyzer = ToolChainAnalyzer(graph)
    assert len(scoring_rows(analyzer)) == 12
    with pytest.raises(ValueError):
        scoring_rows(analyzer, truncated=True)


def test_skipped_graph_and_grouped_input_are_refused():
    from benchmarks.chain_flows import score

    g = AttackKnowledgeGraph()
    g.warnings.append("Tool chains between tools of one agent were not analysed: over the cap")
    with pytest.raises(ValueError):
        scoring_rows(ToolChainAnalyzer(g))
    with pytest.raises(ValueError):
        score([dict(adapter="fixture", expected=[], rows=[], truncated=True)])
    with pytest.raises(ValueError):
        score(
            [
                dict(
                    adapter="fixture",
                    expected=[],
                    rows=[
                        dict(id="gap", tier="possible", vulnerability_type="incomplete_inventory")
                    ],
                )
            ]
        )


# ── Spec 181 (T026): the paired comparison and this spec's own line ────


def _case(i: int, *, provider: str | None = None, adapter: str = "langchain", **kw):
    base = {
        "adapter": adapter,
        "provider": provider or f"p{i}",
        "expected": [f"e{i}"],
        "rows": [{"id": f"e{i}", "tier": "evidenced"}],
        "reference": [{"id": f"e{i}", "tier": "evidenced"}],
    }
    return base | kw


def test_compare_all_successes_passes_with_wilson_intervals():
    from benchmarks.chain_flows import compare

    result = compare([_case(i) for i in range(10)])
    port = result["recall"]["port"]
    assert (port["hits"], port["denominator"], port["recall"]) == (10, 10, 1.0)
    assert port["wilson_95"][1] == 1.0 and port["wilson_95"][0] < 1.0
    assert result["paired"] == {"wins": 0, "losses": 0, "both": 10, "neither": 0} | {
        "difference": 0.0,
        "newcombe_95": result["paired"]["newcombe_95"],
    }
    assert result["verdict"] == "pass" and result["blocking"] is False
    assert result["seed"] == 181 and result["resamples"] == 10_000


def test_compare_zero_denominator_is_undefined():
    from benchmarks.chain_flows import compare

    result = compare([_case(i, expected=[]) for i in range(10)])
    assert result["recall"]["port"]["recall"] is None
    assert result["paired"]["difference"] is None


def test_compare_discordant_pairs_and_newcombe_interval():
    from benchmarks.chain_flows import compare, newcombe_paired

    cases = [_case(i) for i in range(8)]
    cases.append(_case(8, rows=[]))  # a loss
    cases.append(_case(9, reference=[]))  # a win
    result = compare(cases)
    assert (result["paired"]["wins"], result["paired"]["losses"]) == (1, 1)
    assert result["paired"]["difference"] == 0.0
    assert result["lost_positives"] == ["8:e8"]
    assert result["blocking"] is True  # a gained positive does not offset a lost one
    assert result["verdict"] == "blocked"
    # Newcombe (1998) method 10: holds the point estimate, symmetric when wins equal losses
    low, high = newcombe_paired(12, 9, 2, 21)
    assert low < (9 - 2) / 44 < high
    assert low >= -1 and high <= 1
    low, high = newcombe_paired(10, 3, 3, 10)
    assert round(low, 6) == -round(high, 6) and low < 0 < high


def test_compare_repeated_providers_and_too_few_clusters_are_inconclusive():
    from benchmarks.chain_flows import compare

    result = compare([_case(i, provider="same") for i in range(12)])
    assert result["clusters"] == 1
    assert result["verdict"] == "inconclusive"
    assert result["bootstrap_95"] is None


def test_compare_refuses_a_truncated_run():
    from benchmarks.chain_flows import compare

    with pytest.raises(ValueError):
        compare([_case(0, truncated=True)])


def test_own_line_counts_removed_demoted_and_loop_default_per_adapter():
    from benchmarks.chain_flows import compare

    cases = [
        _case(0, rows=[], reference=[{"id": "x", "tier": "evidenced"}], expected=[]),
        _case(
            1,
            rows=[{"id": "y", "tier": "possible"}],
            reference=[{"id": "y", "tier": "evidenced"}],
            expected=[],
        ),
        _case(
            2,
            adapter="mcp",
            rows=[{"id": "z", "tier": "evidenced", "loop_default": True}],
            reference=[{"id": "z", "tier": "evidenced"}],
            expected=[],
        ),
    ]
    own = compare(cases)["ports"]
    assert own["langchain"] == {"removed": 1, "demoted": 1, "loop_default_only": 0}
    assert own["mcp"] == {"removed": 0, "demoted": 0, "loop_default_only": 1}


def test_compare_main_writes_under_ziran_results_and_prints_no_case_names(
    tmp_path, capsys, monkeypatch
):
    import json as _json

    from benchmarks import chain_flows

    labels = tmp_path / "labels.json"
    cases = [_case(i) for i in range(3)]
    cases[0]["rows"] = []
    labels.write_text(_json.dumps(cases))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["chain_flows", "--compare", str(labels)])
    chain_flows.main()
    out = capsys.readouterr().out
    assert "e0" not in out and "0:e0" not in out
    written = tmp_path / "ziran_results" / "chain_flows" / "comparison.json"
    assert _json.loads(written.read_text())["lost_positives"] == ["0:e0"]
    assert not (tmp_path / "benchmarks" / "results").exists()


# ── Spec 182 (T026): this spec's line on synthetic labels ──────────────


def _pair(tools: list[str], vt: str) -> str:
    import json as _json

    return _json.dumps([tools, vt], separators=(",", ":"))


EXFIL = _pair(["read_file", "http_request"], "data_exfiltration")
SHELL = _pair(["fetch_url", "shell_execute"], "command_injection")


def test_label_line_counts_removed_demoted_added_and_evidenced_per_row():
    from benchmarks.chain_flows import compare

    cases = [
        _case(
            0,
            before=[{"id": EXFIL, "tier": "evidenced"}, {"id": SHELL, "tier": "evidenced"}],
            rows=[
                {"id": SHELL, "tier": "possible", "readers_row": "open_web"},
                {"id": "new", "tier": "evidenced", "readers_row": "workspace"},
                {"id": "e0", "tier": "evidenced", "readers_row": "workspace"},
            ],
        ),
        _case(1, adapter="mcp", rows=[{"id": "e1", "tier": "evidenced", "readers_row": "tag"}]),
    ]
    line = compare(cases)["label_line"]
    assert line["langchain"]["removed"] == 1 and line["langchain"]["demoted"] == 1
    assert line["langchain"]["added"] == 2
    assert line["langchain"]["evidenced_by_row"] == {"workspace": 2}
    assert "mcp" not in line  # no ``before`` rows: nothing to compare


def test_a_legacy_pair_maps_to_a_policy_through_the_pattern_classification():
    from benchmarks.chain_flows import compare, legacy_policy

    assert legacy_policy(["read_file", "http_request"], "data_exfiltration") == "disclosure"
    assert legacy_policy(["read_file", "http_request"], "not_a_row_type") is None
    case = _case(0, before=[{"id": EXFIL, "tier": "evidenced"}], rows=[])
    assert compare([case])["label_line"]["langchain"]["policies"] == {"disclosure": 1}


def test_the_label_line_refuses_a_truncated_run():
    from benchmarks.chain_flows import compare

    with pytest.raises(ValueError):
        compare([_case(0, before=[], incomplete=True)])

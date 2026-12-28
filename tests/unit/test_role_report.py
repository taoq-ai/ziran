import pytest

from benchmarks.static.role_calibration import fit_roles, report
from tests.unit.test_role_fit import freeze, panel, plan
from ziran.application.stats import wilson

pytestmark = pytest.mark.unit


def test_report(tmp_path):
    freeze(tmp_path, {"cal_roles": [panel()]})
    part, _ = fit_roles(tmp_path, plan())
    rows = [panel("a", votes=("no", "yes", "no")), panel("b", provider_type="mcp_server")]
    result = report(rows, part, 199)
    role = result["roles"]["source"]
    assert role["providers"] == 2 and role["miss"] == 0.5 and role["interval"] == wilson(1, 2)
    assert not role["meets_target"]
    assert result["no_role"] == 4 and result["loss"] == pytest.approx(1 / 6)
    assert result["holder_loss"] == 0.5 and result["loss_interval"] == pytest.approx((0, 1 / 3))
    assert result["mean_size"] == pytest.approx(1 / 3)
    assert result["all_four"] == 0 and result["false_role_rate"] == 0.5
    for key in ("static_definition", "mcp_server"):
        assert "meets_target" not in result["strata"][key]["roles"]["source"]
    assert not report([panel()], part, 199)["roles"]["source"]["meets_target"]
    with pytest.raises(ValueError):
        report(rows, None, 199)


def test_upper_interval_below_target(tmp_path):
    freeze(tmp_path, {"cal_roles": [panel()]})
    part, _ = fit_roles(tmp_path, plan())
    result = report([panel(str(i)) for i in range(80)], part, 199)
    source = result["roles"]["source"]
    assert source["interval"][1] < part.roles["source"].alpha
    assert source["meets_target"]

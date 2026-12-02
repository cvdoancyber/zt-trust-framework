"""Kiểm thử đầu-cuối trên các kịch bản mô phỏng: mức chính sách tối đa của nút."""
import json
import os

import pytest

from ztagent.agent import Agent
from ztagent.sim import build

RANK = {"ALLOW": 0, "MONITOR": 1, "RESTRICT": 2, "ISOLATE": 3}


def replay(cfg, name, learning_hours=1.0):
    s = build(name)
    cfg["baseline"]["learning_hours"] = learning_hours
    a = Agent(cfg, live=False, start_ts=s.t0)
    a.run_replay(s.sorted_events(), tail_seconds=3600)
    path = os.path.join(cfg["agent"]["log_dir"], "alerts.json")
    recs = [json.loads(line) for line in open(path, encoding="utf-8")]
    return a, recs


def max_level(recs, entity="host"):
    lv = "ALLOW"
    for r in recs:
        z = r["zt"]
        if z["kind"] == "trust" and z["entity"] == entity and RANK[z["new_level"]] > RANK[lv]:
            lv = z["new_level"]
    return lv


def test_benign_never_restricts(cfg):
    a, recs = replay(cfg, "benign")
    assert RANK[max_level(recs)] <= RANK["MONITOR"]
    assert a.trust.host.level in ("ALLOW", "MONITOR")


def test_admin_maintenance_bounded(cfg):
    """Bảo trì hợp lệ nhưng nhạy cảm: nút tối đa MONITOR, tài khoản quản trị tối đa RESTRICT (step-up)."""
    a, recs = replay(cfg, "admin")
    assert RANK[max_level(recs)] <= RANK["MONITOR"]
    assert RANK[max_level(recs, "user")] <= RANK["RESTRICT"]


@pytest.mark.parametrize("name", ["webshell", "webshell_slow", "fileless"])
def test_attacks_reach_isolate(cfg, name):
    a, recs = replay(cfg, name)
    assert max_level(recs) == "ISOLATE"


def test_insider_restricts_user(cfg):
    a, recs = replay(cfg, "insider")
    assert RANK[max_level(recs, "user")] >= RANK["RESTRICT"]


def test_records_are_wazuh_friendly(cfg):
    a, recs = replay(cfg, "webshell")
    kinds = {r["zt"]["kind"] for r in recs}
    assert {"agent", "alert", "trust", "heartbeat"} <= kinds

    def walk(o, path=""):
        if isinstance(o, dict):
            for k, v in o.items():
                walk(v, f"{path}.{k}")
        elif isinstance(o, list):
            for v in o:
                assert not isinstance(v, (dict, list)), f"mảng lồng tại {path}"
        else:
            assert o is not None, f"giá trị null tại {path}"
    for r in recs:
        walk(r)
    # kiểu dữ liệu nhất quán giữa các loại bản ghi (tránh xung đột mapping chỉ mục)
    types = {}

    def collect(o, path=""):
        if isinstance(o, dict):
            types.setdefault(path, set()).add("object")
            for k, v in o.items():
                collect(v, f"{path}.{k}")
        elif isinstance(o, bool):
            types.setdefault(path, set()).add("bool")
        elif isinstance(o, (int, float)):
            types.setdefault(path, set()).add("number")
        elif isinstance(o, list):
            types.setdefault(path, set()).add("list")
        else:
            types.setdefault(path, set()).add("string")
    for r in recs:
        collect(r)
    conflicts = {k: v for k, v in types.items() if len(v) > 1}
    assert not conflicts, conflicts
    al = [r for r in recs if r["zt"]["kind"] == "alert"][0]
    for k in ("rule", "severity", "risk", "trust", "decision", "mitre"):
        assert k in al["zt"]

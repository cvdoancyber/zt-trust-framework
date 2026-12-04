"""Lớp override của rule, hiệu chỉnh trọng số MAP noisy-OR và gợi ý ngoại lệ."""
import json
import os
import random

import pytest

from ztagent import calib
from ztagent.agent import Agent
from ztagent.rules import RuleEngine

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULES = os.path.join(ROOT, "rules", "default.yaml")

SHADOW_READ = {"type": "open", "pid": 700, "ppid": 1, "uid": 0, "euid": 0, "comm": "backupd",
               "exe": "/usr/local/bin/backupd", "path": "/etc/shadow", "flags": 0}


# --------------------------------------------------------------------------- override
def _engine(tmp_path, *overlays):
    d = tmp_path / "rules.d"
    d.mkdir(exist_ok=True)
    (d / "00-default.yaml").write_text(open(RULES, encoding="utf-8").read(), encoding="utf-8")
    for i, text in enumerate(overlays):
        (d / f"{50 + i}-overlay.yaml").write_text(text, encoding="utf-8")
    eng = RuleEngine()
    eng.load_paths([str(d)])
    return eng


def test_override_weight_except_and_disable(tmp_path):
    base = _engine(tmp_path)
    w0 = base.all_rules["ZT-FIL-001"].weight
    ev = dict(SHADOW_READ, name="backupd", access=["read"], tags=set(), lineage=["backupd"])
    assert base.all_rules["ZT-FIL-001"].matches(ev)
    eng = _engine(tmp_path, """
overrides:
  - override: ZT-FIL-001
    weight: 0.33
    except_add:
      - {name: [backupd], path: [/etc/shadow]}
  - override: ZT-NOPE-999
    weight: 0.1
""", """
overrides:
  - override: ZT-FIL-001
    weight: 0.44
  - override: ZT-IOU-003
    enabled: false
""")
    r = eng.all_rules["ZT-FIL-001"]
    assert r.weight == 0.44 != w0                    # tệp sau thắng tệp trước
    assert not r.matches(ev)                          # except_add đã nối thêm
    assert "ZT-IOU-003" not in {x.id for x in eng.rules}
    assert "ZT-IOU-003" in eng.all_rules
    assert any("ZT-NOPE-999" in line and "BỎ QUA" in line for line in eng.override_log)


def test_override_rejects_unknown_keys(tmp_path):
    with pytest.raises(ValueError):
        _engine(tmp_path, "overrides:\n  - {override: ZT-FIL-001, matchh: {}}\n")


def test_override_invalid_weight_rejected(tmp_path):
    with pytest.raises(ValueError):
        _engine(tmp_path, "overrides:\n  - {override: ZT-FIL-001, weight: 1.5}\n")


# --------------------------------------------------------------------------- MAP noisy-OR
def _synthetic(true_w, n, seed=1, fixed=0.0):
    """Sinh dữ liệu đúng theo mô hình noisy-OR (kiểm tra khả năng khôi phục tham số)."""
    rnd = random.Random(seed)
    ids = sorted(true_w)
    out = []
    for _ in range(n):
        s = tuple(sorted(rnd.sample(ids, rnd.randint(1, 2))))
        q = 1.0 - fixed
        for r in s:
            q *= 1.0 - true_w[r]
        out.append(calib.Sample(s, fixed, int(rnd.random() < 1.0 - q)))
    return out


def test_fit_map_recovers_true_weights_with_weak_prior():
    true_w = {"A": 0.9, "B": 0.2, "C": 0.6, "D": 0.05}
    prior = {"A": 0.5, "B": 0.5, "C": 0.5, "D": 0.5}
    res = calib.fit_map(_synthetic(true_w, 20000), prior, kappa=1.0)
    for r, w in true_w.items():
        assert abs(res.weights[r] - w) < 0.04, (r, res.weights[r], w)
    assert res.metrics["fitted"]["log_loss"] < res.metrics["prior"]["log_loss"]


def test_fit_map_strong_prior_stays_near_expert():
    true_w = {"A": 0.9, "B": 0.2}
    prior = {"A": 0.5, "B": 0.5}
    res = calib.fit_map(_synthetic(true_w, 40), prior, kappa=1e4)
    assert all(abs(res.weights[r] - 0.5) < 0.03 for r in prior)


def test_fit_map_handles_fixed_detector_mass():
    true_w = {"A": 0.3, "B": 0.7}
    res = calib.fit_map(_synthetic(true_w, 20000, fixed=0.4), {"A": 0.5, "B": 0.5}, kappa=1.0)
    assert abs(res.weights["A"] - 0.3) < 0.05 and abs(res.weights["B"] - 0.7) < 0.05


def test_cross_validation_and_overlay_roundtrip(tmp_path):
    true_w = {"ZT-FIL-001": 0.95, "ZT-EXE-004": 0.15}
    eng = RuleEngine()
    eng.load_paths([RULES])
    prior = eng.weights()
    samples = _synthetic(true_w, 3000, seed=5)
    cv = calib.cross_validate(samples, prior, kappas=(1, 100, 10000), k=3)
    assert cv["best_kappa"] in (1, 100)                # dữ liệu nhiều -> tiên nghiệm yếu thắng
    res = calib.fit_map(samples, prior, kappa=cv["best_kappa"])
    text = calib.overlay_yaml(res)
    p = tmp_path / "50-calibrated.yaml"
    p.write_text(text, encoding="utf-8")
    eng2 = RuleEngine()
    eng2.load_paths([RULES, str(p)])
    assert abs(eng2.all_rules["ZT-EXE-004"].weight - 0.15) < 0.06
    assert abs(eng2.all_rules["ZT-FIL-001"].weight - 0.95) < 0.06


# --------------------------------------------------------------------------- nhật ký thật
def _alerts_from_agent(cfg, tmp_path, events):
    a = Agent(cfg, live=False, log_dir=str(tmp_path), state_dir="", start_ts=1000.0)
    a.start(1000.0)
    recs = []
    for i, ev in enumerate(events):
        recs += a.handle(dict(ev, ts=1001.0 + i))
    return [r for r in recs if r.get("zt", {}).get("kind") == "alert"]


def test_alert_view_parses_agent_output(cfg, tmp_path):
    recs = _alerts_from_agent(cfg, tmp_path, [SHADOW_READ])
    assert recs
    v = calib.alert_view(json.loads(json.dumps(recs[0])))
    assert "ZT-FIL-001" in v["ids"] and v["weights"]["ZT-FIL-001"] > 0
    assert v["path"] == "/etc/shadow" and v["name"] == "backupd" and v["ts"] > 0


def test_suggest_exceptions_closes_the_loop(cfg, tmp_path):
    recs = _alerts_from_agent(cfg, tmp_path, [dict(SHADOW_READ, pid=700 + i) for i in range(25)])
    log = tmp_path / "learn-alerts.json"
    log.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in recs), encoding="utf-8")
    sugg = calib.suggest_exceptions(calib.iter_alerts([str(log)]), min_count=20)
    assert any(s["rule"] == "ZT-FIL-001" for s in sugg)
    overlay = tmp_path / "60-exceptions.yaml"
    overlay.write_text(calib.exceptions_yaml(sugg), encoding="utf-8")
    eng = RuleEngine()
    eng.load_paths([RULES, str(overlay)])
    ev = dict(SHADOW_READ, name="backupd", access=["read"], tags=set(), lineage=["backupd"])
    assert not eng.all_rules["ZT-FIL-001"].matches(ev)
    # tiến trình khác đọc /etc/shadow vẫn bị phát hiện
    assert eng.all_rules["ZT-FIL-001"].matches(dict(ev, name="python3", comm="python3"))


def test_windows_labeling(tmp_path):
    p = tmp_path / "w.csv"
    p.write_text("start,end,label,host\n2026-01-01T00:00:00Z,2026-01-01T01:00:00Z,1,lab1\n",
                 encoding="utf-8")
    w = calib.load_windows(str(p))
    t = calib.parse_ts("2026-01-01T00:30:00Z")
    assert calib.label_for({"ts": t, "host": "lab1"}, w, 0) == 1
    assert calib.label_for({"ts": t, "host": "other"}, w, 0) == 0
    assert calib.label_for({"ts": t + 7200, "host": "lab1"}, w, None) is None


def test_groundtruth_jsonl_windows(tmp_path):
    p = tmp_path / "gt.jsonl"
    p.write_text('{"technique":"benign","scenario":"x","start":100,"end":200,"host":"h"}\n'
                 '{"technique":"T1003.008","scenario":"shadow","start":150,"end":160,"host":"h"}\n',
                 encoding="utf-8")
    w = calib.load_windows(str(p), margin=2.0)
    assert calib.label_for({"ts": 155, "host": "h"}, w, None) == 1     # tấn công thắng
    assert calib.label_for({"ts": 161.5, "host": "h"}, w, None) == 1   # trong biên trễ
    assert calib.label_for({"ts": 190, "host": "h"}, w, None) == 0
    assert calib.label_for({"ts": 250, "host": "h"}, w, None) is None


def test_detector_exceptions_filter(tmp_path):
    from ztagent.rules import Indicator
    p = tmp_path / "70-det.yaml"
    p.write_text("detector_exceptions:\n  - id: DET-DLX\n    except:\n"
                 "      - {name: [a], parent_name: [bash]}\n", encoding="utf-8")
    eng = RuleEngine()
    eng.load_paths([RULES, str(p)])
    ind = [Indicator("DET-DLX", "x", 0.6, [], "execution", False, "detector"),
           Indicator("DET-KC", "y", 0.7, [], "", False, "detector")]
    kept = eng.filter_detectors({"name": "a", "parent_name": "bash"}, ind)
    assert [i.id for i in kept] == ["DET-KC"]
    assert [i.id for i in eng.filter_detectors({"name": "b", "parent_name": "bash"}, ind)] == \
        ["DET-DLX", "DET-KC"]
    with pytest.raises(ValueError):
        bad = tmp_path / "71.yaml"
        bad.write_text("detector_exceptions:\n  - {id: ZT-FIL-001, except: [{name: [x]}]}\n")
        RuleEngine().load_paths([RULES, str(bad)])

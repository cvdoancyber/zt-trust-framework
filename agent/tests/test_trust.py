"""Kiểm thử các tính chất toán học của mô hình Trust Score (Chương 2)."""
import math

import pytest

from ztagent.rules import Indicator
from ztagent.trust import TrustEngine, TrustModel, noisy_or


def test_noisy_or_properties():
    assert noisy_or([]) == 0.0
    assert noisy_or([0.4]) == pytest.approx(0.4)
    assert noisy_or([0.5, 0.5]) == pytest.approx(0.75)
    ws = [0.3, 0.6, 0.2]
    b = noisy_or(ws)
    assert max(ws) <= b <= min(1.0, sum(ws))          # cận dưới/cận trên
    assert noisy_or(ws + [0.1]) > b                    # đơn điệu tăng


def test_calibration_beta():
    m = TrustModel(beta=0.6)
    assert m.trust(0) == 100.0
    assert m.raw_level(m.trust(1.0)) == "RESTRICT"     # một sự kiện nghiêm trọng
    assert m.trust(1.0) == pytest.approx(54.88, abs=0.01)
    assert m.raw_level(m.trust(2.0)) == "ISOLATE"      # hai sự kiện nghiêm trọng
    assert m.raw_level(m.trust(0.37)) == "ALLOW"       # một sự kiện r < 0.372 không đổi mức
    assert m.raw_level(m.trust(0.75)) == "MONITOR"     # một sự kiện mức cao


def test_boundedness_and_monotonicity():
    m = TrustModel(beta=0.6)
    prev = 101
    for r in [0, 0.1, 0.5, 1, 2, 5, 50]:
        t = m.trust(r)
        assert 0 < t <= 100
        assert t < prev
        prev = t


def test_recovery_time_formula():
    m = TrustModel(beta=0.6)
    h = 3600.0
    # rủi ro tạm 1.0, không có rủi ro bền vững: thời gian để T >= 85
    tr = m.recovery_time(1.0, 0.0, 85.0, h)
    r_at = 1.0 * 2 ** (-tr / h)
    assert m.trust(r_at) == pytest.approx(85.0, abs=1e-6)
    # rủi ro bền vững lớn: không bao giờ hồi phục nếu không có SOC xác nhận
    assert m.recovery_time(0.2, 0.5, 85.0, h) == math.inf


def test_low_and_slow_steady_state():
    m = TrustModel(beta=0.6)
    r_star = m.steady_state_risk(0.15, 600, 3600)      # r=0.15 mỗi 10 phút
    assert r_star == pytest.approx(1.37, abs=0.01)
    assert m.raw_level(m.trust(r_star)) == "RESTRICT"


def _ev(t, pid=100, uid=1000):
    return {"type": "exec", "ts": t, "pid": pid, "uid": uid, "euid": uid, "auid": uid,
            "name": "x", "tags": set(), "lineage": ["x"], "lineage_pids": [pid],
            "lineage_keys": [f"{pid}:0"]}


def test_engine_decay_persistence_and_hysteresis(cfg):
    eng = TrustEngine(cfg, "h")
    crit = Indicator("C", "crit", 1.0, persistent=True)
    res = eng.apply(_ev(0.0), [crit])
    assert res["risk"] == pytest.approx(1.0)
    assert eng.host.level == "RESTRICT"
    assert eng.host.r_p == pytest.approx(0.5) and eng.host.r_t == pytest.approx(0.5)
    # sau 1 chu kỳ bán rã: phần tạm giảm một nửa, phần bền vững giữ nguyên
    eng.tick(3600.0)
    assert eng.host.r_t == pytest.approx(0.25, rel=1e-6)
    assert eng.host.r_p == pytest.approx(0.5)
    # rất lâu sau: T tiến tới 100*exp(-0.6*0.5) = 74.08 -> vẫn MONITOR (cần SOC xác nhận)
    for k in range(1, 200):
        eng.tick(3600.0 + k * 600)
    assert eng.host.level == "MONITOR"
    ch = eng.ack("host", "h", 3600.0 + 200 * 600)
    assert ch and ch["level"] == "ALLOW"


def test_hysteresis_requires_dwell(cfg):
    eng = TrustEngine(cfg, "h")
    eng.apply(_ev(0.0), [Indicator("M", "m", 0.45)])
    assert eng.host.level == "MONITOR"                  # T = 76.3
    # T vượt 80 nhưng chưa vượt 85 -> chưa được nâng mức
    t = 0.0
    while eng.model.trust(eng.host.r_t) < 82:
        t += 10
        eng.tick(t)
    assert eng.host.level == "MONITOR"
    # chờ tới khi T >= 85 và duy trì >= dwell giây
    while eng.host.level != "ALLOW":
        t += 10
        eng.tick(t)
        assert t < 20000
    assert eng.model.trust(eng.host.r_t) >= 85


def test_context_multiplier_bounds(cfg):
    eng = TrustEngine(cfg, "h")
    ev = _ev(0.0)
    ev["tags"] = {"network_service"}
    ev["euid"] = 0
    m = eng.context_multiplier(ev, [Indicator("X", "x", 0.5, tactic="execution")])
    assert m == pytest.approx(1.8)                      # 1.5 * 1.2
    ev["tags"] = {"package_manager"}
    ev["type"] = "open"
    m2 = eng.context_multiplier(ev, [Indicator("X", "x", 0.5)])
    assert m2 == pytest.approx(0.3)


def test_anomaly_alone_bounded(cfg):
    eng = TrustEngine(cfg, "h")
    for k in range(50):                                 # 50 hành vi mới lạ liên tiếp
        eng.apply(_ev(float(k)), [], anomaly=1.0)
    assert eng.host.r_a == pytest.approx(0.3)
    assert eng.model.trust(eng.host.risk()) >= 83.5
    assert eng.host.level == "ALLOW"

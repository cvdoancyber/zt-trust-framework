"""Điểm bất thường liên tục: Good–Turing cho cặp hành vi, rừng cô lập cho cửa sổ thực thể."""
import json
import math
import random

from ztagent.agent import Agent
from ztagent.anomaly import (FEATURES, IsolationForest, RarityScorer, WindowAnomaly, c_factor,
                             quantile)
from ztagent.baseline import Baseline


# --------------------------------------------------------------------------- Good–Turing
def _fill(r, ctx, items):
    for it, n in items.items():
        for _ in range(n):
            r.observe(f"{ctx}>{it}")


def test_rarity_closed_vs_open_context():
    r = RarityScorer({}, full_score_p0=0.005, rare_count=2)
    _fill(r, "x:nginx", {"/usr/sbin/nginx": 400})                      # ngữ cảnh đóng
    _fill(r, "x:bash", {f"/usr/bin/t{i}": (1 if i % 2 else 3) for i in range(200)})   # mở, đuôi dài
    closed = r.score("x:nginx>/bin/sh")
    opened = r.score("x:bash>/tmp/new")
    assert closed > 0.9                       # dịch vụ sinh hành vi mới: rất bất thường
    assert opened < 0.6 and opened < closed   # shell nhiều mục chỉ gặp 1 lần: ít bất thường hơn
    assert r.score("x:nginx>/usr/sbin/nginx") == 0.0          # hành vi quen
    assert r.score("x:unknown>/bin/sh") < 0.2                  # ngữ cảnh chưa có dữ liệu: điểm thấp


def test_rarity_bounded_monotone_in_evidence():
    r = RarityScorer({}, full_score_p0=0.005, rare_count=2)
    prev = -1.0
    for n in (1, 5, 20, 100, 1000):
        _fill(r, "x:cron", {"/usr/bin/run-parts": n - max(0, r.ctx.get("x:cron", [0, 0])[0])})
        s = r.score("x:cron>/bin/nc")
        assert 0.0 <= s <= 1.0 and s >= prev   # càng nhiều bằng chứng ngữ cảnh đóng, điểm càng cao
        prev = s
    _fill(r, "x:cron", {"/bin/nc": 1})
    assert r.score("x:cron>/bin/nc") < prev   # đã thấy 1 lần: điểm giảm một nửa
    _fill(r, "x:cron", {"/bin/nc": 1})
    assert r.score("x:cron>/bin/nc") == 0.0


def test_rarity_context_stats_rebuilt_from_counts():
    counts = {"x:a>1": 1, "x:a>2": 1, "x:a>3": 5, "n:b>443": 2}
    r = RarityScorer(dict(counts))
    assert r.ctx["x:a"] == [7, 2] and r.ctx["n:b"] == [2, 0]
    r.observe("x:a>1")                         # 1 -> 2: bớt một mục chỉ gặp một lần
    assert r.ctx["x:a"] == [8, 1]


def test_baseline_rarity_mode_and_file_keys(cfg):
    cfg["baseline"].update(scorer="rarity", learning_hours=0.0)
    b = Baseline(cfg, None, start_ts=1.0)
    ev = {"type": "open", "ts": 10.0, "name": "php-fpm", "path": "/etc/shadow", "access": ["read"]}
    assert any(k.startswith("f:php-fpm>") for k in b.keys_for(ev))
    for i in range(50):
        b.update({"type": "exec", "ts": 1.0, "parent_name": "php-fpm", "exe": "/usr/sbin/php-fpm"},
                 False)
    a = b.novelty({"type": "exec", "ts": 11.0, "parent_name": "php-fpm", "exe": "/bin/sh"})
    assert 0.6 < a <= 1.0
    cfg["baseline"]["scorer"] = "binary"
    b2 = Baseline(cfg, None, start_ts=1.0)
    assert b2.novelty({"type": "exec", "ts": 11.0, "parent_name": "x", "exe": "/bin/sh"}) == 1.0
    assert b2.keys_for(ev) == []               # chế độ nhị phân giữ nguyên khóa cũ


# --------------------------------------------------------------------------- rừng cô lập
def _auc(pos, neg):
    allv = sorted([(v, 1) for v in pos] + [(v, 0) for v in neg])
    rank_sum, i = 0.0, 0
    while i < len(allv):
        j = i
        while j < len(allv) and allv[j][0] == allv[i][0]:
            j += 1
        r = (i + j + 1) / 2.0
        rank_sum += r * sum(1 for k in range(i, j) if allv[k][1] == 1)
        i = j
    return (rank_sum - len(pos) * (len(pos) + 1) / 2.0) / (len(pos) * len(neg))


def test_c_factor_and_quantile():
    assert c_factor(1) == 0.0 and c_factor(2) == 1.0
    assert abs(c_factor(256) - 10.2448) < 1e-3
    assert quantile([1, 2, 3, 4], 0.5) == 2.5


def test_isolation_forest_separates_outliers_and_roundtrips():
    rnd = random.Random(1)
    X = [[rnd.gauss(0, 1), rnd.gauss(0, 1), rnd.gauss(5, 0.5)] for _ in range(500)]
    out = [[rnd.uniform(5, 8) * rnd.choice((-1, 1)), rnd.gauss(0, 1), rnd.gauss(5, 0.5)]
           for _ in range(30)]
    f = IsolationForest(100, 256, seed=3).fit(X)
    s_in = [f.score(x) for x in X[:200]]
    s_out = [f.score(x) for x in out]
    assert all(0.0 < s < 1.0 for s in s_in + s_out)
    assert _auc(s_out, s_in) > 0.97
    g = IsolationForest.from_dict(json.loads(json.dumps(f.to_dict())))
    assert all(abs(f.score(x) - g.score(x)) < 1e-12 for x in out[:5])
    f2 = IsolationForest(100, 256, seed=3).fit(X)
    assert f2.score(out[0]) == f.score(out[0])           # tất định theo seed


# --------------------------------------------------------------------------- cửa sổ thực thể
def _wcfg(cfg, tmp_path=None):
    cfg["baseline"]["window"].update(enabled=True, seconds=10, min_events=2, min_train_windows=40,
                                     trees=60, sample_size=128, threshold_quantile=0.98)
    return cfg


_RND = random.Random(11)


def _normal_window(t0, prog="curl", uid=1000, user="alice"):
    """Một cửa sổ bình thường: 2–4 kết nối HTTPS tới 1–2 máy chủ quen."""
    evs = []
    for k in range(_RND.randint(2, 4)):
        evs.append({"type": "connect", "ts": t0 + k, "name": prog, "uid": uid, "user": user,
                    "daddr": f"93.184.216.{34 + (k % 2)}", "dport": 443, "remote": "public"})
    return evs


def test_window_anomaly_learns_then_flags_scan(cfg):
    w = WindowAnomaly(_wcfg(cfg), None)
    t = 0.0
    for i in range(60):                                     # pha học: 60 cửa sổ bình thường
        for ev in _normal_window(t):
            w.observe(ev, 0.0, learning=True)
        t += 10.0
    w.flush(t + 100, learning=True, force=True)
    assert w.maybe_fit(learning=True) == []                 # vẫn đang học: chưa huấn luyện
    fitted = dict(w.maybe_fit(learning=False))
    assert fitted.get("prog", 0) >= 40 and w.fitted("prog")
    t += 200
    for ev in _normal_window(t):                            # cửa sổ bình thường sau pha học
        w.observe(ev, 0.0, learning=False)
    normal = w.flush(t + 50, learning=False, force=True)
    assert all(r["a"] < 0.5 for r in normal)
    t += 100
    for p in range(40):                                     # quét cổng: nhiều đích, nhiều cổng
        w.observe({"type": "connect", "ts": t + p * 0.1, "name": "curl", "uid": 1000,
                   "user": "alice", "daddr": f"10.0.0.{p}", "dport": 1000 + p,
                   "remote": "private"}, 0.0, learning=False)
    hits = w.flush(t + 50, learning=False, force=True)
    prog = [r for r in hits if r["kind"] == "prog"]
    assert prog and prog[0]["a"] >= 0.5
    assert prog[0]["top"][0]["feature"] in ("dport_distinct", "dst_distinct", "connects", "events")


def test_window_model_persists(cfg, tmp_path):
    w = WindowAnomaly(_wcfg(cfg), str(tmp_path))
    t = 0.0
    for i in range(50):
        for ev in _normal_window(t):
            w.observe(ev, 0.0, learning=True)
        t += 10.0
    w.flush(t + 100, learning=True, force=True)
    w.maybe_fit(learning=False)
    w2 = WindowAnomaly(_wcfg(cfg), str(tmp_path))
    assert w2.fitted("prog") and w2.models["prog"]["n"] == w.models["prog"]["n"]
    x = [1.0] * len(FEATURES)
    assert w2.score("prog", x)["s"] == w.score("prog", x)["s"]


def test_agent_window_alert_and_bounded_trust(cfg, tmp_path):
    """Đầu-cuối: cửa sổ bất thường sinh cảnh báo có giải thích; riêng bất thường không hạ
    Trust Score xuống dưới 100·e^(-beta·A_max) (vẫn ở mức ALLOW)."""
    cfg = _wcfg(cfg)
    cfg["baseline"].update(learning_hours=600 / 3600.0, scorer="rarity")
    a = Agent(cfg, live=False, log_dir=str(tmp_path), state_dir="", start_ts=0.0)
    a.start(0.0)
    # cô lập phần bất thường: tắt rule và bộ phát hiện (quét cổng sẽ kích hoạt DET-SCN)
    a.rules.evaluate = lambda ev: []
    a.detectors.process = lambda ev, found: []
    t = 1.0
    while t < 600:
        for ev in _normal_window(t):
            a.handle(dict(ev, pid=4242, ppid=1, euid=1000, comm="curl", exe="/usr/bin/curl"))
        a.tick(t + 9.5)
        t += 10.0
    a.tick(605.0)
    assert a.windows.fitted("prog")
    recs = []
    for p in range(60):
        recs += a.handle({"type": "connect", "ts": 700 + p * 0.1, "pid": 4242, "ppid": 1,
                          "uid": 1000, "euid": 1000, "user": "alice", "comm": "curl",
                          "exe": "/usr/bin/curl", "daddr": f"10.9.0.{p}", "dport": 2000 + p,
                          "remote": "private"})
    recs += a.tick(720.0)
    win = [r for r in recs if r.get("zt", {}).get("anomaly_window")]
    assert win, "cần một cảnh báo cửa sổ bất thường"
    aw = win[0]["zt"]["anomaly_window"]
    assert aw["entity_kind"] in ("prog", "user") and aw["a"] >= 0.5 and aw["top"]
    floor = 100.0 * math.exp(-a.trust.model.beta * a.trust.a_max) - 1e-6
    snap = a.trust.snapshot(721.0)
    assert snap["host"]["trust"] >= floor
    assert all(u["trust"] >= floor for u in snap["users"])

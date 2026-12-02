#!/usr/bin/env python3
"""Mô phỏng hành vi mô hình Trust Score trên các kịch bản tổng hợp (ztagent.sim).

Kết quả là MINH HỌA HÀNH VI MÔ HÌNH, không phải số liệu đo trên hệ thống thật.
    python3 experiments/simulation/run_simulation.py --out results/sim
Đầu ra: summary.csv, trajectories.csv, trajectories.png, sensitivity.csv
"""
import argparse
import csv
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT = os.path.join(HERE, "..", "..", "agent")
sys.path.insert(0, AGENT)

from ztagent.agent import Agent          # noqa: E402
from ztagent.config import load_config   # noqa: E402
from ztagent.sim import build            # noqa: E402

RANK = {"ALLOW": 0, "MONITOR": 1, "RESTRICT": 2, "ISOLATE": 3}


class RecordingAgent(Agent):
    def __init__(self, *a, watch_user=None, **kw):
        super().__init__(*a, **kw)
        self.watch_user = watch_user
        self.series = []            # (t, T_host, T_user)

    def tick(self, t=None, force_heartbeat=False):
        out = super().tick(t, force_heartbeat)
        st = self.trust.entities.get(("user", str(self.watch_user))) if self.watch_user else None
        tu = self.trust._trust_of(st) if st else 100.0
        self.series.append((t, self.trust._trust_of(self.trust.host), tu))
        return out


def make_cfg(overrides=None, log_dir=None):
    cfg = load_config(os.path.join(AGENT, "config", "ztagent.yaml"), overrides or [])
    cfg["agent"]["rules_paths"] = [os.path.join(AGENT, "rules")]
    cfg["agent"]["hostname"] = "web01"
    cfg["agent"]["state_dir"] = ""
    cfg["agent"]["log_dir"] = log_dir or tempfile.mkdtemp(prefix="ztsim-")
    cfg["agent"]["heartbeat_seconds"] = 60
    cfg["baseline"]["learning_hours"] = 1.0
    cfg["context"]["admin_users"] = ["admin"]
    return cfg


def run(name, overrides=None, watch_user=None, tail=3600):
    s = build(name)
    cfg = make_cfg(overrides)
    a = RecordingAgent(cfg, live=False, start_ts=s.t0, watch_user=watch_user)
    a.run_replay(s.sorted_events(), tail_seconds=tail)
    attack_t = min((t for t, _ in s.labels), default=None)
    return a, s, attack_t


def first_level_time(series, attack_t, level, which=1):
    th = {"MONITOR": 80, "RESTRICT": 60, "ISOLATE": 40}[level]
    for row in series:
        if attack_t is not None and row[0] >= attack_t and row[which] < th:
            return row[0] - attack_t
    return None


def summarize(out_dir):
    rows = []
    specs = [("benign", None), ("admin", 1000), ("webshell", None), ("webshell_slow", None),
             ("insider", 1001), ("fileless", 1002)]
    data = {}
    for name, uid in specs:
        a, s, t_att = run(name, watch_user=uid)
        data[name] = (a, s, t_att)
        min_h = min(r[1] for r in a.series)
        min_u = min(r[2] for r in a.series)
        row = {"scenario": name, "events": a.stats["events"], "alerts": a.stats["alerts"],
               "min_host_trust": round(min_h, 1), "min_user_trust": round(min_u, 1)}
        for lvl in ("MONITOR", "RESTRICT", "ISOLATE"):
            v = first_level_time(a.series, t_att, lvl, 1)
            row[f"host_{lvl.lower()}_s"] = "" if v is None else round(v, 1)
            vu = first_level_time(a.series, t_att, lvl, 2)
            row[f"user_{lvl.lower()}_s"] = "" if vu is None else round(vu, 1)
        rows.append(row)
    with open(os.path.join(out_dir, "summary.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    return rows, data


def export_trajectories(data, out_dir):
    """Ghi quỹ đạo đầy đủ (mỗi tick) để vẽ lại bằng công cụ khác (Excel, LaTeX/pgfplots...)."""
    p = os.path.join(out_dir, "trajectories.csv")
    with open(p, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["scenario", "t_s", "attack_start_s", "trust_host", "trust_user"])
        for name, (a, s, t_att) in data.items():
            att = "" if t_att is None else round(t_att - s.t0, 1)
            for t, th, tu in a.series:
                w.writerow([name, round(t - s.t0, 1), att, round(th, 2), round(tu, 2)])
    return p


def plot_trajectories(data, out_dir):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    fig, axes = plt.subplots(2, 2, figsize=(11, 7), sharey=True)
    panels = [("benign", 1, "Hoạt động bình thường (nút)"),
              ("webshell_slow", 1, "Web shell, các bước cách 5 phút (nút)"),
              ("insider", 2, "Nội gián hành động chậm (tài khoản alice)"),
              ("fileless", 1, "Mã độc không tệp (nút)")]
    for ax, (name, col, title) in zip(axes.flat, panels):
        a, s, t_att = data[name]
        t0 = s.t0
        xs = [(r[0] - t0) / 3600 for r in a.series]
        ys = [r[col] for r in a.series]
        for lo, hi, c in ((80, 101, "#e8f5e9"), (60, 80, "#fff8e1"), (40, 60, "#ffe0b2"),
                          (0, 40, "#ffcdd2")):
            ax.axhspan(lo, hi, color=c, zorder=0)
        ax.plot(xs, ys, color="#1f3b73", lw=1.6, zorder=3)
        if t_att:
            ax.axvline((t_att - t0) / 3600, color="#b71c1c", ls="--", lw=1, zorder=2)
        ax.set_title(title, fontsize=10)
        ax.set_ylim(0, 101)
        ax.set_xlabel("thời gian (giờ)")
        ax.grid(alpha=0.25)
    for ax in axes[:, 0]:
        ax.set_ylabel("Trust Score")
    fig.suptitle("Quỹ đạo Trust Score trên dữ liệu MÔ PHỎNG (nền: ALLOW / MONITOR / RESTRICT / ISOLATE)",
                 fontsize=11)
    fig.tight_layout()
    p = os.path.join(out_dir, "trajectories.png")
    fig.savefig(p, dpi=150)
    return p


def sensitivity(out_dir):
    betas = [0.4, 0.5, 0.6, 0.7, 0.8]
    hls = [1800, 3600, 7200]
    rows = []
    for b in betas:
        for h in hls:
            ov = [f"trust.beta={b}", f"trust.half_life_seconds.host={h}",
                  f"trust.half_life_seconds.user={h}"]
            a, s, t = run("webshell_slow", ov)
            iso = first_level_time(a.series, t, "ISOLATE")
            a2, _, _ = run("admin", ov, watch_user=1000)
            a3, _, t3 = run("insider", ov, watch_user=1001)
            a4, _, _ = run("benign", ov)
            rows.append({
                "beta": b, "half_life_s": h,
                "webshell_slow_isolate_s": "" if iso is None else round(iso, 1),
                "insider_user_restrict_s": (lambda v: "" if v is None else round(v, 1))(
                    first_level_time(a3.series, t3, "RESTRICT", 2)),
                "admin_min_host": round(min(r[1] for r in a2.series), 1),
                "admin_min_user": round(min(r[2] for r in a2.series), 1),
                "benign_min_host": round(min(r[1] for r in a4.series), 1)})
    with open(os.path.join(out_dir, "sensitivity.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="results/sim")
    ap.add_argument("--no-sensitivity", action="store_true")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    rows, data = summarize(args.out)
    for r in rows:
        print(r)
    print("quỹ đạo:", export_trajectories(data, args.out))
    print("hình:", plot_trajectories(data, args.out))
    if not args.no_sensitivity:
        for r in sensitivity(args.out):
            print(r)


if __name__ == "__main__":
    main()

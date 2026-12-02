#!/usr/bin/env python3
"""Vẽ Trust Score của nút theo thời gian từ alerts.json (heartbeat + trust + alert) kèm mốc ground truth.
    python3 plot_trust_timeline.py --alerts /var/log/ztagent/alerts.json --gt /var/log/zt-groundtruth.jsonl \
        --out results/trust_timeline.png
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from evaluate_detection import load_jsonl, ts_of   # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--alerts", nargs="+", required=True)
    ap.add_argument("--gt")
    ap.add_argument("--out", default="trust_timeline.png")
    a = ap.parse_args()
    pts = []
    for r in load_jsonl(a.alerts):
        z = r.get("zt", {})
        t = ts_of(r["timestamp"])
        if z.get("kind") == "heartbeat":
            pts.append((t, z["trust"]["host"]))
        elif z.get("kind") == "alert" and "host" in z.get("trust", {}):
            pts.append((t, z["trust"]["host"]))
        elif z.get("kind") == "trust" and z.get("entity") == "host":
            pts.append((t, z["entity_trust"]))
    if not pts:
        sys.exit("không có dữ liệu Trust Score")
    pts.sort()
    t0 = pts[0][0]
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    fig, ax = plt.subplots(figsize=(11, 4))
    for lo, hi, c in ((80, 101, "#e8f5e9"), (60, 80, "#fff8e1"), (40, 60, "#ffe0b2"), (0, 40, "#ffcdd2")):
        ax.axhspan(lo, hi, color=c, zorder=0)
    ax.step([(t - t0) / 60 for t, _ in pts], [v for _, v in pts], where="post", color="#1f3b73", lw=1.5)
    if a.gt:
        for g in load_jsonl([a.gt]):
            if g["technique"] == "benign":
                continue
            x = (float(g["start"]) - t0) / 60
            ax.axvline(x, color="#b71c1c", ls=":", lw=0.8)
            ax.text(x, 98, g["technique"], rotation=90, fontsize=7, va="top", color="#b71c1c")
    ax.set_ylim(0, 101)
    ax.set_xlabel("thời gian (phút)")
    ax.set_ylabel("Trust Score của nút")
    ax.set_title("Trust Score của nút theo thời gian (dữ liệu đo trong lab)")
    ax.grid(alpha=0.25)
    fig.tight_layout()
    fig.savefig(a.out, dpi=150)
    print("Đã lưu", a.out)


if __name__ == "__main__":
    main()

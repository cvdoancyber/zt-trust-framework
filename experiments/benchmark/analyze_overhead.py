#!/usr/bin/env python3
"""Phân tích kết quả run_overhead.sh: trung bình, độ lệch chuẩn, khoảng tin cậy 95%,
overhead (%) so với baseline, kiểm định Welch t-test; vẽ biểu đồ cột có thanh sai số.
    python3 analyze_overhead.py --dir results
"""
import argparse, csv, math, os, statistics as st
from collections import defaultdict

T95 = {1: 12.71, 2: 4.30, 3: 3.18, 4: 2.78, 5: 2.57, 6: 2.45, 7: 2.36, 8: 2.31, 9: 2.26,
       10: 2.23, 15: 2.13, 20: 2.09, 30: 2.04}

def t_crit(df):
    keys = sorted(T95)
    for k in keys:
        if df <= k:
            return T95[k]
    return 1.96

def welch_p(a, b):
    try:
        from scipy import stats
        return float(stats.ttest_ind(a, b, equal_var=False).pvalue)
    except Exception:
        return float("nan")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default="results")
    a = ap.parse_args()
    data = defaultdict(list)
    with open(os.path.join(a.dir, "overhead.csv")) as fh:
        for r in csv.DictReader(fh):
            data[(r["config"], r["mode"])].append(float(r["ns_per_op"]))
    modes = ["stat", "open", "openw", "exec", "connect"]
    configs = [c for c in ("baseline", "auditd", "ztagent") if any((c, m) in data for m in modes)]
    rows = []
    print("| Chế độ | Cấu hình | n | ns/op (TB ± CI95) | Overhead so với baseline | p (Welch) |")
    print("|---|---|---|---|---|---|")
    for m in modes:
        base = data.get(("baseline", m))
        for c in configs:
            v = data.get((c, m))
            if not v:
                continue
            mu = st.mean(v); sd = st.stdev(v) if len(v) > 1 else 0.0
            ci = t_crit(len(v) - 1) * sd / math.sqrt(len(v)) if len(v) > 1 else 0.0
            ov = (mu / st.mean(base) - 1) * 100 if base and c != "baseline" else 0.0
            p = welch_p(v, base) if base and c != "baseline" else float("nan")
            rows.append((m, c, len(v), mu, ci, ov, p))
            print(f"| {m} | {c} | {len(v)} | {mu:,.1f} ± {ci:,.1f} | "
                  f"{'' if c == 'baseline' else f'{ov:+.1f} %'} | {'' if math.isnan(p) else f'{p:.3g}'} |")
    with open(os.path.join(a.dir, "overhead_summary.csv"), "w", newline="") as fh:
        w = csv.writer(fh); w.writerow(["mode", "config", "n", "mean_ns", "ci95_ns", "overhead_pct", "p_welch"])
        w.writerows(rows)
    cpu_path = os.path.join(a.dir, "agent_cpu.csv")
    if os.path.exists(cpu_path):
        cpu = defaultdict(list); rss = defaultdict(list)
        with open(cpu_path) as fh:
            for r in csv.DictReader(fh):
                cpu[r["label"]].append(float(r["cpu_percent"])); rss[r["label"]].append(float(r["rss_mib"]))
        print("\n| Tác tử | CPU TB (%) | CPU p95 (%) | RSS max (MiB) |")
        print("|---|---|---|---|")
        for k in cpu:
            v = sorted(cpu[k]); p95 = v[int(0.95 * (len(v) - 1))]
            print(f"| {k} | {st.mean(v):.2f} | {p95:.2f} | {max(rss[k]):.1f} |")
    try:
        import matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot as plt
        fig, ax = plt.subplots(figsize=(9, 4.5))
        width = 0.8 / max(1, len(configs))
        colors = {"baseline": "#9e9e9e", "auditd": "#c62828", "ztagent": "#1565c0"}
        for j, c in enumerate(configs):
            xs, ys, es = [], [], []
            for i, m in enumerate(modes):
                base = data.get(("baseline", m)); v = data.get((c, m))
                if not v or not base:
                    continue
                rel = [x / st.mean(base) * 100 for x in v]
                xs.append(i + j * width); ys.append(st.mean(rel))
                es.append(t_crit(len(rel) - 1) * st.stdev(rel) / math.sqrt(len(rel)) if len(rel) > 1 else 0)
            ax.bar(xs, ys, width, yerr=es, capsize=3, label=c, color=colors.get(c))
        ax.axhline(100, color="black", lw=0.8)
        ax.set_xticks([i + width * (len(configs) - 1) / 2 for i in range(len(modes))])
        ax.set_xticklabels(modes)
        ax.set_ylabel("thời gian/thao tác (% so với baseline)")
        ax.set_title("Overhead của cơ chế giám sát (trung bình ± CI95)")
        ax.legend(); ax.grid(axis="y", alpha=0.3)
        fig.tight_layout(); fig.savefig(os.path.join(a.dir, "overhead.png"), dpi=150)
        print("\nĐã lưu", os.path.join(a.dir, "overhead.png"))
    except ImportError:
        pass

if __name__ == "__main__":
    main()

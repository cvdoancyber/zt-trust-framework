#!/usr/bin/env python3
"""Đánh giá điểm bất thường liên tục (Good–Turing + rừng cô lập) trên luồng sự kiện đã ghi.

So sánh ba cấu hình, mỗi cấu hình chạy hai lần (có và không có rule/bộ phát hiện):
    A  binary           điểm mới lạ nhị phân (phiên bản trước)
    B  rarity           điểm Good–Turing cấp sự kiện
    C  rarity + window  thêm rừng cô lập theo cửa sổ thực thể (mặc định mới)

Chỉ số (chỉ tính sau pha học):
    * số bước tấn công (ground truth) có cảnh báo bất kỳ / có cảnh báo do bất thường;
    * số cảnh báo trên giờ của các tiến trình KHÔNG thuộc kịch bản tấn công (nhãn theo cây tiến trình:
      script trong experiments/attacks và mọi hậu duệ là "tấn công", còn lại là "lành tính");
    * ROC-AUC cấp sự kiện của điểm a_k (nhị phân so với Good–Turing) và cấp cửa sổ của điểm s.

    python3 experiments/anomaly/evaluate_anomaly.py --events events.jsonl --gt groundtruth.jsonl \\
        --phases phases.txt --out experiments/results/build-vm/anomaly
"""
import argparse
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..", "..")
sys.path.insert(0, os.path.join(ROOT, "agent"))

from ztagent.agent import Agent                     # noqa: E402
from ztagent.calib import parse_ts                  # noqa: E402
from ztagent.config import load_config              # noqa: E402
from ztagent.sensor_replay import read_events       # noqa: E402

CONFIGS = [("A", "binary", "binary", False), ("B", "rarity", "rarity", False),
           ("C", "rarity+window", "rarity", True)]


def auc(pos, neg):
    if not pos or not neg:
        return None
    allv = sorted([(v, 1) for v in pos] + [(v, 0) for v in neg])
    rank_sum, i = 0.0, 0
    while i < len(allv):
        j = i
        while j < len(allv) and allv[j][0] == allv[i][0]:
            j += 1
        r = (i + j + 1) / 2.0
        rank_sum += r * sum(1 for k in range(i, j) if allv[k][1] == 1)
        i = j
    return round((rank_sum - len(pos) * (len(pos) + 1) / 2.0) / (len(pos) * len(neg)), 4)


def roc(pos, neg):
    pts = [(0.0, 0.0)]
    for th in sorted(set(pos + neg), reverse=True):
        tpr = sum(1 for v in pos if v >= th) / len(pos)
        fpr = sum(1 for v in neg if v >= th) / len(neg)
        pts.append((fpr, tpr))
    pts.append((1.0, 1.0))
    return pts


def merge(iv):
    out = []
    for lo, hi in sorted(iv):
        if out and lo <= out[-1][1]:
            out[-1][1] = max(out[-1][1], hi)
        else:
            out.append([lo, hi])
    return out


def attack_pids(events, marker="/experiments/attacks/"):
    """Tiến trình thuộc kịch bản tấn công: script trong experiments/attacks và mọi hậu duệ
    (theo ppid tại lần đầu xuất hiện). Dùng để gán nhãn sự kiện, cảnh báo và cửa sổ."""
    pids, seen = set(), set()
    for ev in events:
        pid, ppid = int(ev.get("pid", 0)), int(ev.get("ppid", 0))
        if ev.get("type") == "exec" and marker in (ev.get("cmdline") or ""):
            pids.add(pid)
        elif pid not in seen and ppid in pids:
            pids.add(pid)
        seen.add(pid)
    return pids


def run(events, cfg, rules_on, learn_until, attack, tick_s=5.0):
    with tempfile.TemporaryDirectory() as d:
        a = Agent(cfg, live=False, log_dir=d, state_dir="", start_ts=float(events[0]["ts"]))
        a.start(float(events[0]["ts"]))
        if not rules_on:
            a.rules.evaluate = lambda ev: []
            a.detectors.process = lambda ev, found: []
        ev_scores, win_scores, now = [], [], {"t": 0.0}
        nov = a.baseline.novelty

        def novelty(ev):
            v = nov(ev)
            if ev["ts"] >= learn_until:
                ev_scores.append((int(ev.get("pid", 0)) in attack, v))
            return v
        a.baseline.novelty = novelty
        finish = a.windows._finish

        def _finish(closed, t, learning):
            if not learning:
                for (kind, _), w in closed:
                    if w.n + w.spawned >= a.windows.min_events and a.windows.fitted(kind):
                        r = a.windows.score(kind, w.vector())
                        win_scores.append((bool(w.pids & attack), kind, r["s"], r["a"]))
            return finish(closed, t, learning)
        a.windows._finish = _finish
        recs, last_tick = [], float(events[0]["ts"])
        for ev in events:
            t = float(ev["ts"])
            now["t"] = t
            recs += a.handle(dict(ev))
            if t - last_tick >= tick_s:
                recs += a.tick(t)
                last_tick = t
        t_end = float(events[-1]["ts"]) + cfg["baseline"]["window"]["seconds"] + 1
        now["t"] = t_end
        recs += a.tick(t_end)
        fitted = {k: a.windows.fitted(k) for k in a.windows.KINDS}
        train_n = {k: (a.windows.models[k]["n"] if a.windows.fitted(k) else 0) for k in a.windows.KINDS}
    alerts = []
    for r in recs:
        z = r.get("zt") or {}
        if z.get("kind") != "alert":
            continue
        kind = "window" if z.get("anomaly_window") else ("anomaly" if not z.get("indicators") else "rule")
        pids = set(z.get("anomaly_window", {}).get("pids") or []) | {int((r.get("process") or {}).get("pid") or 0)}
        alerts.append((parse_ts(r["timestamp"]), kind, bool(pids & attack)))
    return alerts, ev_scores, win_scores, fitted, train_n


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--events", required=True)
    ap.add_argument("--gt", required=True)
    ap.add_argument("--phases", required=True, help="tệp phases.txt do script ghi (learn/eval)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--window-seconds", type=float, default=20)
    ap.add_argument("--min-train", type=int, default=30)
    ap.add_argument("--margin", type=float, default=5.0)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    events = read_events(a.events)
    phases = dict(line.split() for line in open(a.phases) if line.strip())
    t0 = float(events[0]["ts"])
    learn_until = float(phases["eval_start"])
    t_end = float(phases.get("eval_end", events[-1]["ts"]))
    gt = [json.loads(x) for x in open(a.gt) if x.strip()]
    steps = [(float(g["start"]), float(g["end"]), g["technique"], g.get("scenario", ""))
             for g in gt if g["technique"] != "benign" and float(g["start"]) >= learn_until]
    attack = attack_pids(events)
    benign_s = t_end - learn_until          # tải lành tính chạy suốt pha đánh giá
    yaml_path = os.path.join(ROOT, "agent", "config", "ztagent.yaml")
    results, curves, win_auc = {}, {}, {}
    for tag, name, scorer, window in CONFIGS:
        for rules_on in (True, False):
            cfg = load_config(yaml_path, [])
            cfg["agent"]["rules_paths"] = [os.path.join(ROOT, "agent", "rules")]
            cfg["output"]["integrity"]["enabled"] = False
            cfg["baseline"].update(learning_hours=(learn_until - t0) / 3600.0, scorer=scorer)
            cfg["baseline"]["window"].update(enabled=window, seconds=a.window_seconds,
                                             min_train_windows=a.min_train)
            alerts, ev_scores, win_scores, fitted, train_n = run(events, cfg, rules_on, learn_until,
                                                                 attack)
            post = [x for x in alerts if x[0] >= learn_until]

            def detected(kinds):
                n = 0
                for s, e, _, _ in steps:
                    if any(k in kinds and is_att and s - 1.0 <= t <= e + a.window_seconds + a.margin
                           for t, k, is_att in post):
                        n += 1
                return n
            ben = [x for x in post if not x[2]]
            key = f"{tag}_{'rules' if rules_on else 'no_rules'}"
            results[key] = {
                "config": name, "rules": rules_on, "steps": len(steps),
                "steps_detected_any": detected({"rule", "anomaly", "window"}),
                "steps_detected_by_anomaly": detected({"anomaly", "window"}),
                "benign_hours": round(benign_s / 3600.0, 4),
                "benign_alerts_per_hour": round(len(ben) / max(benign_s / 3600.0, 1e-9), 1),
                "benign_anomaly_alerts_per_hour": round(
                    sum(1 for x in ben if x[1] != "rule") / max(benign_s / 3600.0, 1e-9), 1),
                "window_models": fitted, "window_train_windows": train_n}
            if not rules_on:
                pos = [v for lab, v in ev_scores if lab]
                neg = [v for lab, v in ev_scores if not lab]
                results[key]["event_auc"] = auc(pos, neg)
                results[key]["event_pos"], results[key]["event_neg"] = len(pos), len(neg)
                if tag in ("A", "B"):
                    curves[name] = roc(pos, neg)
                if window and win_scores:
                    wp = [s for lab, k, s, _ in win_scores if lab]
                    wn = [s for lab, k, s, _ in win_scores if not lab]
                    win_auc = {"window_auc": auc(wp, wn), "windows_pos": len(wp),
                               "windows_neg": len(wn)}
                    curves["window"] = roc(wp, wn)
                    results[key].update(win_auc)
            print(key, json.dumps(results[key], ensure_ascii=False))
    out = {"note": "Đo trên VM dựng (Firecracker, Linux 6.18) với tải lành tính tổng hợp và kịch bản "
                   "tấn công lab; không phải số liệu lab luận văn.",
           "events": len(events), "learn_seconds": round(learn_until - t0, 1),
           "eval_seconds": round(t_end - learn_until, 1), "attack_steps": len(steps),
           "window_seconds": a.window_seconds, "min_train_windows": a.min_train,
           "attack_processes": len(attack),
           "results": results}
    with open(os.path.join(a.out, "anomaly_eval.json"), "w", encoding="utf-8") as fh:
        json.dump(out, fh, ensure_ascii=False, indent=2)
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        plt.rcParams.update({"font.family": "Liberation Sans", "font.size": 10})
        fig, (a1, a2) = plt.subplots(1, 2, figsize=(10, 3.9), dpi=200)
        style = {"window": ("#2a6fdb", "-", "Cửa sổ, rừng cô lập + bao", results["C_no_rules"].get("window_auc")),
                 "rarity": ("#8a8f98", "--", "Sự kiện, Good–Turing", results["B_no_rules"]["event_auc"]),
                 "binary": ("#c9a227", ":", "Sự kiện, nhị phân", results["A_no_rules"]["event_auc"])}
        for name in ("window", "rarity", "binary"):
            if name not in curves:
                continue
            col, ls, lab, val = style[name]
            pts = curves[name]
            a1.plot([p[0] for p in pts], [p[1] for p in pts], ls, color=col, label=f"{lab} (AUC {val})")
        a1.plot([0, 1], [0, 1], color="#dcdfe3", lw=1)
        a1.set_xlabel("Tỷ lệ dương tính giả")
        a1.set_ylabel("Tỷ lệ phát hiện")
        a1.set_title("ROC (tắt rule): cửa sổ thực thể và sự kiện", fontsize=10)
        a1.legend(frameon=False, loc="lower right")
        a1.grid(alpha=0.25)
        tags = ["A_no_rules", "B_no_rules", "C_no_rules"]
        labels = ["Nhị phân", "Good–Turing", "Good–Turing\n+ rừng cô lập"]
        det = [100.0 * results[t]["steps_detected_by_anomaly"] / max(1, results[t]["steps"]) for t in tags]
        fp = [results[t]["benign_anomaly_alerts_per_hour"] for t in tags]
        x = range(len(tags))
        b1 = a2.bar([i - 0.2 for i in x], det, 0.4, color="#2a6fdb", label="Bước tấn công phát hiện (%)")
        ax2 = a2.twinx()
        b2 = ax2.bar([i + 0.2 for i in x], fp, 0.4, color="#e07b39", label="Cảnh báo lành tính / giờ")
        a2.set_xticks(list(x))
        a2.set_xticklabels(labels)
        a2.set_ylabel("Bước tấn công phát hiện chỉ nhờ bất thường (%)")
        ax2.set_ylabel("Cảnh báo bất thường lành tính / giờ")
        a2.set_ylim(0, 105)
        a2.set_title("Chỉ dùng điểm bất thường (tắt rule)", fontsize=10)
        a2.legend([b1, b2], [b1.get_label(), b2.get_label()], frameon=False, loc="upper left",
                  fontsize=8.5)
        fig.tight_layout()
        fig.savefig(os.path.join(a.out, "anomaly_eval.png"))
        print("hình:", os.path.join(a.out, "anomaly_eval.png"))
    except ImportError:
        pass


if __name__ == "__main__":
    main()

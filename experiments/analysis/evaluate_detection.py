#!/usr/bin/env python3
"""Đánh giá hiệu quả phát hiện từ ground truth (do experiments/attacks ghi) và đầu ra ztagent.

    python3 evaluate_detection.py --gt /var/log/zt-groundtruth.jsonl \
        --alerts /var/log/ztagent/alerts.json [--wazuh-alerts /var/ossec/logs/alerts/alerts.json] \
        [--window 60] [--out results/detection]

Chỉ số:
    TPR (theo kỹ thuật)  = số bước tấn công có cảnh báo đúng kỹ thuật trong [start-1, end+window] / tổng số bước
    MTTD                 = thời điểm cảnh báo đúng đầu tiên - start (giây), báo cáo trung vị và p95
    Ảnh hưởng tin cậy    = mức thấp nhất của nút trong cửa sổ
    FP/giờ               = cảnh báo mức >= medium trong các khoảng "benign" / số giờ benign
    Độ trễ SIEM          = timestamp (Wazuh manager) - data.timestamp (agent), nếu có --wazuh-alerts
"""
import argparse
import csv
import json
import os
import re
import statistics as st
from collections import defaultdict
from datetime import datetime

RANK = {"ALLOW": 0, "MONITOR": 1, "RESTRICT": 2, "ISOLATE": 3}
SEV = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def ts_of(s: str) -> float:
    """ISO 8601 -> epoch; chấp nhận 'Z', '+0000' (Wazuh) và số chữ số thập phân bất kỳ."""
    s = s.strip().replace("Z", "+00:00")
    if re.search(r"[+-]\d{4}$", s):
        s = s[:-2] + ":" + s[-2:]
    m = re.match(r"^(.*T\d\d:\d\d:\d\d)(\.\d+)?(.*)$", s)
    if m:
        frac = ((m.group(2) or ".0")[1:] + "000000")[:6]
        s = f"{m.group(1)}.{frac}{m.group(3) or '+00:00'}"
    return datetime.fromisoformat(s).timestamp()


def load_jsonl(paths):
    out = []
    for p in paths:
        with open(p, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    try:
                        out.append(json.loads(line))
                    except ValueError:
                        pass
    return out


def pct(v, q):
    if not v:
        return None
    v = sorted(v)
    return v[min(len(v) - 1, int(round(q * (len(v) - 1))))]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--gt", required=True)
    ap.add_argument("--alerts", nargs="+", required=True)
    ap.add_argument("--wazuh-alerts", nargs="*", default=[])
    ap.add_argument("--window", type=float, default=60.0)
    ap.add_argument("--out", default="results/detection")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)

    gt = load_jsonl([a.gt])
    recs = load_jsonl(a.alerts)
    alerts, trust = [], []
    for r in recs:
        z = r.get("zt", {})
        if z.get("source") != "ztagent":
            continue
        t = ts_of(r["timestamp"])
        if z.get("kind") == "alert":
            mitre = set(filter(None, (z.get("mitre", "") + "," + z.get("rule", {}).get("mitre", "")).split(",")))
            alerts.append((t, mitre, z.get("rules", ""), z.get("severity", "low"), r))
        elif z.get("kind") == "trust":
            trust.append((t, z.get("entity"), z.get("new_level"), z.get("direction")))
    alerts.sort(key=lambda x: x[0])
    trust.sort(key=lambda x: x[0])

    per_tech = defaultdict(lambda: {"n": 0, "hit": 0, "mttd": [], "min_host": []})
    rows = []
    benign_secs, benign_fp, benign_deg = 0.0, 0, 0
    # Khoảng lành tính có thể chạy song song với kịch bản tấn công (tải nền). Phần chồng lấn
    # [start-1, end+window] của mọi bước tấn công bị loại khỏi cả thời lượng lẫn số cảnh báo
    # lành tính, để cảnh báo của tấn công không bị tính thành báo động nhầm.
    attack_iv = []
    for g in gt:
        if g["technique"] != "benign":
            attack_iv.append((float(g["start"]) - 1.0, float(g["end"]) + a.window))
    attack_iv.sort()
    merged = []
    for lo, hi in attack_iv:
        if merged and lo <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], hi)
        else:
            merged.append([lo, hi])

    def in_attack(t):
        return any(lo <= t <= hi for lo, hi in merged)

    def clean_secs(s, e):
        tot = e - s
        for lo, hi in merged:
            tot -= max(0.0, min(e, hi) - max(s, lo))
        return max(tot, 0.0)

    for g in gt:
        tech, s, e = g["technique"], float(g["start"]), float(g["end"])
        if tech == "benign":
            benign_secs += clean_secs(s, e)
            benign_fp += sum(1 for t, _, _, sev, _ in alerts
                             if s <= t <= e and not in_attack(t) and SEV.get(sev, 0) >= 2)
            benign_deg += sum(1 for t, ent, lvl, d in trust
                              if s <= t <= e and not in_attack(t) and d == "degrade"
                              and RANK.get(lvl, 0) >= 2)
            continue
        lo, hi = s - 1.0, e + a.window
        hits = [t for t, mitre, rules, _, _ in alerts
                if lo <= t <= hi and any(m == tech or m.startswith(tech + ".") or tech.startswith(m + ".")
                                         for m in mitre)]
        anyal = [t for t, *_ in alerts if lo <= t <= hi]
        lvl = "ALLOW"                       # mức của nút tại cuối cửa sổ đánh giá
        for t, ent, l, d in trust:
            if ent == "host" and t <= hi:
                lvl = l
        pt = per_tech[tech]
        pt["n"] += 1
        if hits:
            pt["hit"] += 1
            pt["mttd"].append(max(0.0, min(hits) - s))
        pt["min_host"].append(lvl)
        rows.append({"technique": tech, "scenario": g.get("scenario", ""), "start": s,
                     "detected": bool(hits), "any_alert": bool(anyal),
                     "mttd_s": round(min(hits) - s, 3) if hits else "", "host_level": lvl})

    with open(os.path.join(a.out, "detection_steps.csv"), "w", newline="", encoding="utf-8") as fh:
        if rows:
            w = csv.DictWriter(fh, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)

    print("| Kỹ thuật | Số bước | Phát hiện | TPR | MTTD trung vị (s) | MTTD p95 (s) | Mức nút sau bước (xấu nhất) |")
    print("|---|---|---|---|---|---|---|")
    tot_n = tot_hit = 0
    all_mttd = []
    for tech in sorted(per_tech):
        p = per_tech[tech]
        tot_n += p["n"]
        tot_hit += p["hit"]
        all_mttd += p["mttd"]
        worst = max(p["min_host"], key=lambda l: RANK.get(l, 0)) if p["min_host"] else "-"
        med = st.median(p["mttd"]) if p["mttd"] else None
        print(f"| {tech} | {p['n']} | {p['hit']} | {p['hit'] / p['n']:.0%} | "
              f"{'' if med is None else f'{med:.2f}'} | "
              f"{'' if not p['mttd'] else f'{pct(p['mttd'], 0.95):.2f}'} | {worst} |")
    if tot_n:
        print(f"| **Tổng** | {tot_n} | {tot_hit} | {tot_hit / tot_n:.0%} | "
              f"{st.median(all_mttd) if all_mttd else 0:.2f} | {pct(all_mttd, 0.95) or 0:.2f} | |")
    if benign_secs > 0:
        h = benign_secs / 3600
        print(f"\nBenign (đã loại phần chồng lấn với tấn công): {h:.3f} giờ, cảnh báo >= medium: "
              f"{benign_fp} ({benign_fp / h:.2f}/giờ), lần suy giảm xuống >= RESTRICT: {benign_deg}")
    try:
        os.makedirs(a.out, exist_ok=True)
        with open(os.path.join(a.out, "summary.json"), "w", encoding="utf-8") as fh:
            json.dump({"steps": tot_n, "detected": tot_hit,
                       "tpr": round(tot_hit / tot_n, 4) if tot_n else None,
                       "mttd_median_s": round(st.median(all_mttd), 4) if all_mttd else None,
                       "mttd_p95_s": round(pct(all_mttd, 0.95) or 0, 4) if all_mttd else None,
                       "benign_hours_clean": round(benign_secs / 3600, 4),
                       "benign_alerts_ge_medium": benign_fp,
                       "benign_degrades_ge_restrict": benign_deg,
                       "window_s": a.window}, fh, ensure_ascii=False, indent=2)
    except OSError:
        pass

    if a.wazuh_alerts:
        lat = []
        for r in load_jsonl(a.wazuh_alerts):
            d = r.get("data", {})
            if isinstance(d, dict) and d.get("zt", {}).get("source") == "ztagent" and d.get("timestamp"):
                try:
                    lat.append(ts_of(r["timestamp"]) - ts_of(d["timestamp"]))
                except (KeyError, ValueError):
                    pass
        if lat:
            print(f"\nĐộ trễ agent -> Wazuh manager (n={len(lat)}): trung vị {st.median(lat):.3f} s, "
                  f"p95 {pct(lat, 0.95):.3f} s, max {max(lat):.3f} s")


if __name__ == "__main__":
    main()

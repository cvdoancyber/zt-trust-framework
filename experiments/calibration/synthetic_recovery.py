#!/usr/bin/env python3
"""Kiểm chứng bộ ước lượng MAP noisy-OR trên dữ liệu TỔNG HỢP (không phải dữ liệu thật).

Sinh dữ liệu đúng theo mô hình noisy-OR với bộ trọng số "thật" đã biết, rồi chạy
ztagent.calib.fit_map với tiên nghiệm là trọng số chuyên gia trong rules/default.yaml.
Kết quả cho thấy (i) khi số mẫu tăng, trọng số ước lượng hội tụ về giá trị thật;
(ii) khi số mẫu ít, kết quả bám theo trọng số chuyên gia (tác dụng của tiên nghiệm).

Mọi số liệu do script này tạo ra là MÔ PHỎNG và phải được ghi rõ như vậy khi trích dẫn.

    python3 experiments/calibration/synthetic_recovery.py --out experiments/calibration/results
"""
import argparse
import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "agent"))

from ztagent import calib                      # noqa: E402
from ztagent.rules import RuleEngine           # noqa: E402


def synthetic(true_w, n, rnd):
    ids = sorted(true_w)
    out = []
    for _ in range(n):
        s = tuple(sorted(rnd.sample(ids, rnd.randint(1, 3))))
        q = 1.0
        for r in s:
            q *= 1.0 - true_w[r]
        out.append(calib.Sample(s, 0.0, int(rnd.random() < 1.0 - q)))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(HERE, "results"))
    ap.add_argument("--rules", default=os.path.join(HERE, "..", "..", "agent", "rules", "default.yaml"))
    ap.add_argument("--n-rules", type=int, default=12)
    ap.add_argument("--seed", type=int, default=2026)
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    rnd = random.Random(args.seed)

    eng = RuleEngine()
    eng.load_paths([args.rules])
    prior_all = eng.weights()
    ids = sorted(rnd.sample(sorted(prior_all), args.n_rules))
    prior = {r: prior_all[r] for r in ids}
    # trọng số "thật" lệch khỏi trọng số chuyên gia tối đa ±0.3 (giả định của thí nghiệm)
    true_w = {r: min(0.95, max(0.05, prior[r] + rnd.uniform(-0.3, 0.3))) for r in ids}

    rows = []
    for n in (50, 200, 1000, 5000, 20000):
        data = synthetic(true_w, n, rnd)
        cv = calib.cross_validate(data, prior, kappas=(1, 5, 20, 100, 1000), k=5, seed=args.seed)
        res = calib.fit_map(data, prior, kappa=cv["best_kappa"])
        mae_prior = sum(abs(prior[r] - true_w[r]) for r in ids) / len(ids)
        mae_fit = sum(abs(res.weights[r] - true_w[r]) for r in ids) / len(ids)
        rows.append({"n": n, "best_kappa": cv["best_kappa"],
                     "mae_prior": round(mae_prior, 4), "mae_fitted": round(mae_fit, 4),
                     "heldout_log_loss_prior": cv["prior_heldout_log_loss"],
                     "heldout_log_loss_fitted": cv["heldout_log_loss"][cv["best_kappa"]],
                     "weights": {r: res.weights[r] for r in ids}})
        print(f"n={n:>6}  kappa*={cv['best_kappa']:>5}  MAE chuyên gia={mae_prior:.3f}  "
              f"MAE hiệu chỉnh={mae_fit:.3f}  log-loss giữ lại {cv['prior_heldout_log_loss']:.4f}"
              f" -> {cv['heldout_log_loss'][cv['best_kappa']]:.4f}")

    out = {"note": "MÔ PHỎNG — dữ liệu sinh từ mô hình noisy-OR với trọng số thật giả định",
           "seed": args.seed, "rules": ids, "prior": prior, "true": true_w, "runs": rows}
    with open(os.path.join(args.out, "synthetic_recovery.json"), "w", encoding="utf-8") as fh:
        json.dump(out, fh, ensure_ascii=False, indent=2)

    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        plt.rcParams.update({"font.family": "Liberation Sans", "font.size": 10})
        fig, (a1, a2) = plt.subplots(1, 2, figsize=(9.5, 3.8), dpi=200)
        ns = [r["n"] for r in rows]
        a1.plot(ns, [r["mae_prior"] for r in rows], "o--", color="#8a8f98", label="Trọng số chuyên gia")
        a1.plot(ns, [r["mae_fitted"] for r in rows], "o-", color="#2a6fdb", label="MAP (kappa theo CV)")
        a1.set_xscale("log")
        a1.set_xlabel("Số cảnh báo có nhãn (thang log)")
        a1.set_ylabel("Sai số tuyệt đối trung bình |w - w*|")
        a1.legend(frameon=False)
        a1.grid(alpha=0.25)
        last = rows[-1]["weights"]
        a2.plot([0, 1], [0, 1], color="#c9ccd1", lw=1)
        a2.scatter([true_w[r] for r in ids], [prior[r] for r in ids], color="#8a8f98",
                   label="Chuyên gia", s=22)
        a2.scatter([true_w[r] for r in ids], [last[r] for r in ids], color="#2a6fdb",
                   label=f"MAP, n={rows[-1]['n']}", s=22)
        a2.set_xlabel("Trọng số thật w*")
        a2.set_ylabel("Trọng số dùng trong mô hình")
        a2.set_xlim(0, 1)
        a2.set_ylim(0, 1)
        a2.legend(frameon=False, loc="upper left")
        a2.grid(alpha=0.25)
        fig.suptitle("Hiệu chỉnh trọng số noisy-OR trên dữ liệu mô phỏng", fontsize=11)
        fig.tight_layout()
        fig.savefig(os.path.join(args.out, "synthetic_recovery.png"))
        print("Đã lưu hình:", os.path.join(args.out, "synthetic_recovery.png"))
    except ImportError:
        print("(không có matplotlib — bỏ qua hình)")


if __name__ == "__main__":
    main()

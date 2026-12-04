"""Hiệu chỉnh trọng số rule và gợi ý ngoại lệ từ nhật ký cảnh báo (alerts.json).

1) ``fit_map`` — ước lượng hậu nghiệm cực đại (MAP) cho trọng số w_i của mô hình
   noisy-OR mà khung tin cậy sử dụng:

       P(độc hại | S) = 1 - (1 - p_cố_định) * prod_{i in S} (1 - w_i)

   với S là tập chỉ báo (rule) kích hoạt trên một sự kiện và p_cố_định gộp các chỉ
   báo không hiệu chỉnh (ví dụ DET-* của bộ phát hiện). Tiên nghiệm Beta có mode
   bằng trọng số chuyên gia w0_i:  w_i ~ Beta(1 + k*w0_i, 1 + k*(1 - w0_i)), nên
   khi dữ liệu ít thì kết quả bám theo chuyên gia, dữ liệu nhiều thì bám theo dữ liệu.
   Tối ưu trong không gian logit bằng Adam (numpy); gradient giải tích:

       d/du_i = w_i * sum_j c_j [ y_j (1-p_j)/p_j - (1-y_j) ]  +  k (w0_i - w_i)

   ``kappa="auto"`` chọn k bằng kiểm định chéo k-fold (log-loss trên tập giữ lại).

2) ``suggest_exceptions`` — gom các cảnh báo trong giai đoạn học (lành tính) theo
   chữ ký (rule, tiến trình, tiến trình cha, đường dẫn/cổng) và đề xuất khối
   ``except_add`` cho chữ ký lặp lại nhiều. Kết quả chỉ là ĐỀ XUẤT để người vận
   hành xem xét — không tự động áp dụng.

Đầu ra của cả hai là tệp override YAML đặt vào rules.d/ (xem RuleEngine).
"""
from __future__ import annotations

import csv
import json
import math
import os
import random
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone


# --------------------------------------------------------------------------- đọc nhật ký
def iter_records(paths):
    """Đọc các bản ghi NDJSON (bỏ qua dòng hỏng)."""
    for p in paths or []:
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    continue


def parse_ts(v) -> float:
    if isinstance(v, (int, float)):
        return float(v)
    s = str(v).strip()
    try:
        return float(s)
    except ValueError:
        pass
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    d = datetime.fromisoformat(s)
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.timestamp()


def alert_view(rec: dict) -> dict | None:
    """Rút gọn một bản ghi alert (định dạng output.py) thành các trường cần dùng."""
    z = rec.get("zt") or {}
    if z.get("kind") != "alert":
        return None
    ids, weights = [], {}
    for item in z.get("indicators") or []:
        parts = str(item).split(":")
        if not parts or not parts[0]:
            continue
        rid = parts[0]
        try:
            w = float(parts[1]) if len(parts) > 1 else 0.0
        except ValueError:
            w = 0.0
        ids.append(rid)
        weights[rid] = w
    proc = rec.get("process") or {}
    parent = proc.get("parent") or {}
    f = rec.get("file") or {}
    dst = rec.get("destination") or {}
    try:
        ts = parse_ts(rec.get("timestamp", 0))
    except (TypeError, ValueError):
        ts = 0.0
    return {
        "ts": ts,
        "host": (rec.get("host") or {}).get("hostname", ""),
        "ids": ids, "weights": weights,
        "event_type": z.get("event_type", ""),
        "name": proc.get("name") or "",
        "parent_name": parent.get("name") or "",
        "exe": proc.get("executable") or "",
        "path": f.get("path") or "",
        "daddr": dst.get("ip") or "",
        "dport": int(dst.get("port") or 0),
        "user": (rec.get("user") or {}).get("name", ""),
        "correlation_key": z.get("correlation_key", ""),
    }


def iter_alerts(paths):
    for rec in iter_records(paths):
        v = alert_view(rec)
        if v is not None:
            yield v


def load_windows(path: str, margin: float = 2.0) -> list:
    """Khoảng thời gian có nhãn, từ một trong hai định dạng:

    * CSV ``start,end,label[,host]`` — thời điểm ISO-8601 hoặc epoch; label 0/1;
    * ground truth JSONL do experiments/attacks và experiments/benign ghi
      (``{"technique","scenario","start","end","host"}``): technique "benign" -> 0,
      còn lại -> 1; cửa sổ tấn công được nới thêm ``margin`` giây ở cuối để tính cả
      cảnh báo đến trễ.
    """
    out = []
    with open(path, "r", encoding="utf-8") as fh:
        text = fh.read()
    if text.lstrip().startswith("{"):
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                g = json.loads(line)
            except json.JSONDecodeError:
                continue
            label = 0 if str(g.get("technique", "")).lower() == "benign" else 1
            end = parse_ts(g["end"]) + (margin if label else 0.0)
            out.append((parse_ts(g["start"]), end, label, str(g.get("host", ""))))
        # cửa sổ tấn công ưu tiên hơn cửa sổ lành tính chồng lấn
        out.sort(key=lambda w: -w[2])
        return out
    with open(path, "r", encoding="utf-8") as fh:
        for row in csv.reader(fh):
            if not row or row[0].strip().startswith("#") or row[0].strip() == "start":
                continue
            start, end, label = parse_ts(row[0]), parse_ts(row[1]), int(row[2])
            host = row[3].strip() if len(row) > 3 else ""
            out.append((start, end, label, host))
    return out


def label_for(view: dict, windows: list, default):
    for start, end, label, host in windows:
        if start <= view["ts"] <= end and (not host or host == view["host"]):
            return label
    return default


# --------------------------------------------------------------------------- mẫu huấn luyện
@dataclass
class Sample:
    ids: tuple            # rule được hiệu chỉnh đã kích hoạt
    fixed: float          # xác suất gộp của các chỉ báo cố định (không hiệu chỉnh)
    y: int                # 1 = độc hại, 0 = lành tính
    count: float = 1.0    # số mẫu trùng (gộp để tính nhanh)


def build_samples(views, label_fn, fit_ids: set) -> list:
    """Mỗi cảnh báo -> một mẫu. Chỉ báo ngoài fit_ids được gộp vào ``fixed``."""
    out = []
    for v in views:
        y = label_fn(v)
        if y is None:
            continue
        ids = tuple(sorted({i for i in v["ids"] if i in fit_ids}))
        q = 1.0
        for i in set(v["ids"]) - set(ids):
            q *= 1.0 - min(max(v["weights"].get(i, 0.0), 0.0), 0.999)
        if not ids and q >= 1.0:
            continue          # không có thông tin cho bài toán hiệu chỉnh
        out.append(Sample(ids, round(1.0 - q, 6), int(y)))
    return out


def group_samples(samples) -> list:
    acc = Counter()
    for s in samples:
        acc[(s.ids, s.fixed, s.y)] += s.count
    return [Sample(ids, fixed, y, c) for (ids, fixed, y), c in acc.items()]


# --------------------------------------------------------------------------- MAP noisy-OR
@dataclass
class FitResult:
    weights: dict
    prior: dict
    kappa: float
    iterations: int
    support: dict = field(default_factory=dict)       # rule -> (n_độc_hại, n_lành_tính)
    metrics: dict = field(default_factory=dict)
    cv: dict = field(default_factory=dict)


def _matrix(samples, ids):
    import numpy as np
    col = {r: k for k, r in enumerate(ids)}
    A = np.zeros((len(samples), len(ids)))
    for j, s in enumerate(samples):
        for r in s.ids:
            A[j, col[r]] = 1.0
    log1m_fixed = np.log1p(-np.clip(np.array([s.fixed for s in samples]), 0.0, 0.999999))
    y = np.array([s.y for s in samples], dtype=float)
    c = np.array([s.count for s in samples], dtype=float)
    return A, log1m_fixed, y, c


def predict(samples, weights: dict) -> list:
    out = []
    for s in samples:
        q = 1.0 - s.fixed
        for r in s.ids:
            q *= 1.0 - weights.get(r, 0.0)
        out.append(1.0 - q)
    return out


def metrics(samples, weights: dict) -> dict:
    """Log-loss, Brier, độ chính xác tại ngưỡng 0.5 (có trọng số theo count)."""
    eps = 1e-9
    n = ll = br = acc = 0.0
    for s, p in zip(samples, predict(samples, weights)):
        p = min(max(p, eps), 1 - eps)
        ll += -s.count * (s.y * math.log(p) + (1 - s.y) * math.log(1 - p))
        br += s.count * (p - s.y) ** 2
        acc += s.count * (1.0 if (p >= 0.5) == bool(s.y) else 0.0)
        n += s.count
    if n == 0:
        return {"n": 0}
    return {"n": int(n), "log_loss": round(ll / n, 5), "brier": round(br / n, 5),
            "accuracy@0.5": round(acc / n, 4)}


def fit_map(samples, prior: dict, kappa: float = 20.0, iters: int = 4000, lr: float = 0.05,
            clip=(0.02, 0.98), tol: float = 1e-6) -> FitResult:
    import numpy as np
    samples = group_samples(samples)
    ids = sorted({r for s in samples for r in s.ids})
    support = {r: [0, 0] for r in ids}
    for s in samples:
        for r in s.ids:
            support[r][0 if s.y else 1] += int(s.count)
    if not ids:
        return FitResult({}, dict(prior), kappa, 0, {}, metrics(samples, prior))
    A, log1m_fixed, y, c = _matrix(samples, ids)
    w0 = np.array([min(max(prior.get(r, 0.5), clip[0]), clip[1]) for r in ids])
    u = np.log(w0 / (1 - w0))
    m = np.zeros_like(u)
    v = np.zeros_like(u)
    b1, b2 = 0.9, 0.999
    lo, hi = math.log(clip[0] / (1 - clip[0])), math.log(clip[1] / (1 - clip[1]))
    it = 0
    for it in range(1, iters + 1):
        w = 1.0 / (1.0 + np.exp(-u))
        q = np.exp(log1m_fixed + A @ np.log1p(-w))          # 1 - p_j
        p = np.clip(1.0 - q, 1e-9, 1.0)
        coef = c * (y * q / p - (1.0 - y))
        g = w * (A.T @ coef) + kappa * (w0 - w)             # gradient hàm mục tiêu (tăng)
        m = b1 * m + (1 - b1) * g
        v = b2 * v + (1 - b2) * g * g
        step = lr * (m / (1 - b1 ** it)) / (np.sqrt(v / (1 - b2 ** it)) + 1e-8)
        u = np.clip(u + step, lo, hi)
        if np.max(np.abs(step)) < tol:
            break
    w = 1.0 / (1.0 + np.exp(-u))
    weights = {r: float(round(x, 4)) for r, x in zip(ids, w)}
    full = dict(prior)
    full.update(weights)
    res = FitResult(full, dict(prior), float(kappa), it,
                    {r: tuple(v) for r, v in support.items()})
    res.metrics = {"prior": metrics(samples, prior), "fitted": metrics(samples, full)}
    return res


def cross_validate(samples, prior: dict, kappas=(2, 5, 10, 20, 50, 100), k: int = 5,
                   seed: int = 0, **kw) -> dict:
    """Chọn kappa bằng k-fold: trả về log-loss giữ lại trung bình cho từng kappa."""
    rnd = random.Random(seed)
    expanded = []
    for s in samples:
        expanded += [Sample(s.ids, s.fixed, s.y)] * int(round(s.count))
    rnd.shuffle(expanded)
    folds = [expanded[i::k] for i in range(k)]
    table = {}
    base = []
    for kappa in kappas:
        losses = []
        for i in range(k):
            test = folds[i]
            train = [s for j, f in enumerate(folds) if j != i for s in f]
            if not test or not train:
                continue
            res = fit_map(train, prior, kappa=kappa, **kw)
            losses.append(metrics(group_samples(test), res.weights).get("log_loss", 0.0))
            if kappa == kappas[0]:
                base.append(metrics(group_samples(test), prior).get("log_loss", 0.0))
        table[kappa] = round(sum(losses) / max(len(losses), 1), 5)
    best = min(table, key=table.get) if table else None
    return {"folds": k, "heldout_log_loss": table, "best_kappa": best,
            "prior_heldout_log_loss": round(sum(base) / max(len(base), 1), 5)}


def overlay_yaml(res: FitResult, min_support: int = 5, min_delta: float = 0.01,
                 note: str = "") -> str:
    lines = ["# Sinh bởi `ztagent calibrate` (MAP noisy-OR, tiên nghiệm Beta quanh trọng số chuyên gia).",
             f"# kappa={res.kappa:g}, số vòng lặp={res.iterations}. {note}".rstrip(),
             "# Đây là ĐỀ XUẤT dựa trên dữ liệu có nhãn của bạn: xem lại trước khi đặt vào rules.d/.",
             "overrides:"]
    n = 0
    for rid in sorted(res.support):
        pos, neg = res.support[rid]
        w, w0 = res.weights[rid], res.prior.get(rid, 0.5)
        if pos + neg < min_support or abs(w - w0) < min_delta:
            continue
        lines.append(f"  - override: {rid}")
        lines.append(f"    weight: {w:.2f}")
        lines.append(f"    reason: \"n_độc_hại={pos}, n_lành_tính={neg}, w0={w0:.2f}\"")
        n += 1
    if n == 0:
        lines[-1] = "overrides: []"
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- gợi ý ngoại lệ
def _glob_escape(s: str) -> str:
    return "".join(f"[{c}]" if c in "*?[" else c for c in s)


def exception_signature(view: dict) -> tuple:
    t = view["event_type"]
    if t in ("open", "unlink", "rename", "chmod"):
        return (("name", view["name"]), ("path", view["path"]))
    if t == "connect":
        return (("name", view["name"]), ("dport", view["dport"]))
    return (("name", view["name"]), ("parent_name", view["parent_name"]))


def suggest_exceptions(views, rule_weights: dict | None = None, min_count: int = 20,
                       only_prefix=("ZT-", "DET-")) -> list:
    """Trả về danh sách {rule, group, count, first, last} cho chữ ký lặp lại."""
    acc = defaultdict(lambda: [0, None, None])
    for v in views:
        sig = exception_signature(v)
        if any(val in ("", 0) for _, val in sig):
            continue
        for rid in v["ids"]:
            if not rid.startswith(only_prefix):
                continue
            a = acc[(rid, sig)]
            a[0] += 1
            a[1] = v["ts"] if a[1] is None else min(a[1], v["ts"])
            a[2] = v["ts"] if a[2] is None else max(a[2], v["ts"])
    out = []
    for (rid, sig), (cnt, first, last) in acc.items():
        if cnt < min_count:
            continue
        group = {k: [_glob_escape(val) if isinstance(val, str) else val] for k, val in sig}
        out.append({"rule": rid, "group": group, "count": cnt, "first": first, "last": last,
                    "weight": (rule_weights or {}).get(rid)})
    out.sort(key=lambda x: (x["rule"], -x["count"]))
    return out


def exceptions_yaml(suggestions: list, high_weight: float = 0.7) -> str:
    def iso(t):
        return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if t else "?"
    lines = ["# Sinh bởi `ztagent suggest-exceptions` từ giai đoạn học (giả định lành tính).",
             "# ĐỀ XUẤT — xem xét từng mục; xóa mục nào có thể che giấu hành vi tấn công thật.",
             "overrides:"]
    by_rule = defaultdict(list)
    by_det = defaultdict(list)
    for s in suggestions:
        (by_det if s["rule"].startswith("DET-") else by_rule)[s["rule"]].append(s)
    for rid, items in by_rule.items():
        w = items[0].get("weight")
        lines.append(f"  - override: {rid}")
        if w is not None and w >= high_weight:
            lines.append(f"    # CẢNH BÁO: rule trọng số cao ({w:.2f}) — chỉ thêm ngoại lệ khi chắc chắn")
        lines.append("    except_add:")
        for s in items:
            lines.append(f"      # {s['count']} lần, {iso(s['first'])} .. {iso(s['last'])}")
            lines.append("      - " + json.dumps(s["group"], ensure_ascii=False))
    if not by_rule:
        lines[-1] = "overrides: []"
    if by_det:
        lines.append("detector_exceptions:")
        for did, items in by_det.items():
            lines.append(f"  - id: {did}")
            lines.append("    except:")
            for s in items:
                lines.append(f"      # {s['count']} lần, {iso(s['first'])} .. {iso(s['last'])}")
                lines.append("      - " + json.dumps(s["group"], ensure_ascii=False))
    return "\n".join(lines) + "\n"


def write_text(path: str, text: str):
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)

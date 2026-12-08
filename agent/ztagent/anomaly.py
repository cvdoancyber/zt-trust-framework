"""Điểm bất thường liên tục dựa trên học máy (thay cho điểm mới lạ nhị phân).

Hai thành phần, đều chỉ dùng thư viện chuẩn của Python (agent không phụ thuộc numpy):

1. ``RarityScorer`` — điểm bất thường cấp sự kiện cho cặp hành vi (ngữ cảnh > mục), ví dụ
   tiến trình cha > tệp thực thi con, tiến trình > nhóm cổng, tiến trình > tệp được giám sát.
   Thay vì a = 1 cho mọi cặp chưa từng thấy, điểm là độ "bất ngờ" của việc ngữ cảnh sinh ra
   một mục mới. Xác suất đó ước lượng bằng Good–Turing (khối lượng mất mát ≈ N1/n, N1 là số mục
   mới gặp đúng một lần) có làm trơn:

       P0(c) = (N1(c) + 1) / (n(c) + 2)
       a     = min(1, ln(1/P0(c)) / ln(1/p_full)) * max(0, 1 - n(c, i) / k)

   p_full (mặc định 0,005): xác suất "mục mới" mà tại đó điểm đạt 1. Ngữ cảnh "đóng" (dịch vụ
   luôn làm vài việc quen thuộc, N1 ≈ 0, n lớn) cho điểm gần 1 khi xuất hiện hành vi mới; ngữ cảnh
   "mở" (shell tương tác, nhiều mục chỉ gặp một lần) cho điểm thấp; ngữ cảnh ít dữ liệu tự cho điểm
   thấp vì P0 lớn. Nhờ vậy giảm báo động nhầm mà vẫn giữ tín hiệu mạnh cho dịch vụ bị chiếm quyền.

2. ``IsolationForest`` + ``WindowAnomaly`` — điểm bất thường cấp thực thể theo cửa sổ thời gian
   (mặc định 60 s) cho từng chương trình (tên + uid) và từng người dùng. Mỗi cửa sổ thành một
   véc-tơ 13 đặc trưng (số sự kiện, số tiến trình con, số đích/cổng mạng khác nhau, tỷ lệ đích
   công cộng, đọc/ghi tệp được giám sát, số sự kiện hiếm, đặc quyền, system call né tránh...).
   Rừng cô lập (Liu, Ting, Zhou, 2008) học trên các cửa sổ của pha học; điểm
   s(x) = 2^(-E[h(x)] / c(psi)) được hiệu chỉnh theo phân vị q của chính dữ liệu học. Rừng cô
   lập không nhìn thấy đặc trưng hằng số trong pha học, nên điểm được bổ sung bằng một "bao" bền
   vững theo từng đặc trưng (z theo median/MAD):

       a_if  = clip(2 (s - s_q) / (1 - s_q), 0, 1)
       a_env = clip((max_j z_j - z0) / (z1 - z0), 0, 1),   z_j = (x_j - med_j) / (1.4826 MAD_j + 0.25)
       a_win = max(a_if, a_env)

   kèm giải thích: hai đặc trưng lệch nhiều nhất.

Cả hai điểm đều thuộc [0, 1] và chỉ đi vào mô hình Trust Score qua thành phần R^A có trần
A_max, nên tính chất "riêng bất thường không đưa T xuống dưới 100·e^(-beta·A_max)" vẫn giữ.
"""
from __future__ import annotations

import json
import logging
import math
import os
import random

log = logging.getLogger("ztagent.anomaly")

EULER_GAMMA = 0.5772156649015329


# --------------------------------------------------------------------------- cấp sự kiện
class RarityScorer:
    """Điểm hiếm theo Good–Turing cho khóa dạng '<loại>:<ngữ cảnh>><mục>'."""

    def __init__(self, counts: dict, full_score_p0: float = 0.005, rare_count: int = 2):
        self.counts = counts
        self.s_ref = math.log(1.0 / min(0.5, max(1e-9, float(full_score_p0))))
        self.k = max(1, int(rare_count))
        self.ctx: dict = {}          # ngữ cảnh -> [n, N1]
        for key, c in counts.items():
            self._add_ctx(key, 0, c)

    @staticmethod
    def split(key: str):
        i = key.find(">")
        return (key[:i], key[i + 1:]) if i >= 0 else (key, "")

    def _add_ctx(self, key: str, old: int, new: int):
        c, _ = self.split(key)
        st = self.ctx.get(c)
        if st is None:
            st = self.ctx[c] = [0, 0]
        st[0] += new - old
        st[1] += (1 if new == 1 else 0) - (1 if old == 1 else 0)

    def observe(self, key: str, cap: int = 1_000_000):
        old = self.counts.get(key, 0)
        if old >= cap:
            return False
        self.counts[key] = old + 1
        self._add_ctx(key, old, old + 1)
        return True

    def score(self, key: str) -> float:
        c, _ = self.split(key)
        n, n1 = self.ctx.get(c, (0, 0))
        rare = max(0.0, 1.0 - self.counts.get(key, 0) / self.k)
        if rare <= 0.0:
            return 0.0
        p0 = (n1 + 1.0) / (n + 2.0)                 # Good–Turing có làm trơn
        return max(0.0, min(1.0, math.log(1.0 / p0) / self.s_ref)) * rare

    def explain(self, key: str) -> dict:
        c, item = self.split(key)
        n, n1 = self.ctx.get(c, (0, 0))
        return {"context": c, "item": item, "n_context": n, "singletons": n1,
                "seen": self.counts.get(key, 0), "score": round(self.score(key), 3)}


# --------------------------------------------------------------------------- rừng cô lập
def c_factor(n: int) -> float:
    """Độ dài đường đi trung bình của tìm kiếm không thành công trong BST n phần tử."""
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    return 2.0 * (math.log(n - 1) + EULER_GAMMA) - 2.0 * (n - 1) / n


class IsolationForest:
    def __init__(self, n_trees: int = 100, sample_size: int = 256, seed: int = 7):
        self.n_trees = int(n_trees)
        self.sample_size = int(sample_size)
        self.seed = int(seed)
        self.trees: list = []        # mỗi cây: [feat, thr, left, right, size] (danh sách song song)
        self.psi = 0
        self.c = 1.0

    def fit(self, X: list):
        n = len(X)
        if n < 2:
            raise ValueError("cần ít nhất 2 mẫu")
        rnd = random.Random(self.seed)
        self.psi = min(self.sample_size, n)
        limit = max(1, math.ceil(math.log2(self.psi)))
        dim = len(X[0])
        self.trees = []
        for _ in range(self.n_trees):
            idx = rnd.sample(range(n), self.psi)
            feat, thr, left, right, size = [], [], [], [], []

            def build(ids, depth):
                node = len(feat)
                feat.append(-1)
                thr.append(0.0)
                left.append(-1)
                right.append(-1)
                size.append(len(ids))
                if depth >= limit or len(ids) <= 1:
                    return node
                cand = []
                for j in range(dim):
                    lo = min(X[i][j] for i in ids)
                    hi = max(X[i][j] for i in ids)
                    if hi > lo:
                        cand.append((j, lo, hi))
                if not cand:
                    return node
                j, lo, hi = cand[rnd.randrange(len(cand))]
                t = rnd.uniform(lo, hi)
                li = [i for i in ids if X[i][j] < t]
                ri = [i for i in ids if X[i][j] >= t]
                if not li or not ri:
                    return node
                feat[node], thr[node] = j, t
                left[node] = build(li, depth + 1)
                right[node] = build(ri, depth + 1)
                return node

            build(idx, 0)
            self.trees.append([feat, thr, left, right, size])
        self.c = c_factor(self.psi) or 1.0
        return self

    def path_length(self, x) -> float:
        tot = 0.0
        for feat, thr, left, right, size in self.trees:
            node, depth = 0, 0
            while feat[node] >= 0:
                node = left[node] if x[feat[node]] < thr[node] else right[node]
                depth += 1
            tot += depth + c_factor(size[node])
        return tot / len(self.trees)

    def score(self, x) -> float:
        return 2.0 ** (-self.path_length(x) / self.c)

    def to_dict(self) -> dict:
        return {"n_trees": self.n_trees, "sample_size": self.sample_size, "seed": self.seed,
                "psi": self.psi, "c": self.c, "trees": self.trees}

    @classmethod
    def from_dict(cls, d: dict) -> "IsolationForest":
        f = cls(d["n_trees"], d["sample_size"], d["seed"])
        f.psi, f.c, f.trees = int(d["psi"]), float(d["c"]), d["trees"]
        return f


def quantile(values: list, q: float) -> float:
    v = sorted(values)
    if not v:
        return 0.0
    k = (len(v) - 1) * q
    f = int(math.floor(k))
    c = min(f + 1, len(v) - 1)
    return v[f] + (v[c] - v[f]) * (k - f)


# --------------------------------------------------------------------------- cửa sổ thực thể
FEATURES = ["events", "spawned", "spawned_distinct", "connects", "dst_distinct",
            "dport_distinct", "public_frac", "file_reads", "file_writes", "file_mods",
            "rare_events", "priv", "stealth"]
STEALTH_TYPES = {"memfd", "ptrace", "bpf", "kill", "iouring", "iouring_op", "module"}


class _Window:
    __slots__ = ("start", "n", "spawned", "spawned_set", "connects", "dst", "dport", "public",
                 "reads", "writes", "mods", "rare", "priv", "stealth", "last_ev", "pids")

    def __init__(self, start: float):
        self.start = start
        self.n = self.spawned = self.connects = self.public = 0
        self.reads = self.writes = self.mods = self.rare = self.priv = self.stealth = 0
        self.spawned_set, self.dst, self.dport = set(), set(), set()
        self.last_ev = None
        self.pids = set()

    def vector(self) -> list:
        l1 = math.log1p
        return [l1(self.n), l1(self.spawned), l1(len(self.spawned_set)), l1(self.connects),
                l1(len(self.dst)), l1(len(self.dport)),
                (self.public / self.connects) if self.connects else 0.0,
                l1(self.reads), l1(self.writes), l1(self.mods), l1(self.rare), l1(self.priv),
                l1(self.stealth)]


class WindowAnomaly:
    """Gom sự kiện thành cửa sổ theo thực thể, học rừng cô lập trong pha học, chấm điểm sau đó."""

    KINDS = ("prog", "user")

    def __init__(self, cfg: dict, state_dir: str | None):
        b = cfg.get("baseline", {}) or {}
        w = b.get("window", {}) or {}
        self.enabled = bool(w.get("enabled", True)) and bool(b.get("enabled", True))
        self.seconds = float(w.get("seconds", 60))
        self.min_events = int(w.get("min_events", 3))
        self.min_train = int(w.get("min_train_windows", 64))
        self.max_train = int(w.get("max_train_windows", 20000))
        self.trees = int(w.get("trees", 100))
        self.sample_size = int(w.get("sample_size", 256))
        self.q = float(w.get("threshold_quantile", 0.99))
        self.z0 = float(w.get("envelope_z0", 4.0))
        self.z1 = float(w.get("envelope_z1", 8.0))
        self.rare_min = float(w.get("rare_event_min", 0.5))
        self.seed = int(w.get("seed", 7))
        self.max_open = int(w.get("max_open_windows", 50000))
        self.path = os.path.join(state_dir, w.get("file", "anomaly_model.json")) if state_dir else ""
        self.open: dict = {}                       # (kind, entity) -> _Window
        self.train = {k: [] for k in self.KINDS}
        self.seen_train = {k: 0 for k in self.KINDS}
        self.models: dict = {}                     # kind -> {"forest", "s_q", "med", "mad", "n"}
        self.rnd = random.Random(self.seed)
        self.stats = {"windows_closed": 0, "windows_scored": 0, "windows_anomalous": 0}
        self._load()

    # ------------------------------------------------------------------ trạng thái
    def _load(self):
        if not self.path or not os.path.exists(self.path):
            return
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                d = json.load(fh)
            for k, m in (d.get("models") or {}).items():
                self.models[k] = {"forest": IsolationForest.from_dict(m["forest"]),
                                  "s_q": float(m["s_q"]), "med": m["med"], "mad": m["mad"],
                                  "n": int(m["n"])}
            for k, v in (d.get("train") or {}).items():
                if k in self.train and k not in self.models:
                    self.train[k] = v[: self.max_train]
        except (OSError, ValueError, KeyError) as e:
            log.warning("không đọc được mô hình bất thường %s: %s", self.path, e)

    def save(self):
        if not self.path:
            return
        d = {"version": 1, "features": FEATURES,
             "models": {k: {"forest": m["forest"].to_dict(), "s_q": m["s_q"], "med": m["med"],
                            "mad": m["mad"], "n": m["n"]} for k, m in self.models.items()},
             "train": {k: v[:5000] for k, v in self.train.items() if k not in self.models}}
        tmp = self.path + ".tmp"
        try:
            os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(d, fh)
            os.replace(tmp, self.path)
        except OSError as e:
            log.warning("không lưu được mô hình bất thường: %s", e)

    def fitted(self, kind: str) -> bool:
        return kind in self.models

    # ------------------------------------------------------------------ gom cửa sổ
    @staticmethod
    def entities(ev: dict) -> list:
        uid = ev.get("uid", 0)
        prog = ev.get("name") or ev.get("comm") or ""
        user = ev.get("auser") or ev.get("user") or str(ev.get("auid") if ev.get("auid") not in
                                                           (None, 4294967295) else uid)
        out = []
        if prog:
            out.append(("prog", f"{prog}|{uid}"))
        if user:
            out.append(("user", user))
        return out

    def _win(self, key, t: float, closed: list) -> _Window:
        w = self.open.get(key)
        if w is not None and t - w.start >= self.seconds:
            closed.append((key, self.open.pop(key)))
            w = None
        if w is None:
            if len(self.open) >= self.max_open:          # bảo vệ bộ nhớ: đóng cửa sổ cũ nhất
                oldest = min(self.open, key=lambda k: self.open[k].start)
                closed.append((oldest, self.open.pop(oldest)))
            w = self.open[key] = _Window(t)
        return w

    def observe(self, ev: dict, a_seq: float, learning: bool) -> list:
        if not self.enabled:
            return []
        t = float(ev["ts"])
        typ = ev.get("type", "")
        closed: list = []
        for key in self.entities(ev):
            w = self._win(key, t, closed)
            w.n += 1
            w.last_ev = ev
            if len(w.pids) < 64:
                w.pids.add(int(ev.get("pid", 0)))
            if typ == "connect":
                w.connects += 1
                if ev.get("daddr"):
                    w.dst.add(ev["daddr"])
                if ev.get("dport"):
                    w.dport.add(int(ev["dport"]))
                if ev.get("remote") == "public":
                    w.public += 1
            elif typ == "open":
                acc = ev.get("access") or []
                if "write" in acc or "create" in acc or "trunc" in acc:
                    w.writes += 1
                else:
                    w.reads += 1
            elif typ in ("unlink", "rename", "chmod"):
                w.mods += 1
            elif typ == "priv":
                w.priv += 1
            elif typ in STEALTH_TYPES:
                w.stealth += 1
            if a_seq >= self.rare_min:
                w.rare += 1
        if typ == "exec" and ev.get("parent_name"):
            pkey = ("prog", f"{ev['parent_name']}|{ev.get('uid', 0)}")
            w = self._win(pkey, t, closed)
            w.spawned += 1
            w.spawned_set.add(ev.get("exe") or ev.get("name") or "")
            if w.last_ev is None:
                w.last_ev = ev
        return self._finish(closed, t, learning)

    def flush(self, t: float, learning: bool, force: bool = False) -> list:
        """Đóng các cửa sổ đã quá hạn (gọi định kỳ) để cửa sổ im lặng cũng được chấm điểm."""
        if not self.enabled:
            return []
        closed = [(k, w) for k, w in self.open.items() if force or t - w.start >= self.seconds]
        for k, _ in closed:
            self.open.pop(k, None)
        return self._finish(closed, t, learning)

    # ------------------------------------------------------------------ học và chấm điểm
    def _finish(self, closed: list, t: float, learning: bool) -> list:
        out = []
        for (kind, entity), w in closed:
            if w.n + w.spawned < self.min_events:
                continue
            self.stats["windows_closed"] += 1
            x = w.vector()
            if learning or kind not in self.models:
                if learning:
                    self._remember(kind, x)
                continue
            r = self.score(kind, x)
            self.stats["windows_scored"] += 1
            if r["a"] > 0:
                self.stats["windows_anomalous"] += 1
                r.update(kind=kind, entity=entity, start=w.start, end=t, last_ev=w.last_ev,
                         n_events=w.n + w.spawned, pids=sorted(w.pids)[:10])
                out.append(r)
        return out

    def _remember(self, kind: str, x: list):
        self.seen_train[kind] += 1
        buf = self.train[kind]
        if len(buf) < self.max_train:
            buf.append(x)
        else:                                             # lấy mẫu hồ chứa (reservoir sampling)
            j = self.rnd.randrange(self.seen_train[kind])
            if j < self.max_train:
                buf[j] = x

    def maybe_fit(self, learning: bool) -> list:
        """Sau pha học: huấn luyện rừng cô lập cho mỗi loại thực thể có đủ cửa sổ."""
        fitted = []
        if not self.enabled or learning:
            return fitted
        for kind in self.KINDS:
            if kind in self.models or len(self.train[kind]) < self.min_train:
                continue
            X = self.train[kind]
            forest = IsolationForest(self.trees, self.sample_size, self.seed).fit(X)
            scores = [forest.score(x) for x in X]
            med, mad = [], []
            for j in range(len(FEATURES)):
                col = sorted(x[j] for x in X)
                m = quantile(col, 0.5)
                med.append(m)
                mad.append(quantile(sorted(abs(v - m) for v in col), 0.5))
            self.models[kind] = {"forest": forest, "s_q": quantile(scores, self.q), "med": med,
                                 "mad": mad, "n": len(X)}
            self.train[kind] = []
            fitted.append((kind, len(X)))
            log.info("đã huấn luyện rừng cô lập cho '%s' trên %d cửa sổ (s_q=%.3f)",
                     kind, len(X), self.models[kind]["s_q"])
        if fitted:
            self.save()
        return fitted

    def score(self, kind: str, x: list) -> dict:
        m = self.models[kind]
        s = m["forest"].score(x)
        s_q = m["s_q"]
        a_if = 0.0 if s <= s_q else min(1.0, 2.0 * (s - s_q) / max(1e-9, 1.0 - s_q))
        z = []
        for j, name in enumerate(FEATURES):
            scale = 1.4826 * m["mad"][j] + 0.25          # 0.25 trên thang log1p: tránh chia 0
            z.append(((x[j] - m["med"][j]) / scale, name))
        z.sort(reverse=True)
        a_env = min(1.0, max(0.0, (z[0][0] - self.z0) / max(1e-9, self.z1 - self.z0)))
        a = max(a_if, a_env)
        top = [{"feature": name, "z": round(v, 2),
                "value": round(math.expm1(x[FEATURES.index(name)]) if name != "public_frac"
                               else x[FEATURES.index(name)], 2)}
               for v, name in z[:2] if v > 0]
        return {"s": round(s, 4), "s_q": round(s_q, 4), "a": round(a, 4), "a_if": round(a_if, 4),
                "a_env": round(a_env, 4), "top": top}

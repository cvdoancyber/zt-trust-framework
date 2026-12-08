"""Baseline hành vi: học tần suất các cặp hành vi trong giai đoạn huấn luyện,
sau đó trả về điểm mới lạ (novelty) a in [0, 1] cho các sự kiện.

Các khóa hành vi:
    x:<tên tiến trình cha>><đường dẫn thực thi>     (exec)
    n:<tên tiến trình>><nhóm cổng>                    (kết nối ra ngoài, không tính loopback)
    p:<tài khoản>><tên tiến trình>                    (leo thang đặc quyền)
    f:<tên tiến trình>><đường dẫn tệp được giám sát>  (chỉ với scorer "rarity")

Hai cách chấm điểm (baseline.scorer):
    binary  — a = 1 nếu count < novelty_min_count (mặc định 1, tức chưa từng thấy), ngược lại 0;
    rarity  — điểm liên tục theo Good–Turing và độ tin cậy cỡ mẫu (xem anomaly.RarityScorer):
              ngữ cảnh "đóng" cho điểm cao với hành vi mới, ngữ cảnh "mở" cho điểm thấp.
Sau lần xuất hiện đầu tiên (nếu sạch) cặp hành vi được học, nên mỗi hành vi mới chỉ đóng góp một lần.
"""
from __future__ import annotations

import json
import os
import time

from .anomaly import RarityScorer

KNOWN_PORTS = {20, 21, 22, 23, 25, 53, 67, 68, 80, 88, 110, 123, 143, 389, 443, 465, 514, 587,
               636, 853, 873, 993, 995, 1514, 1515, 2049, 3306, 5044, 5432, 5672, 6379, 8080,
               8443, 9200, 9300, 11211, 27017, 55000}


def port_bucket(p: int) -> str:
    if p in KNOWN_PORTS or p < 1024:
        return str(p)
    return "high"


class Baseline:
    def __init__(self, cfg: dict, state_dir: str | None, start_ts: float | None = None):
        b = cfg.get("baseline", {})
        self.enabled = bool(b.get("enabled", True))
        self.learning_seconds = float(b.get("learning_hours", 24)) * 3600.0
        self.min_count = int(b.get("novelty_min_count", 1))
        self.scorer = str(b.get("scorer", "binary"))
        rc = b.get("rarity", {}) or {}
        self.rarity_p = float(rc.get("full_score_p0", 0.005))
        self.rarity_k = int(rc.get("rare_count", 2))
        self.rarity_min = float(rc.get("min_score", 0.2))
        self.path = os.path.join(state_dir, b.get("file", "baseline.json")) if state_dir else None
        self.counts: dict = {}
        self.created = start_ts if start_ts is not None else time.time()
        self.learn_until = self.created + self.learning_seconds
        self.dirty = False
        self._load()
        self.rarity = RarityScorer(self.counts, self.rarity_p, self.rarity_k) \
            if self.scorer == "rarity" else None

    def _load(self):
        if not self.path or not os.path.exists(self.path):
            return
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            self.counts = {k: int(v) for k, v in data.get("counts", {}).items()}
            self.created = float(data.get("created", self.created))
            self.learn_until = float(data.get("learn_until", self.learn_until))
        except (OSError, ValueError):
            pass

    def save(self):
        if not self.path or not self.dirty:
            return
        tmp = self.path + ".tmp"
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump({"version": 1, "created": self.created, "learn_until": self.learn_until,
                       "counts": self.counts}, fh)
        os.replace(tmp, self.path)
        self.dirty = False

    def learning(self, t: float) -> bool:
        return t < self.learn_until

    @staticmethod
    def keys(ev: dict) -> list:
        typ = ev["type"]
        if typ == "exec":
            return [f"x:{ev.get('parent_name', '')}>{ev.get('exe', '')}"]
        if typ == "connect" and ev.get("remote") not in ("loopback", ""):
            return [f"n:{ev.get('name', '')}>{port_bucket(int(ev.get('dport', 0)))}"]
        if typ == "priv":
            who = ev.get("auser") or ev.get("user") or str(ev.get("uid"))
            return [f"p:{who}>{ev.get('comm', '')}"]
        return []

    def keys_for(self, ev: dict) -> list:
        ks = self.keys(ev)
        if self.rarity is not None and ev["type"] == "open" and ev.get("path"):
            ks.append(f"f:{ev.get('name', '')}>{ev['path']}")
        return ks

    def novelty(self, ev: dict) -> float:
        if not self.enabled or self.learning(ev["ts"]):
            return 0.0
        if self.rarity is not None:
            a = max((self.rarity.score(k) for k in self.keys_for(ev)), default=0.0)
            return a if a >= self.rarity_min else 0.0      # bỏ nhiễu nhỏ: không cộng rủi ro
        for k in self.keys(ev):
            if self.counts.get(k, 0) < self.min_count:
                return 1.0
        return 0.0

    def explain(self, ev: dict) -> list:
        if self.rarity is None:
            return []
        return [self.rarity.explain(k) for k in self.keys_for(ev)]

    def update(self, ev: dict, had_indicators: bool):
        """Học online: trong pha huấn luyện học mọi sự kiện; sau đó chỉ học sự kiện sạch."""
        if not self.enabled:
            return
        if had_indicators and not self.learning(ev["ts"]):
            return
        for k in self.keys_for(ev):
            if self.rarity is not None:
                if self.rarity.observe(k):
                    self.dirty = True
                continue
            c = self.counts.get(k, 0)
            if c < 1_000_000:
                self.counts[k] = c + 1
                self.dirty = True

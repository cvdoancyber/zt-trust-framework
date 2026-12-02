"""Nguồn sự kiện replay: đọc tệp NDJSON (mỗi dòng một sự kiện thô có trường 'ts').

Dùng để kiểm thử, mô phỏng kịch bản và phân tích độ nhạy tham số mà không cần
quyền root hay eBPF. Định dạng sự kiện giống đầu ra của BccSensor.decode().
"""
from __future__ import annotations

import json


def read_events(path: str, sort: bool = True):
    evs = []
    with open(path, "r", encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                ev = json.loads(line)
            except ValueError as exc:
                raise ValueError(f"{path}:{n}: JSON không hợp lệ: {exc}") from exc
            if "ts" not in ev:
                raise ValueError(f"{path}:{n}: thiếu trường ts")
            evs.append(ev)
    if sort:
        evs.sort(key=lambda e: float(e["ts"]))
    return evs

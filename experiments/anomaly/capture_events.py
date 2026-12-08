#!/usr/bin/env python3
"""Ghi lại luồng sự kiện thô của cảm biến eBPF (JSONL) để đánh giá ngoại tuyến bằng replay.

Chạy cảm biến (không có pipeline đánh giá), ghi mọi sự kiện mà cảm biến chuyển lên user space.
Tệp kết quả dùng được với `ztagent replay` và experiments/anomaly/evaluate_anomaly.py. Cần root.

    sudo python3 experiments/anomaly/capture_events.py --out /tmp/events.jsonl --seconds 1200
"""
import argparse
import json
import os
import signal
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "agent"))

from ztagent.__main__ import make_sensor          # noqa: E402
from ztagent.config import load_config            # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--seconds", type=float, default=0, help="0 = tới khi nhận SIGTERM/SIGINT")
    ap.add_argument("-c", "--config", default=os.path.join(HERE, "..", "..", "agent", "config",
                                                           "ztagent.yaml"))
    a = ap.parse_args()
    cfg = load_config(a.config, [])
    cfg["sensor"]["backend"] = cfg["sensor"].get("backend") or "auto"
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    n = {"events": 0}
    fh = open(a.out, "w", encoding="utf-8")

    class Sink:                                    # thay cho Agent: chỉ ghi sự kiện thô
        @staticmethod
        def handle(ev):
            fh.write(json.dumps(ev, ensure_ascii=False, default=str) + "\n")
            n["events"] += 1
            return []

    s = make_sensor(cfg)
    s.agent = Sink()
    s.start()
    print(f"đang ghi sự kiện vào {a.out} (pid {os.getpid()})", flush=True)
    t0 = time.time()
    while not stop.is_set() and (a.seconds <= 0 or time.time() - t0 < a.seconds):
        s.poll()
    try:
        stats = s.extra_stats()
    except Exception:                              # noqa: BLE001 - chỉ để in thống kê
        stats = {}
    s.close()
    fh.close()
    print(json.dumps({"events": n["events"], "seconds": round(time.time() - t0, 1),
                      "stats": stats}, default=str))


if __name__ == "__main__":
    main()

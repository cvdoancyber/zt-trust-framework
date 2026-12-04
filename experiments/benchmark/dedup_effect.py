#!/usr/bin/env python3
"""Đo tác dụng của khử trùng lặp TRONG NHÂN (LRU dedup) với loạt thao tác lặp lại.

Chạy cảm biến (không có pipeline đánh giá) hai lần: dedup mặc định và dedup tắt
(file/connect/io_uring = 0 s). Mỗi lần, một tiến trình con mở cùng một tệp được giám
sát N lần và kết nối M lần tới cùng một cổng cục bộ. So sánh số bản ghi nhân gửi lên
ring buffer (submitted), số bị loại trong nhân (dedup), số bị rơi (dropped) và số sự
kiện user space nhận được. Cần root.

    sudo python3 experiments/benchmark/dedup_effect.py --opens 20000 --connects 2000
"""
import argparse
import json
import os
import socket
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "agent"))

from ztagent.__main__ import make_sensor          # noqa: E402
from ztagent.config import load_config            # noqa: E402

WATCH_DIR = "/tmp/zt-dedup-bench"


def burst(opens, connects, port):
    code = (f"import socket\nfor _ in range({opens}):\n    open('{WATCH_DIR}/f.txt').close()\n"
            f"for _ in range({connects}):\n    s=socket.create_connection(('127.0.0.1',{port})); s.close()\n")
    t0 = time.time()
    subprocess.run([sys.executable, "-c", code], check=True)
    return time.time() - t0


def run(dedup_on, opens, connects):
    cfg = load_config(os.path.join(HERE, "..", "..", "agent", "config", "ztagent.yaml"))
    cfg["sensor"]["backend"] = "native"
    cfg["sensor"]["watch_paths"] = [{"path": WATCH_DIR + "/", "access": ["read", "write"]}]
    if not dedup_on:
        cfg["sensor"]["dedup"] = {"file_seconds": 0, "connect_seconds": 0, "iouring_seconds": 0}
    os.makedirs(WATCH_DIR, exist_ok=True)
    open(os.path.join(WATCH_DIR, "f.txt"), "w").close()
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(512)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def acceptor():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                c, _ = srv.accept()
                c.close()
            except OSError:
                pass
    threading.Thread(target=acceptor, daemon=True).start()
    s = make_sensor(cfg)
    got = {"open": 0, "connect": 0, "other": 0}

    class Sink:                     # thay cho Agent: chỉ đếm sự kiện theo loại
        @staticmethod
        def handle(ev):
            t = ev.get("type")
            got[t if t in got else "other"] += 1

    s.agent = Sink()
    s.start()

    def reader():
        while not stop.is_set():
            s.poll()
    th = threading.Thread(target=reader, daemon=True)
    th.start()
    time.sleep(1.0)
    st0 = s.extra_stats()
    dur = burst(opens, connects, port)
    time.sleep(2.0)
    st1 = s.extra_stats()
    stop.set()
    th.join(2)
    s.close()
    srv.close()
    keys = ("submitted", "dedup_suppressed", "dropped", "queue_dropped")
    return {"dedup_enabled": dedup_on, "burst_seconds": round(dur, 3),
            **{k: int(st1.get(k, 0)) - int(st0.get(k, 0)) for k in keys},
            "user_space_events": got}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--opens", type=int, default=20000)
    ap.add_argument("--connects", type=int, default=2000)
    ap.add_argument("--json", default="")
    a = ap.parse_args()
    res = [run(True, a.opens, a.connects), run(False, a.opens, a.connects)]
    out = {"opens": a.opens, "connects": a.connects, "runs": res,
           "note": "đo trên VM dựng; xem experiments/results/build-vm/README.md"}
    print(json.dumps(out, ensure_ascii=False, indent=2))
    if a.json:
        os.makedirs(os.path.dirname(os.path.abspath(a.json)), exist_ok=True)
        with open(a.json, "w", encoding="utf-8") as fh:
            json.dump(out, fh, ensure_ascii=False, indent=2)


if __name__ == "__main__":
    main()

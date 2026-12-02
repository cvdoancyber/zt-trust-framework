#!/usr/bin/env python3
"""T1046 - quét TCP connect tới TARGET (mặc định 127.0.0.1), cổng 1-200."""
import os, socket, sys, time, json
if os.environ.get("ZT_LAB") != "1":
    sys.exit("đặt ZT_LAB=1 để xác nhận máy lab")
target = os.environ.get("TARGET", "127.0.0.1")
t0 = time.time()
openp = []
for p in range(1, 201):
    s = socket.socket(); s.settimeout(0.05)
    if s.connect_ex((target, p)) == 0:
        openp.append(p)
    s.close()
with open(os.environ.get("GT_FILE", "/var/log/zt-groundtruth.jsonl"), "a") as fh:
    fh.write(json.dumps({"technique": "T1046", "scenario": "port_scan", "start": t0,
                         "end": time.time(), "host": socket.gethostname()}) + "\n")
print(f"[T1046] quét xong, cổng mở: {openp}")

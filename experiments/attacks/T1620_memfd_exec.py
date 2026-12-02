#!/usr/bin/env python3
"""T1620 - thực thi không tệp: nạp /bin/true vào memfd rồi execv từ /proc/self/fd (argv giả [kworker])."""
import os, subprocess, sys, time, json, socket
if os.environ.get("ZT_LAB") != "1":
    sys.exit("đặt ZT_LAB=1 để xác nhận máy lab")
t0 = time.time()
pid = os.fork()
if pid == 0:
    fd = os.memfd_create("zt-test", 0)
    with open("/bin/true", "rb") as fh:
        os.write(fd, fh.read())
    os.execv(f"/proc/self/fd/{fd}", ["[kworker/0:9]"])
os.waitpid(pid, 0)
with open(os.environ.get("GT_FILE", "/var/log/zt-groundtruth.jsonl"), "a") as fh:
    fh.write(json.dumps({"technique": "T1620", "scenario": "memfd_exec", "start": t0,
                         "end": time.time(), "host": socket.gethostname()}) + "\n")
print("[T1620] memfd exec xong")

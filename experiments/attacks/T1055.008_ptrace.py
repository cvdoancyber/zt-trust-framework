#!/usr/bin/env python3
"""T1055.008 - gắn ptrace (PTRACE_ATTACH) vào một tiến trình con rồi tách ra."""
import ctypes, os, signal, sys, time, json, socket
if os.environ.get("ZT_LAB") != "1":
    sys.exit("đặt ZT_LAB=1 để xác nhận máy lab")
libc = ctypes.CDLL("libc.so.6", use_errno=True)
PTRACE_ATTACH, PTRACE_DETACH = 16, 17
child = os.fork()
if child == 0:
    time.sleep(30)
    os._exit(0)
time.sleep(0.5)
t0 = time.time()
if libc.ptrace(PTRACE_ATTACH, child, None, None) != 0:
    print("ptrace thất bại, errno", ctypes.get_errno())
else:
    os.waitpid(child, 0)
    libc.ptrace(PTRACE_DETACH, child, None, None)
os.kill(child, signal.SIGKILL)
os.waitpid(child, 0)
with open(os.environ.get("GT_FILE", "/var/log/zt-groundtruth.jsonl"), "a") as fh:
    fh.write(json.dumps({"technique": "T1055.008", "scenario": "ptrace", "start": t0,
                         "end": time.time(), "host": socket.gethostname()}) + "\n")
print("[T1055.008] ptrace attach/detach xong")

"""`ztagent selftest`: kiểm chứng từng cảm biến eBPF trên nhân thật.

Nạp backend cảm biến (native hoặc BCC), thực hiện các thao tác AN TOÀN trong tiến trình con
(hành vi của chính agent bị lọc bởi is_self) và kiểm tra sự kiện tương ứng có tới user space.
Kết quả: bảng PASS/FAIL theo cảm biến, độ trễ từ thao tác tới sự kiện, trạng thái từng
chương trình eBPF; ghi kèm JSON để đưa vào phụ lục luận văn.
"""
from __future__ import annotations

import copy
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import tempfile
import textwrap
import threading
import time

TEST_DIR = "/tmp/zt-selftest"

# Mã Python chạy trong tiến trình con: io_uring tối thiểu (setup + 1 SQE OPENAT) bằng syscall thô.
IOURING_CHILD = textwrap.dedent(r'''
    import ctypes, mmap, os, struct, sys
    libc = ctypes.CDLL(None, use_errno=True); libc.syscall.restype = ctypes.c_long
    path = sys.argv[1].encode() + b"\0"
    p = bytearray(120)                       # struct io_uring_params
    pb = (ctypes.c_char * 120).from_buffer(p)
    fd = libc.syscall(425, 4, pb)            # io_uring_setup(entries=4, params)
    if fd < 0:
        print("setup errno", ctypes.get_errno()); sys.exit(2)
    sq_entries, cq_entries = struct.unpack_from("<II", p, 0)
    sq_off = struct.unpack_from("<IIIIIII", p, 40)   # head tail ring_mask ring_entries flags dropped array
    cq_off = struct.unpack_from("<IIIIII", p, 80)
    sq_ring_sz = sq_off[6] + sq_entries * 4
    sq = mmap.mmap(fd, sq_ring_sz, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE, offset=0)
    sqes = mmap.mmap(fd, sq_entries * 64, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE,
                     offset=0x10000000)
    buf = ctypes.create_string_buffer(path)
    sqe = bytearray(64)
    # opcode=18 (OPENAT), fd=AT_FDCWD, addr=path, open_flags=O_RDONLY
    struct.pack_into("<BBHi", sqe, 0, 18, 0, 0, -100)
    struct.pack_into("<Q", sqe, 16, ctypes.addressof(buf))
    struct.pack_into("<I", sqe, 28, 0)
    sqes[0:64] = bytes(sqe)
    tail = struct.unpack_from("<I", sq, sq_off[1])[0]
    mask = struct.unpack_from("<I", sq, sq_off[2])[0]
    struct.pack_into("<I", sq, sq_off[6] + (tail & mask) * 4, 0)
    struct.pack_into("<I", sq, sq_off[1], tail + 1)
    r = libc.syscall(426, fd, 1, 1, 1, None, 0)   # io_uring_enter(to_submit=1, min_complete=1, GETEVENTS)
    print("submitted", r)
''')


class _Collector:
    def __init__(self):
        self.events = []
        self.lock = threading.Lock()

    def handle(self, ev):
        with self.lock:
            self.events.append(dict(ev, _rx=time.time()))


def _run(cmd, **kw):
    return subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20, **kw)


def _actions(marker: str, agent_pid: int):
    """Danh sách (tên, mô tả, hàm thực hiện, hàm kiểm tra sự kiện)."""
    d = TEST_DIR
    py = sys.executable
    acts = []

    def a_exec():
        _run(["/bin/sh", "-c", f"true {marker}"])
    acts.append(("exec", "exec /bin/sh -c true <marker>", a_exec,
                 lambda e: e["type"] == "exec" and marker in e.get("cmdline", "")))

    def a_write():
        _run([py, "-c", f"open('{d}/w-{marker}.txt','w').write('x')"])
    acts.append(("open-write", "ghi tệp trong thư mục giám sát", a_write,
                 lambda e: e["type"] == "open" and e.get("path", "").endswith(f"w-{marker}.txt")))

    def a_read():
        _run([py, "-c", f"open('{d}/w-{marker}.txt').read()"])
    acts.append(("open-read", "đọc tệp trong thư mục giám sát", a_read,
                 lambda e: e["type"] == "open" and e.get("path", "").endswith(f"w-{marker}.txt")
                 and (e.get("matched", 0) & 0x1)))

    def a_relative():
        _run([py, "-c", "open('zt-secret.txt').read()"], cwd=d)
    acts.append(("open-relative", "đọc tệp bằng đường dẫn TƯƠNG ĐỐI (cwd = thư mục giám sát)",
                 a_relative,
                 lambda e: e["type"] == "open" and e.get("path") == f"{d}/zt-secret.txt"))

    def a_rename():
        _run([py, "-c", f"import os; os.rename('{d}/w-{marker}.txt','{d}/r-{marker}.txt')"])
    acts.append(("rename", "đổi tên tệp", a_rename,
                 lambda e: e["type"] == "rename" and f"r-{marker}" in e.get("path", "")))

    def a_unlink():
        _run([py, "-c", f"import os; os.unlink('{d}/r-{marker}.txt')"])
    acts.append(("unlink", "xóa tệp", a_unlink,
                 lambda e: e["type"] == "unlink" and f"r-{marker}" in e.get("path", "")))

    def a_chmod():
        _run([py, "-c", f"import os; open('{d}/s-{marker}','w').close(); "
                        f"os.chmod('{d}/s-{marker}', 0o4755); os.unlink('{d}/s-{marker}')"])
    acts.append(("chmod-suid", "đặt bit SUID cho tệp tạm", a_chmod,
                 lambda e: e["type"] == "chmod" and f"s-{marker}" in e.get("path", "")))

    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    port = srv.getsockname()[1]

    def a_connect():
        _run([py, "-c", f"import socket; s=socket.create_connection(('127.0.0.1',{port})); s.close()"])
    acts.append(("connect", f"kết nối TCP tới 127.0.0.1:{port}", a_connect,
                 lambda e: e["type"] == "connect" and e.get("dport") == port))

    bport = 47000 + (os.getpid() % 1000)

    def a_bind():
        _run([py, "-c", f"import socket; s=socket.socket(); s.bind(('127.0.0.1',{bport})); s.close()"])
    acts.append(("bind", f"bind cổng {bport}", a_bind,
                 lambda e: e["type"] == "bind" and e.get("sport") == bport))

    def a_memfd():
        _run([py, "-c", "import os; os.close(os.memfd_create('zt-selftest'))"])
    acts.append(("memfd", "memfd_create", a_memfd,
                 lambda e: e["type"] == "memfd" and "zt-selftest" in e.get("path", "")))

    def a_ptrace():
        code = ("import ctypes, os, subprocess, time\n"
                "c = subprocess.Popen(['sleep', '3'])\n"
                "libc = ctypes.CDLL(None, use_errno=True)\n"
                "libc.ptrace(16, c.pid, None, None); time.sleep(0.2)\n"
                "libc.ptrace(17, c.pid, None, None); c.kill()\n")
        _run([py, "-c", code])
    acts.append(("ptrace", "PTRACE_ATTACH vào tiến trình con", a_ptrace,
                 lambda e: e["type"] == "ptrace"))

    def a_bpf():
        code = ("import ctypes, struct\n"
                "libc = ctypes.CDLL(None, use_errno=True)\n"
                "ins = struct.pack('<BBhi', 0xb7, 0, 0, 0) + struct.pack('<BBhi', 0x95, 0, 0, 0)\n"
                "ib = ctypes.create_string_buffer(ins); lic = ctypes.create_string_buffer(b'GPL')\n"
                "a = bytearray(128); struct.pack_into('<IIQQ', a, 0, 1, 2, ctypes.addressof(ib), ctypes.addressof(lic))\n"
                "libc.syscall(321, 5, (ctypes.c_char*128).from_buffer(a), 128)\n")
        _run([py, "-c", code])
    acts.append(("bpf", "bpf(BPF_PROG_LOAD) từ tiến trình khác", a_bpf,
                 lambda e: e["type"] == "bpf"))

    def a_kill():
        _run([py, "-c", f"import os, signal; os.kill({agent_pid}, signal.SIGCONT)"])
    acts.append(("kill", "gửi SIGCONT (vô hại) tới tiến trình được bảo vệ (selftest)", a_kill,
                 lambda e: e["type"] == "kill" and e.get("target_pid") == agent_pid))

    def a_iouring():
        _run([py, "-c", IOURING_CHILD, f"{d}/zt-secret.txt"])
    acts.append(("iouring", "io_uring_setup", a_iouring, lambda e: e["type"] == "iouring"))
    acts.append(("iouring-op", "IORING_OP_OPENAT qua io_uring (không đi qua syscall open)",
                 None, lambda e: e["type"] == "iouring_op" and e.get("op") == "openat"))
    acts.append(("iouring-open-path", "đường dẫn của tệp mở qua io_uring (cần fentry)",
                 None, lambda e: e["type"] == "open" and e.get("via") == "fentry"
                 and e.get("path") == f"{d}/zt-secret.txt"))
    return acts, srv


def run(cfg: dict, backend: str = "auto", out: str = "", wait: float = 1.5) -> int:
    from .__main__ import make_sensor            # tránh import vòng
    cfg = copy.deepcopy(cfg)
    sc = cfg["sensor"]
    sc["backend"] = backend or sc.get("backend", "auto")
    sc["watch_paths"] = [{"path": TEST_DIR + "/", "access": ["read", "write", "create", "trunc",
                                                         "unlink", "rename"]}]
    sc["watch_user_homes"] = False
    sc["watch_names"] = [{"name": "zt-secret.txt", "access": ["read", "write"]}]
    sc["dedup"] = {"file_seconds": 0, "connect_seconds": 0, "iouring_seconds": 0}
    sc["protected_process_names"] = []
    shutil.rmtree(TEST_DIR, ignore_errors=True)
    os.makedirs(TEST_DIR, exist_ok=True)
    with open(os.path.join(TEST_DIR, "zt-secret.txt"), "w") as fh:
        fh.write("selftest\n")
    marker = f"ztst{os.getpid()}"
    sensor = make_sensor(cfg)
    col = _Collector()
    sensor.agent = col
    t0 = time.time()
    sensor.start()
    load_s = time.time() - t0
    stop = threading.Event()

    def pump():
        while not stop.is_set():
            sensor.poll()
    th = threading.Thread(target=pump, daemon=True)
    th.start()
    acts, srv = _actions(marker, os.getpid())
    results = []
    try:
        prev_ts = time.time()
        for name, desc, do, check in acts:
            ts = time.time() if do is not None else prev_ts   # kiểm tra kèm: dùng thời điểm thao tác trước
            if do is not None:
                do()
                prev_ts = ts
            deadline = time.time() + wait
            hit = None
            while time.time() < deadline and hit is None:
                with col.lock:
                    for e in col.events:
                        if e.get("_rx", 0) >= ts - 0.05 and check(e):
                            hit = e
                            break
                if hit is None:
                    time.sleep(0.05)
            if hit is None:                     # sự kiện có thể tới trước (thao tác ghép)
                with col.lock:
                    hit = next((e for e in col.events if check(e)), None)
            results.append({"probe": name, "action": desc, "pass": hit is not None,
                            "latency_ms": round((hit["_rx"] - ts) * 1000, 1) if hit else None,
                            "event": {k: hit.get(k) for k in ("type", "path", "via", "op", "comm",
                                                              "dport", "sport", "cmdline")
                                      if hit and hit.get(k) not in (None, "")} if hit else None})
    finally:
        stop.set()
        th.join(timeout=2)
        stats = sensor.extra_stats()
        feats = dict(sensor.features)
        sensor.close()
        srv.close()
        shutil.rmtree(TEST_DIR, ignore_errors=True)
    report = {
        "kernel": platform.release(), "backend": stats.get("backend"),
        "file_tier": stats.get("file_tier"), "priv_probe": stats.get("priv_probe"),
        "load_seconds": round(load_s, 2), "programs": feats, "results": results,
        "stats": stats, "events_seen": len(col.events),
    }
    _print_report(report)
    if out:
        with open(out, "w") as fh:
            json.dump(report, fh, ensure_ascii=False, indent=2)
        print(f"đã ghi {out}")
    core = {"exec", "open-write", "open-read", "rename", "unlink", "connect"}
    ok = all(r["pass"] for r in results if r["probe"] in core)
    return 0 if ok else 1


def _print_report(rep: dict) -> None:
    print(f"ztagent selftest - nhân {rep['kernel']}, backend {rep['backend']}, "
          f"tầng tệp {rep['file_tier']}, commit_creds trong nhân: {'có' if rep['priv_probe'] else 'không'}")
    print(f"nạp chương trình: {rep['load_seconds']} s")
    attached = sum(1 for s in rep["programs"].values() if s == "đã gắn")
    print(f"chương trình eBPF đã gắn: {attached}/{len(rep['programs'])}")
    for n, s in sorted(rep["programs"].items()):
        if s != "đã gắn":
            print(f"   - {n}: {s}")
    print(f"{'probe':20s} {'kết quả':8s} {'trễ (ms)':>9s}  thao tác")
    for r in rep["results"]:
        lat = "" if r["latency_ms"] is None else f"{r['latency_ms']:.1f}"
        print(f"{r['probe']:20s} {'PASS' if r['pass'] else 'FAIL':8s} {lat:>9s}  {r['action']}")

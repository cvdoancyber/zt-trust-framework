"""Backend cảm biến native: nạp sensors.bpf.o (CO-RE) bằng bộ nạp thuần Python bpfload.

Không cần BCC, libbpf hay kernel headers. Yêu cầu: Linux >= 5.8 có BTF
(/sys/kernel/btf/vmlinux), tracefs, quyền root (CAP_BPF + CAP_PERFMON).
Tệp .o được biên dịch MỘT LẦN (make bpf hoặc `ztagent build-bpf`, cần clang) rồi dùng
được trên nhiều phiên bản nhân nhờ relocation CO-RE theo BTF.
"""
from __future__ import annotations

import logging
import os
import shutil
import struct
import subprocess
import time

from . import bpfload as L
from .sensor_common import SensorBase

log = logging.getLogger("ztagent.sensor")

BPF_DIR = os.path.join(os.path.dirname(__file__), "bpf")
SRC = os.path.join(BPF_DIR, "sensors.bpf.c")
OBJ = os.path.join(BPF_DIR, "sensors.bpf.o")

OPEN_TPS = {"sys_enter_openat", "sys_enter_openat2", "sys_enter_open", "sys_enter_creat"}

# tên probe (macro BCC) -> tên chương trình native, để disable_probes dùng chung cấu hình
PROBE_ALIASES = {
    "HAVE_EXEC": "tp__sched_process_exec", "HAVE_EXIT": "tp__sched_process_exit",
    "HAVE_EXECVE_SC": "tp__sys_enter_execve", "HAVE_EXECVEAT_SC": "tp__sys_enter_execveat",
    "HAVE_OPENAT": "tp__sys_enter_openat", "HAVE_OPENAT2": "tp__sys_enter_openat2",
    "HAVE_OPEN": "tp__sys_enter_open", "HAVE_CREAT": "tp__sys_enter_creat",
    "HAVE_UNLINKAT": "tp__sys_enter_unlinkat", "HAVE_UNLINK": "tp__sys_enter_unlink",
    "HAVE_RENAMEAT2": "tp__sys_enter_renameat2", "HAVE_RENAMEAT": "tp__sys_enter_renameat",
    "HAVE_RENAME": "tp__sys_enter_rename", "HAVE_FCHMODAT": "tp__sys_enter_fchmodat",
    "HAVE_FCHMODAT2": "tp__sys_enter_fchmodat2", "HAVE_CHMOD": "tp__sys_enter_chmod",
    "HAVE_FCHMOD": "tp__sys_enter_fchmod", "HAVE_SOCKSTATE": "tp__inet_sock_set_state",
    "HAVE_BIND": "tp__sys_enter_bind", "HAVE_MODULE_TP": "tp__module_load",
    "HAVE_PTRACE": "tp__sys_enter_ptrace", "HAVE_MEMFD": "tp__sys_enter_memfd_create",
    "HAVE_BPF_SC": "tp__sys_enter_bpf", "HAVE_KILL": "tp__sys_enter_kill",
    "HAVE_IOURING": "tp__io_uring_create", "HAVE_IOURING_SUBMIT_REQ": "tp__io_uring_submit_req",
    "HAVE_IOURING_SUBMIT_SQE": "tp__io_uring_submit_sqe",
    "HAVE_FENTRY_FILE_OPEN": "fentry__security_file_open",
    "HAVE_COMMIT_CREDS": "commit_creds",
}


def build_object(out: str = OBJ, src: str = SRC, clang: str = "clang") -> str:
    """Biên dịch sensors.bpf.c thành đối tượng CO-RE (chỉ cần trên máy build)."""
    exe = shutil.which(clang)
    if exe is None:
        raise RuntimeError("không có clang để biên dịch sensors.bpf.c (apt install clang)")
    tmp = out + ".tmp"
    # đường dẫn tương đối trong thông tin gỡ lỗi/BTF: đối tượng không phụ thuộc thư mục build
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(src))))
    cmd = [exe, "-O2", "-g", "-target", "bpf", "-D__TARGET_ARCH_x86", "-DZT_NATIVE",
           f"-fdebug-prefix-map={root}=.", f"-ffile-prefix-map={root}=.",
           "-I", BPF_DIR, "-Wall", "-Wno-unused-function", "-c", src, "-o", tmp]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError("biên dịch eBPF thất bại:\n" + r.stderr)
    strip = shutil.which("llvm-strip")
    if strip:                       # bỏ .debug_* (giữ .BTF/.BTF.ext cần cho CO-RE)
        subprocess.run([strip, "-g", tmp], capture_output=True)
    os.replace(tmp, out)
    return out


def ensure_tracefs() -> bool:
    if L.tracefs_root():
        return True
    for target in ("/sys/kernel/tracing", "/sys/kernel/debug/tracing"):
        if os.path.isdir(target):
            r = subprocess.run(["mount", "-t", "tracefs", "tracefs", target],
                               capture_output=True, text=True)
            if r.returncode == 0 and L.tracefs_root():
                return True
    return False


class NativeSensor(SensorBase):
    BACKEND = "native"

    def __init__(self, cfg: dict):
        super().__init__(cfg)
        self.obj = None
        self.rb = None
        self.obj_path = self.sc.get("native_object") or OBJ

    def _ensure_object(self):
        stale = (not os.path.exists(self.obj_path) or
                 (os.path.exists(SRC) and os.path.getmtime(SRC) > os.path.getmtime(self.obj_path)))
        if stale and self.obj_path == OBJ and shutil.which("clang"):
            log.info("biên dịch lại %s", self.obj_path)
            build_object(self.obj_path)
        if not os.path.exists(self.obj_path):
            raise RuntimeError(f"thiếu {self.obj_path}; chạy `ztagent build-bpf` trên máy có clang")

    def _open(self):
        if not os.path.exists("/sys/kernel/btf/vmlinux"):
            raise RuntimeError("nhân không có BTF (/sys/kernel/btf/vmlinux): dùng backend BCC")
        if not ensure_tracefs():
            raise RuntimeError("không mount được tracefs (/sys/kernel/tracing)")
        self._ensure_object()
        pages = int(self.sc.get("ringbuf_pages", 256))
        t0 = time.time()
        self.obj = L.BPFObject(self.obj_path, map_overrides={"events": {"max_entries": pages * 4096}})
        self.obj.create_maps()
        # ghi tgid của agent TRƯỚC khi gắn chương trình: lời gọi bpf() của chính bộ nạp không bị báo
        self.obj.maps["zt_cfg"].update(struct.pack("<I", 0), struct.pack("<I", os.getpid()))
        disabled = set()
        for d in self.sc.get("disable_probes", []):
            disabled.add(PROBE_ALIASES.get(d, d))
        progs = self.obj.programs
        hook = str(self.sc.get("file_open_hook", "auto"))

        def try_load(name: str) -> bool:
            p = progs.get(name)
            if p is None:
                return False
            ok = self.obj.load_and_attach(p)
            self.features[name] = p.status if ok else f"lỗi: {p.error.splitlines()[0]}"
            return ok

        # 1) giám sát tệp không phụ thuộc system call (fentry + bpf_d_path)
        if hook in ("auto", "fentry") and "fentry__security_file_open" not in disabled:
            if try_load("fentry__security_file_open"):
                self.file_tier = "fentry"
        # 2) commit_creds: fentry trước, kprobe sau
        if "commit_creds" not in disabled:
            for name in ("fentry__commit_creds", "kprobe__commit_creds"):
                if try_load(name):
                    self.priv_probe = True
                    break
        # 3) tracepoint
        for name, p in progs.items():
            if p.kind != "tracepoint" or name in disabled:
                continue
            cat, _, ev = p.target.partition("/")
            if self.file_tier == "fentry" and ev in OPEN_TPS:
                self.features[name] = "bỏ qua (đã có fentry)"
                continue
            if L.tracepoint_id(cat, ev) is None:
                self.features[name] = "không có tracepoint"
                continue
            try_load(name)
        loaded = [n for n, s in self.features.items() if s == "đã gắn"]
        log.info("native: %d chương trình đã gắn trong %.2f s (CO-RE: %s), tầng tệp=%s, commit_creds=%s",
                 len(loaded), time.time() - t0, self.obj.core_stats, self.file_tier,
                 "có" if self.priv_probe else "không (dùng DET-PRV ở user space)")
        bad = {n: s for n, s in self.features.items() if s.startswith("lỗi")}
        if bad:
            log.warning("probe không nạp được: %s", "; ".join(f"{k}: {v}" for k, v in bad.items()))
        if not loaded:
            raise RuntimeError("không nạp được chương trình eBPF nào")
        self.rb = self.obj.ringbuf("events")
        self.obj.release_btf()          # giảm bộ nhớ thường trú sau khi nạp

    # ------------------------------------------------------------------ map
    def _map_update(self, name, key, val):
        self.obj.maps[name].update(key, val)

    def _map_delete(self, name, key):
        self.obj.maps[name].delete(key)

    def _map_clear(self, name):
        m = self.obj.maps[name]
        keys = []
        cur = None
        while True:
            a = bytearray(32)
            kb = L.ctypes.create_string_buffer(cur or b"", m.key_size) if cur else None
            nb = L.ctypes.create_string_buffer(m.key_size)
            struct.pack_into("<I", a, 0, m.fd)
            if kb is not None:
                struct.pack_into("<Q", a, 8, L.ctypes.addressof(kb))
            struct.pack_into("<Q", a, 16, L.ctypes.addressof(nb))
            try:
                L._bpf(L.BPF_MAP_GET_NEXT_KEY, a)
            except L.BPFError:
                break
            cur = nb.raw[:m.key_size]
            keys.append(cur)
        for k in keys:
            m.delete(k)

    def _stat_values(self) -> list:
        m = self.obj.maps["zt_stats"]
        out = []
        for i in range(8):
            vals = m.percpu_values(struct.pack("<I", i))
            out.append(sum(struct.unpack("<Q", v)[0] for v in vals))
        return out

    # ------------------------------------------------------------------ dữ liệu
    def _poll_kernel(self, timeout_ms: int):
        self.rb.poll(self._on_raw, timeout_ms)

    def _close(self):
        if self.rb is not None:
            self.rb.close()
        if self.obj is not None:
            self.obj.close()

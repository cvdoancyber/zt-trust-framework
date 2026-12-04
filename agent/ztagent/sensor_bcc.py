"""Backend cảm biến BCC: biên dịch bpf/sensors.bpf.c lúc chạy bằng python3-bpfcc.

Chạy với quyền root trên Linux >= 5.8, cần: python3-bpfcc, linux-headers-$(uname -r).
Khi máy không có BCC/headers, dùng backend native (sensor_native.py).
"""
from __future__ import annotations

import ctypes as ct
import logging
import os
import platform
import time

from .sensor_common import (SensorBase, build_watch_entries, build_watch_names,  # noqa: F401
                            decode_record, parse_mask)

log = logging.getLogger("ztagent.sensor")

BPF_SRC = os.path.join(os.path.dirname(__file__), "bpf", "sensors.bpf.c")

# (macro, category, event) - macro được định nghĩa khi tracepoint tồn tại
TRACEPOINTS = [
    ("HAVE_EXEC", "sched", "sched_process_exec"),
    ("HAVE_EXIT", "sched", "sched_process_exit"),
    ("HAVE_EXECVE_SC", "syscalls", "sys_enter_execve"),
    ("HAVE_EXECVEAT_SC", "syscalls", "sys_enter_execveat"),
    ("HAVE_OPENAT", "syscalls", "sys_enter_openat"),
    ("HAVE_OPENAT2", "syscalls", "sys_enter_openat2"),
    ("HAVE_OPEN", "syscalls", "sys_enter_open"),
    ("HAVE_CREAT", "syscalls", "sys_enter_creat"),
    ("HAVE_UNLINKAT", "syscalls", "sys_enter_unlinkat"),
    ("HAVE_UNLINK", "syscalls", "sys_enter_unlink"),
    ("HAVE_RENAMEAT2", "syscalls", "sys_enter_renameat2"),
    ("HAVE_RENAMEAT", "syscalls", "sys_enter_renameat"),
    ("HAVE_RENAME", "syscalls", "sys_enter_rename"),
    ("HAVE_FCHMODAT", "syscalls", "sys_enter_fchmodat"),
    ("HAVE_FCHMODAT2", "syscalls", "sys_enter_fchmodat2"),
    ("HAVE_CHMOD", "syscalls", "sys_enter_chmod"),
    ("HAVE_FCHMOD", "syscalls", "sys_enter_fchmod"),
    ("HAVE_SOCKSTATE", "sock", "inet_sock_set_state"),
    ("HAVE_BIND", "syscalls", "sys_enter_bind"),
    ("HAVE_MODULE_TP", "module", "module_load"),
    ("HAVE_PTRACE", "syscalls", "sys_enter_ptrace"),
    ("HAVE_MEMFD", "syscalls", "sys_enter_memfd_create"),
    ("HAVE_BPF_SC", "syscalls", "sys_enter_bpf"),
    ("HAVE_KILL", "syscalls", "sys_enter_kill"),
    ("HAVE_IOURING", "io_uring", "io_uring_create"),
    ("HAVE_IOURING_SUBMIT_REQ", "io_uring", "io_uring_submit_req"),
    ("HAVE_IOURING_SUBMIT_SQE", "io_uring", "io_uring_submit_sqe"),
]
# tracepoint thoát tương ứng cần cho execve/execveat
EXIT_PAIRS = {"HAVE_EXECVE_SC": "sys_exit_execve", "HAVE_EXECVEAT_SC": "sys_exit_execveat"}
OPEN_MACROS = ("HAVE_OPENAT", "HAVE_OPENAT2", "HAVE_OPEN", "HAVE_CREAT")


class EventT(ct.Structure):
    """Bố cục struct event_t (640 byte) - dùng cho kiểm thử bố cục."""
    _fields_ = [
        ("type", ct.c_uint32), ("pid", ct.c_uint32), ("ts_ns", ct.c_uint64),
        ("cgroup_id", ct.c_uint64), ("tid", ct.c_uint32), ("ppid", ct.c_uint32),
        ("uid", ct.c_uint32), ("euid", ct.c_uint32), ("gid", ct.c_uint32),
        ("auid", ct.c_uint32), ("sessionid", ct.c_uint32), ("flags", ct.c_uint32),
        ("aux", ct.c_uint32), ("aux2", ct.c_uint32), ("target", ct.c_uint32),
        ("extra", ct.c_uint32), ("family", ct.c_uint16), ("sport", ct.c_uint16),
        ("dport", ct.c_uint16), ("args_len", ct.c_uint16), ("addr", ct.c_uint8 * 16),
        ("comm", ct.c_char * 16), ("pcomm", ct.c_char * 16), ("fname", ct.c_uint8 * 256),
        ("args", ct.c_uint8 * 256),
    ]


class ExitT(ct.Structure):
    _fields_ = [("type", ct.c_uint32), ("pid", ct.c_uint32), ("ts_ns", ct.c_uint64),
                ("tid", ct.c_uint32), ("exit_code", ct.c_int32)]


assert ct.sizeof(EventT) == 640, ct.sizeof(EventT)
assert ct.sizeof(ExitT) == 24, ct.sizeof(ExitT)


def _kernel_at_least(major: int, minor: int) -> bool:
    try:
        a, b = (int(x) for x in platform.release().split(".")[:2])
        return (a, b) >= (major, minor)
    except ValueError:
        return False


def available_tracepoints(BPF) -> dict:
    out = {}
    for macro, cat, evt in TRACEPOINTS:
        ok = BPF.tracepoint_exists(cat, evt)
        if ok and macro in EXIT_PAIRS:
            ok = BPF.tracepoint_exists("syscalls", EXIT_PAIRS[macro])
        out[macro] = ok
    try:
        out["HAVE_COMMIT_CREDS"] = BPF.ksymname("commit_creds") != -1
    except Exception:
        out["HAVE_COMMIT_CREDS"] = True
    try:
        out["HAVE_FENTRY_FILE_OPEN"] = bool(BPF.support_kfunc()) and _kernel_at_least(5, 10) \
            and os.path.exists("/sys/kernel/btf/vmlinux")
    except Exception:
        out["HAVE_FENTRY_FILE_OPEN"] = False
    return out


class BccSensor(SensorBase):
    BACKEND = "bcc"

    def __init__(self, cfg: dict):
        try:
            from bcc import BPF  # noqa: WPS433 (import tại chỗ: chỉ cần ở chế độ live)
        except ImportError as exc:
            raise RuntimeError("không import được BCC. Cài: apt install python3-bpfcc "
                               "bpfcc-tools linux-headers-$(uname -r) và chạy bằng /usr/bin/python3; "
                               "hoặc dùng sensor.backend: native") from exc
        super().__init__(cfg)
        self.BPF = BPF
        self.bpf = None

    # ------------------------------------------------------------------ nạp
    def _compile(self, feats: dict):
        cflags = [f"-D{k}" for k, v in feats.items() if v]
        cflags.append(f"-DRINGBUF_PAGES={int(self.sc.get('ringbuf_pages', 256))}")
        cflags += ["-Wno-macro-redefined", "-Wno-duplicate-decl-specifier"]
        with open(BPF_SRC, "r", encoding="utf-8") as fh:
            src = fh.read()
        return self.BPF(text=src, cflags=cflags)

    def _open(self):
        feats = available_tracepoints(self.BPF)
        for name in self.sc.get("disable_probes", []):
            feats[name] = False
        if str(self.sc.get("file_open_hook", "auto")) == "syscall":
            feats["HAVE_FENTRY_FILE_OPEN"] = False
        t0 = time.time()
        bpf = None
        if feats.get("HAVE_FENTRY_FILE_OPEN"):
            trial = dict(feats)
            for m in OPEN_MACROS:
                trial[m] = False           # đã có fentry: không gắn tracepoint open* (tránh trùng)
            try:
                bpf = self._compile(trial)
                feats = trial
                self.file_tier = "fentry"
            except Exception as exc:
                log.warning("fentry security_file_open không dùng được (%s); quay về tracepoint", exc)
                feats["HAVE_FENTRY_FILE_OPEN"] = False
        if bpf is None:
            bpf = self._compile(feats)
        self.bpf = bpf
        self.priv_probe = bool(feats.get("HAVE_COMMIT_CREDS"))
        self.features = {k: ("đã gắn" if v else "không khả dụng/tắt") for k, v in feats.items()}
        log.info("BCC: đã nạp chương trình eBPF trong %.1f s; tầng tệp=%s; probe: %s",
                 time.time() - t0, self.file_tier, ", ".join(k for k, v in feats.items() if v))
        self.bpf["events"].open_ring_buffer(self._cb)

    def _cb(self, ctx, data, size):
        self._on_raw(ct.string_at(data, size))
        return 0

    # ------------------------------------------------------------------ map
    @staticmethod
    def _fill(obj, b: bytes):
        ct.memmove(ct.addressof(obj), b, min(len(b), ct.sizeof(obj)))
        return obj

    def _map_update(self, name, key, val):
        t = self.bpf[name]
        t[self._fill(t.Key(), key)] = self._fill(t.Leaf(), val)

    def _map_delete(self, name, key):
        t = self.bpf[name]
        try:
            del t[self._fill(t.Key(), key)]
        except KeyError:
            pass

    def _map_clear(self, name):
        self.bpf[name].clear()

    def _stat_values(self) -> list:
        st = self.bpf["zt_stats"]
        return [sum(int(v) for v in st[st.Key(i)]) for i in range(8)]

    # ------------------------------------------------------------------ dữ liệu
    def _poll_kernel(self, timeout_ms: int):
        self.bpf.ring_buffer_poll(timeout=timeout_ms)

    def decode(self, data, size) -> dict:
        """Tương thích ngược: giải mã từ con trỏ ctypes."""
        return decode_record(ct.string_at(data, size), self.mono_offset)

    def _close(self):
        if self.bpf is not None:
            self.bpf.cleanup()

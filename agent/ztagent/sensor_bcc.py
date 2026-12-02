"""Cảm biến eBPF dựa trên BCC: nạp bpf/sensors.bpf.c, cấu hình map, đọc ring buffer.

Chạy với quyền root trên Linux >= 5.8, cần các gói: python3-bpfcc, linux-headers-$(uname -r).
"""
from __future__ import annotations

import ctypes as ct
import logging
import os
import pwd
import time

from . import events as E
from . import util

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
]
# tracepoint thoát tương ứng cần cho execve/execveat
EXIT_PAIRS = {"HAVE_EXECVE_SC": "sys_exit_execve", "HAVE_EXECVEAT_SC": "sys_exit_execveat"}


class EventT(ct.Structure):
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


def _cstr(arr) -> str:
    b = bytes(arr)
    i = b.find(b"\0")
    if i >= 0:
        b = b[:i]
    return b.decode("utf-8", "replace")


def parse_mask(on) -> int:
    m = 0
    for a in on or []:
        if a not in E.ACCESS_BITS:
            raise ValueError(f"loại truy cập không hợp lệ trong watch_paths: {a}")
        m |= E.ACCESS_BITS[a]
    return m


def build_watch_entries(cfg: dict) -> dict:
    """Sinh {tiền_tố_bytes: mặt_nạ} từ cấu hình + thư mục home của người dùng.

    LPM trie chỉ trả về tiền tố dài nhất, nên mặt nạ của tiền tố ngắn hơn được
    hợp (OR) vào tiền tố dài hơn để giữ ngữ nghĩa "hợp".
    """
    sc = cfg["sensor"]
    entries: dict = {}

    def add(path: str, mask: int, exact: bool = False):
        b = path.encode()
        if exact:
            b += b"\0"
        if len(b) > 64:
            log.warning("bỏ qua tiền tố dài hơn 64 byte: %s", path)
            return
        entries[b] = entries.get(b, 0) | mask

    for w in sc.get("watch_paths", []):
        add(w["path"], parse_mask(w.get("on")), bool(w.get("exact", False)))
    if sc.get("watch_user_homes", True):
        homes = set()
        for pw in pwd.getpwall():
            if (pw.pw_uid == 0 or pw.pw_uid >= int(sc.get("home_min_uid", 1000))) and \
                    pw.pw_uid < 65534 and pw.pw_dir not in ("", "/") and os.path.isdir(pw.pw_dir):
                homes.add(pw.pw_dir.rstrip("/"))
        for h in sorted(homes):
            for f in sc.get("home_files", []):
                if f.endswith("/"):
                    mask = parse_mask(["read", "write", "unlink", "rename"]) if ".ssh" in f \
                        else parse_mask(["write", "rename"])
                else:
                    mask = parse_mask(["write", "rename", "unlink"])
                add(f"{h}/{f}", mask)
    keys = sorted(entries, key=len)
    for i, k in enumerate(keys):
        for shorter in keys[:i]:
            if k.startswith(shorter.rstrip(b"\0")) and not shorter.endswith(b"\0"):
                entries[k] |= entries[shorter]
    if len(entries) > 1024:
        log.warning("watch_paths có %d mục, chỉ nạp 1024", len(entries))
        entries = dict(list(entries.items())[:1024])
    return entries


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
    return out


class BccSensor:
    def __init__(self, cfg: dict):
        try:
            from bcc import BPF  # noqa: WPS433 (import tại chỗ: chỉ cần ở chế độ live)
        except ImportError as exc:
            raise RuntimeError("không import được BCC. Cài: apt install python3-bpfcc "
                               "bpfcc-tools linux-headers-$(uname -r) và chạy bằng /usr/bin/python3"
                               ) from exc
        self.BPF = BPF
        self.cfg = cfg
        self.sc = cfg["sensor"]
        self.agent = None
        self.bpf = None
        self.features: dict = {}
        self.mono_offset = time.time_ns() - time.monotonic_ns()
        self._refresh_requested = False
        self._last_home_refresh = 0.0
        self._last_protect = 0.0
        self._watch_keys: dict = {}

    # ------------------------------------------------------------------ nạp
    def start(self):
        feats = available_tracepoints(self.BPF)
        for name in self.sc.get("disable_probes", []):
            feats[name] = False
        self.features = feats
        cflags = [f"-D{k}" for k, v in feats.items() if v]
        cflags.append(f"-DRINGBUF_PAGES={int(self.sc.get('ringbuf_pages', 256))}")
        cflags += ["-Wno-macro-redefined", "-Wno-duplicate-decl-specifier"]
        with open(BPF_SRC, "r", encoding="utf-8") as fh:
            src = fh.read()
        t0 = time.time()
        self.bpf = self.BPF(text=src, cflags=cflags)
        log.info("đã nạp chương trình eBPF trong %.1f s; probe: %s", time.time() - t0,
                 ", ".join(k for k, v in feats.items() if v))
        missing = [k for k, v in feats.items() if not v]
        if missing:
            log.warning("probe không khả dụng/bị tắt: %s", ", ".join(missing))
        cfg_map = self.bpf["zt_cfg"]
        cfg_map[cfg_map.Key(0)] = cfg_map.Leaf(os.getpid())
        self.refresh_watch(time.time())
        self.refresh_protected(time.time())
        self.bpf["events"].open_ring_buffer(self._on_event)

    # ------------------------------------------------------------------ map
    @staticmethod
    def _lpm_key(table, b: bytes):
        key = table.Key()                       # khởi tạo toàn 0
        key.prefixlen = len(b) * 8
        off = type(key).data.offset
        ct.memmove(ct.addressof(key) + off, b, len(b))
        return key

    def refresh_watch(self, t: float):
        table = self.bpf["watch_paths"]
        new = build_watch_entries(self.cfg)
        for k in list(self._watch_keys):
            if k not in new:
                try:
                    del table[self._lpm_key(table, k)]
                except KeyError:
                    pass
        for k, mask in new.items():
            table[self._lpm_key(table, k)] = table.Leaf(mask)
        self._watch_keys = new
        self._last_home_refresh = t
        self._refresh_requested = False
        log.info("watch_paths: %d tiền tố", len(new))

    def request_watch_refresh(self):
        self._refresh_requested = True

    def refresh_protected(self, t: float):
        names = self.sc.get("protected_process_names", [])
        pids = {os.getpid()}
        for d in os.listdir("/proc"):
            if d.isdigit():
                st = util.proc_stat(int(d))
                if st and util.glob_any(st[0], names):
                    pids.add(int(d))
        table = self.bpf["protected_pids"]
        table.clear()
        for p in pids:
            table[table.Key(p)] = table.Leaf(1)
        self._last_protect = t

    def maintenance(self, t: float):
        if self._refresh_requested or t - self._last_home_refresh > float(
                self.sc.get("home_refresh_seconds", 300)):
            self.refresh_watch(t)
        if t - self._last_protect > 60:
            self.refresh_protected(t)
            self.mono_offset = time.time_ns() - time.monotonic_ns()

    def read_stats(self):
        st = self.bpf["zt_stats"]
        dropped = sum(int(v) for v in st[st.Key(0)])
        submitted = sum(int(v) for v in st[st.Key(1)])
        return dropped, submitted

    # ------------------------------------------------------------------ giải mã
    def decode(self, data, size) -> dict:
        typ = ct.cast(data, ct.POINTER(ct.c_uint32)).contents.value
        if typ == E.EVT_EXIT:
            x = ct.cast(data, ct.POINTER(ExitT)).contents
            return {"type": "exit", "pid": x.pid, "tid": x.tid, "exit_code": x.exit_code,
                    "ts": (x.ts_ns + self.mono_offset) / 1e9}
        e = ct.cast(data, ct.POINTER(EventT)).contents
        ev = {"type": E.TYPE_NAMES.get(e.type, str(e.type)),
              "ts": (e.ts_ns + self.mono_offset) / 1e9, "pid": e.pid, "tid": e.tid,
              "ppid": e.ppid, "uid": e.uid, "euid": e.euid, "gid": e.gid, "auid": e.auid,
              "sessionid": e.sessionid, "cgroup_id": e.cgroup_id,
              "comm": e.comm.decode("utf-8", "replace"),
              "pcomm": e.pcomm.decode("utf-8", "replace"), "flags": e.flags}
        t = e.type
        if t == E.EVT_EXEC:
            ev["exe"] = _cstr(e.fname)
            if e.args_len:
                raw = bytes(e.args[:e.args_len])
                ev["cmdline"] = " ".join(p.decode("utf-8", "replace")
                                         for p in raw.split(b"\0") if p)
            else:
                ev["cmdline"] = util.proc_cmdline(e.pid) or ev["exe"]
        elif t in (E.EVT_OPEN, E.EVT_UNLINK, E.EVT_RENAME):
            ev["path"] = _cstr(e.fname)
            if t == E.EVT_RENAME:
                ev["path2"] = _cstr(e.args)
            ev["matched"] = e.aux
        elif t == E.EVT_CHMOD:
            ev["path"] = _cstr(e.fname)
            ev["mode"] = e.flags
            ev["fd"] = e.target
        elif t == E.EVT_CONNECT:
            ev["family"] = e.family
            ev["daddr"] = E.ip_from_bytes(e.family, bytes(e.addr))
            ev["dport"] = e.dport
            ev["sport"] = e.sport
        elif t == E.EVT_BIND:
            ev["family"] = e.family
            ev["laddr"] = E.ip_from_bytes(e.family, bytes(e.addr))
            ev["sport"] = e.sport
        elif t == E.EVT_PRIV:
            ev["old_euid"] = e.flags
            ev["new_euid"] = e.target
            ev["new_uid"] = e.extra
            ev["in_exec"] = bool(e.aux)
        elif t == E.EVT_MODULE:
            ev["path"] = _cstr(e.fname)
            ev["taints"] = e.flags
        elif t == E.EVT_PTRACE:
            ev["ptrace_req"] = e.flags
            ev["target_pid"] = e.target
        elif t == E.EVT_MEMFD:
            ev["path"] = _cstr(e.fname)
        elif t == E.EVT_KILL:
            ev["signal"] = e.flags
            ev["target_pid"] = e.target
        elif t == E.EVT_IOURING:
            ev["sq_entries"] = e.target
        return ev

    def _on_event(self, ctx, data, size):
        try:
            ev = self.decode(data, size)
            if self.agent is not None:
                self.agent.handle(ev)
        except Exception:  # không để một sự kiện lỗi làm dừng vòng đọc
            log.exception("lỗi xử lý sự kiện")
        return 0

    # ------------------------------------------------------------------ vòng lặp
    def poll(self):
        self.bpf.ring_buffer_poll(timeout=int(self.sc.get("poll_timeout_ms", 200)))

    def close(self):
        if self.bpf is not None:
            self.bpf.cleanup()

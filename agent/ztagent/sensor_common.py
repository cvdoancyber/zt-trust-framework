"""Phần dùng chung của các backend cảm biến (BCC và native).

- giải mã bản ghi ring buffer (640/24 byte) bằng struct, không phụ thuộc ctypes/BCC;
- sinh watch_paths (LPM) và watch_names (đối chiếu tên tệp cho đường dẫn tương đối);
- luồng đọc riêng + hàng đợi có giới hạn: ring buffer được rút nhanh khi tải dồn dập,
  xử lý (rule, Trust Score) chạy ở luồng chính;
- phân giải đường dẫn tương đối ở user space qua /proc/<pid>/cwd và /proc/<pid>/fd/<dirfd>.
"""
from __future__ import annotations

import collections
import logging
import os
import pwd
import struct
import threading
import time
from typing import Dict, Optional

from . import events as E
from . import util

log = logging.getLogger("ztagent.sensor")

EVENT_SIZE = 640
EXIT_SIZE = 24
# type pid ts cgroup tid ppid uid euid gid auid ses flags aux aux2 target extra fam sport dport alen
_HDR = struct.Struct("<IIQQIIIIIIIIIIIIHHHH")
assert _HDR.size == 80
EXIT_FMT = struct.Struct("<IIQIi")
assert EXIT_FMT.size == EXIT_SIZE

F_REL = 0x100
F_LSM = 0x200
AT_FDCWD = 0xFFFFFF9C

# chỉ số zt_cfg (đồng bộ sensors.bpf.c)
CFG_SELF_TGID, CFG_DEDUP_FILE_S, CFG_DEDUP_CONN_S, CFG_FLAGS = 0, 1, 2, 3
CFG_IOU_MASK_LO, CFG_IOU_MASK_HI, CFG_DEDUP_IOU_S = 4, 5, 6
CFG_FLAG_RELNAMES = 0x1
STAT_NAMES = ["dropped", "submitted", "dedup_suppressed", "relative_hits", "iouring_ops"]


def _cstr(b: bytes) -> str:
    i = b.find(b"\0")
    if i >= 0:
        b = b[:i]
    return b.decode("utf-8", "replace")


def decode_record(data, mono_offset: int = 0) -> dict:
    """Giải mã một bản ghi từ ring buffer thành dict sự kiện thô."""
    b = bytes(data)
    (typ,) = struct.unpack_from("<I", b, 0)
    if typ == E.EVT_EXIT:
        _t, pid, ts, tid, code = EXIT_FMT.unpack_from(b, 0)
        return {"type": "exit", "pid": pid, "tid": tid, "exit_code": code,
                "ts": (ts + mono_offset) / 1e9}
    (typ, pid, ts, cg, tid, ppid, uid, euid, gid, auid, ses, flags, aux, aux2, target, extra,
     fam, sport, dport, alen) = _HDR.unpack_from(b, 0)
    addr = b[80:96]
    comm, pcomm = b[96:112], b[112:128]
    fname, args = b[128:384], b[384:640]
    ev = {"type": E.TYPE_NAMES.get(typ, str(typ)), "ts": (ts + mono_offset) / 1e9,
          "pid": pid, "tid": tid, "ppid": ppid, "uid": uid, "euid": euid, "gid": gid,
          "auid": auid, "sessionid": ses, "cgroup_id": cg, "comm": _cstr(comm),
          "pcomm": _cstr(pcomm), "flags": flags}
    if typ == E.EVT_EXEC:
        ev["exe"] = _cstr(fname)
        if alen:
            raw = args[:alen]
            ev["cmdline"] = " ".join(p.decode("utf-8", "replace") for p in raw.split(b"\0") if p)
        else:
            ev["cmdline"] = util.proc_cmdline(pid) or ev["exe"]
    elif typ in (E.EVT_OPEN, E.EVT_UNLINK, E.EVT_RENAME):
        ev["path"] = _cstr(fname)
        if typ == E.EVT_RENAME:
            ev["path2"] = _cstr(args)
        ev["matched"] = aux & 0xFF
        ev["via"] = "fentry" if aux & F_LSM else "syscall"
        if aux & F_REL:
            ev["rel"] = True
            ev["dirfd"] = target
            ev["dirfd2"] = aux2
    elif typ == E.EVT_CHMOD:
        ev["path"] = _cstr(fname)
        ev["mode"] = flags
        ev["fd"] = target
    elif typ == E.EVT_CONNECT:
        ev["family"] = fam
        ev["daddr"] = E.ip_from_bytes(fam, addr)
        ev["dport"] = dport
        ev["sport"] = sport
    elif typ == E.EVT_BIND:
        ev["family"] = fam
        ev["laddr"] = E.ip_from_bytes(fam, addr)
        ev["sport"] = sport
    elif typ == E.EVT_PRIV:
        ev["old_euid"] = flags
        ev["new_euid"] = target
        ev["new_uid"] = extra
        ev["in_exec"] = bool(aux)
    elif typ == E.EVT_MODULE:
        ev["path"] = _cstr(fname)
        ev["taints"] = flags
    elif typ == E.EVT_PTRACE:
        ev["ptrace_req"] = flags
        ev["target_pid"] = target
    elif typ == E.EVT_MEMFD:
        ev["path"] = _cstr(fname)
    elif typ == E.EVT_KILL:
        ev["signal"] = flags
        ev["target_pid"] = target
    elif typ == E.EVT_IOURING:
        ev["sq_entries"] = target
    elif typ == E.EVT_IOURING_OP:
        ev["opcode"] = flags
        ev["op"] = E.IORING_OPS.get(flags, str(flags))
    return ev


# ---------------------------------------------------------------------- watch_paths
def _access_list(item: dict):
    """Danh sách loại truy cập của một mục cấu hình.

    Khóa chuẩn là `access`. Khóa cũ `on` vẫn được chấp nhận; lưu ý PyYAML (YAML 1.1) đọc
    khóa `on` không trích dẫn thành boolean True, nên cũng tra cả khóa True.
    """
    for k in ("access", "on", True):
        if k in item:
            return item[k]
    return None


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
        add(w["path"], parse_mask(_access_list(w)), bool(w.get("exact", False)))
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


def build_watch_names(cfg: dict, entries: dict) -> dict:
    """Tên tệp nhạy cảm cho đường dẫn tương đối: lấy từ các mục là TỆP (không kết thúc '/')
    trong watch_paths, cộng danh sách sensor.watch_names (tên -> các loại truy cập)."""
    names: dict = {}
    for k, mask in entries.items():
        p = k.rstrip(b"\0")
        if p.endswith(b"/"):
            continue
        base = os.path.basename(p)
        if 0 < len(base) < 32 and not base.endswith(b"_"):
            names[base] = names.get(base, 0) | mask
    for item in cfg["sensor"].get("watch_names", []):
        nb = item["name"].encode()
        if 0 < len(nb) < 32:
            names[nb] = names.get(nb, 0) | parse_mask(_access_list(item))
    if len(names) > 256:
        names = dict(list(names.items())[:256])
    return names


def user_match(path: str, entries: dict) -> int:
    """Mặt nạ truy cập cho một đường dẫn tuyệt đối theo đúng ngữ nghĩa LPM của nhân."""
    b = path.encode()[:64]
    best, best_len = 0, -1
    for k, mask in entries.items():
        if k.endswith(b"\0"):
            if b == k[:-1] and len(k) > best_len:
                best, best_len = mask, len(k)
        elif b.startswith(k) and len(k) > best_len:
            best, best_len = mask, len(k)
    return best


def iouring_mask(cfg: dict) -> int:
    ops = cfg["sensor"].get("iouring_ops", E.IORING_DEFAULT_WATCH)
    m = 0
    for o in ops:
        code = E.IORING_OP_CODES.get(o) if isinstance(o, str) else int(o)
        if code is not None and 0 <= code < 64:
            m |= 1 << code
    return m


# ---------------------------------------------------------------------- lớp cơ sở
class SensorBase:
    """Khung chung: cấu hình map, luồng đọc, hàng đợi, phân giải đường dẫn tương đối.

    Lớp con cài đặt: _open(), _poll_kernel(timeout_ms), _map_update(map, k, v),
    _map_delete(map, k), _map_clear(map), _stat_values() -> list[int], _close().
    """

    BACKEND = "base"

    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.sc = cfg["sensor"]
        self.agent = None
        self.features: Dict[str, str] = {}
        self.mono_offset = time.time_ns() - time.monotonic_ns()
        self.priv_probe = False          # commit_creds đang hoạt động trong nhân?
        self.file_tier = "syscall"       # "fentry" khi security_file_open + bpf_d_path hoạt động
        self._refresh_requested = False
        self._last_home_refresh = 0.0
        self._last_protect = 0.0
        self._watch_keys: dict = {}
        self._watch_names: dict = {}
        self.queue: collections.deque = collections.deque()
        self.queue_max = int(self.sc.get("queue_max", 200000))
        self.queue_dropped = 0
        self.rel_unresolved = 0
        self.rel_filtered = 0
        self.threaded = bool(self.sc.get("reader_thread", True))
        self._stop = threading.Event()
        self._has_data = threading.Event()
        self._reader: Optional[threading.Thread] = None
        self.poll_timeout_ms = int(self.sc.get("poll_timeout_ms", 200))
        self.batch = int(self.sc.get("batch_size", 2000))

    # ------------------------------------------------------------------ vòng đời
    def start(self):
        self._open()
        self.configure()
        if self.threaded:
            self._reader = threading.Thread(target=self._reader_loop, name="zt-ringbuf",
                                            daemon=True)
            self._reader.start()

    def configure(self):
        self._map_update("zt_cfg", struct.pack("<I", CFG_SELF_TGID), struct.pack("<I", os.getpid()))
        dd = self.sc.get("dedup", {}) or {}
        vals = {
            CFG_DEDUP_FILE_S: int(dd.get("file_seconds", 10)),
            CFG_DEDUP_CONN_S: int(dd.get("connect_seconds", 30)),
            CFG_FLAGS: CFG_FLAG_RELNAMES if self.sc.get("relative_paths", True) else 0,
            CFG_DEDUP_IOU_S: int(dd.get("iouring_seconds", 5)),
        }
        m = iouring_mask(self.cfg)
        vals[CFG_IOU_MASK_LO] = m & 0xFFFFFFFF
        vals[CFG_IOU_MASK_HI] = (m >> 32) & 0xFFFFFFFF
        for idx, v in vals.items():
            self._map_update("zt_cfg", struct.pack("<I", idx), struct.pack("<I", v))
        self.refresh_watch(time.time())
        self.refresh_protected(time.time())

    def close(self):
        self._stop.set()
        if self._reader is not None:
            self._reader.join(timeout=2)
        self._close()

    # ------------------------------------------------------------------ map
    @staticmethod
    def lpm_key(b: bytes) -> bytes:
        return struct.pack("<I", len(b) * 8) + b.ljust(64, b"\0")

    @staticmethod
    def name_key(b: bytes) -> bytes:
        return b.ljust(32, b"\0")[:32]

    def refresh_watch(self, t: float):
        new = build_watch_entries(self.cfg)
        for k in list(self._watch_keys):
            if k not in new:
                self._map_delete("watch_paths", self.lpm_key(k))
        for k, mask in new.items():
            self._map_update("watch_paths", self.lpm_key(k), struct.pack("<I", mask))
        names = build_watch_names(self.cfg, new)
        for k in list(self._watch_names):
            if k not in names:
                self._map_delete("watch_names", self.name_key(k))
        for k, mask in names.items():
            self._map_update("watch_names", self.name_key(k), struct.pack("<I", mask))
        self._watch_keys = new
        self._watch_names = names
        self._last_home_refresh = t
        self._refresh_requested = False
        log.info("watch_paths: %d tiền tố, watch_names: %d tên", len(new), len(names))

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
        self._map_clear("protected_pids")
        for p in pids:
            self._map_update("protected_pids", struct.pack("<I", p), b"\x01")
        self._last_protect = t

    def maintenance(self, t: float):
        if self._refresh_requested or t - self._last_home_refresh > float(
                self.sc.get("home_refresh_seconds", 300)):
            self.refresh_watch(t)
        if t - self._last_protect > 60:
            self.refresh_protected(t)
            self.mono_offset = time.time_ns() - time.monotonic_ns()

    def read_stats(self):
        v = self._stat_values()
        return v[0], v[1]

    def extra_stats(self) -> dict:
        v = self._stat_values()
        d = {STAT_NAMES[i]: v[i] for i in range(min(len(v), len(STAT_NAMES)))}
        d.update(queue_len=len(self.queue), queue_dropped=self.queue_dropped,
                 rel_unresolved=self.rel_unresolved, rel_filtered=self.rel_filtered,
                 file_tier=self.file_tier, priv_probe=self.priv_probe, backend=self.BACKEND)
        return d

    # ------------------------------------------------------------------ dữ liệu
    def _on_raw(self, data) -> None:
        try:
            ev = decode_record(data, self.mono_offset)
        except Exception:
            log.exception("bản ghi không giải mã được")
            return
        if len(self.queue) >= self.queue_max:
            self.queue_dropped += 1
            return
        self.queue.append(ev)
        self._has_data.set()

    def _reader_loop(self):
        while not self._stop.is_set():
            try:
                self._poll_kernel(self.poll_timeout_ms)
            except Exception:
                log.exception("lỗi đọc ring buffer")
                time.sleep(0.2)

    def resolve_relative(self, ev: dict) -> Optional[dict]:
        """Phân giải đường dẫn tương đối; trả None nếu sau khi phân giải không thuộc vùng giám sát."""
        if not ev.get("rel"):
            return ev
        pid = ev.get("pid", 0)

        def base_dir(dfd: int) -> Optional[str]:
            try:
                if dfd in (AT_FDCWD, 0xFFFFFFFF):
                    return os.readlink(f"/proc/{pid}/cwd")
                return os.readlink(f"/proc/{pid}/fd/{dfd}")
            except OSError:
                return None

        resolved = False
        for key, fdkey in (("path", "dirfd"), ("path2", "dirfd2")):
            p = ev.get(key)
            if not p or p.startswith("/"):
                continue
            bd = base_dir(int(ev.get(fdkey, AT_FDCWD)))
            if bd is None:
                self.rel_unresolved += 1
                ev[key + "_unresolved"] = True
                continue
            ev[key + "_relative"] = p
            ev[key] = os.path.normpath(os.path.join(bd, p))
            resolved = True
        if resolved:
            need = int(ev.get("matched", 0))
            hit = 0
            for key in ("path", "path2"):
                if ev.get(key, "").startswith("/"):
                    hit |= user_match(ev[key], self._watch_keys) & need
            if not hit:
                self.rel_filtered += 1
                return None
            ev["matched"] = hit
        return ev

    def drain(self, limit: Optional[int] = None) -> int:
        """Lấy sự kiện từ hàng đợi và chuyển cho agent (luồng chính)."""
        n = 0
        limit = limit or self.batch
        while self.queue and n < limit:
            ev = self.queue.popleft()
            ev = self.resolve_relative(ev)
            n += 1
            if ev is None or self.agent is None:
                continue
            try:
                self.agent.handle(ev)
            except Exception:
                log.exception("lỗi xử lý sự kiện")
        return n

    def poll(self):
        if not self.threaded:
            self._poll_kernel(self.poll_timeout_ms)
        elif not self.queue:
            self._has_data.wait(self.poll_timeout_ms / 1000.0)
            self._has_data.clear()
        self.drain()

    # ------------------------------------------------------------------ trừu tượng
    def _open(self):
        raise NotImplementedError

    def _poll_kernel(self, timeout_ms: int):
        raise NotImplementedError

    def _map_update(self, name: str, key: bytes, val: bytes):
        raise NotImplementedError

    def _map_delete(self, name: str, key: bytes):
        raise NotImplementedError

    def _map_clear(self, name: str):
        raise NotImplementedError

    def _stat_values(self) -> list:
        raise NotImplementedError

    def _close(self):
        pass

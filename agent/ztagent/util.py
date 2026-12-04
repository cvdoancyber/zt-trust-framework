"""Tiện ích: đọc /proc an toàn, thời gian, khớp mẫu."""
from __future__ import annotations

import fnmatch
import re
import functools
import os
import pwd
import grp
import time
from datetime import datetime, timezone
from functools import lru_cache


def iso_ts(ts: float) -> str:
    """Thời gian epoch (giây) -> chuỗi ISO 8601 UTC với micro giây."""
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def now() -> float:
    return time.time()


def read_text(path: str, limit: int = 65536) -> str:
    try:
        with open(path, "rb") as fh:
            return fh.read(limit).decode("utf-8", "replace")
    except OSError:
        return ""


def read_link(path: str) -> str:
    try:
        return os.readlink(path)
    except OSError:
        return ""


def proc_cmdline(pid: int) -> str:
    raw = ""
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as fh:
            data = fh.read(4096)
        raw = " ".join(p.decode("utf-8", "replace") for p in data.split(b"\0") if p)
    except OSError:
        pass
    return raw


def proc_stat(pid: int):
    """Trả về (comm, ppid, starttime_ticks) từ /proc/<pid>/stat hoặc None."""
    txt = read_text(f"/proc/{pid}/stat", 4096)
    if not txt:
        return None
    try:
        lp, rp = txt.index("("), txt.rindex(")")
        comm = txt[lp + 1:rp]
        rest = txt[rp + 2:].split()
        ppid = int(rest[1])
        start = int(rest[19])
        return comm, ppid, start
    except (ValueError, IndexError):
        return None


def proc_status_ids(pid: int):
    """(uid, euid) từ /proc/<pid>/status."""
    uid = euid = 0
    for line in read_text(f"/proc/{pid}/status", 8192).splitlines():
        if line.startswith("Uid:"):
            parts = line.split()
            try:
                uid, euid = int(parts[1]), int(parts[2])
            except (IndexError, ValueError):
                pass
            break
    return uid, euid


def proc_int(path: str, default: int) -> int:
    try:
        return int(read_text(path, 64).strip() or default)
    except ValueError:
        return default


@lru_cache(maxsize=4096)
def username(uid: int) -> str:
    if uid is None or uid < 0 or uid == 0xFFFFFFFF:
        return ""
    try:
        return pwd.getpwuid(uid).pw_name
    except (KeyError, OverflowError):
        return str(uid)


@lru_cache(maxsize=1024)
def user_groups(name: str) -> frozenset:
    if not name:
        return frozenset()
    try:
        gid = pwd.getpwnam(name).pw_gid
        groups = {g.gr_name for g in grp.getgrall() if name in g.gr_mem}
        try:
            groups.add(grp.getgrgid(gid).gr_name)
        except KeyError:
            pass
        return frozenset(groups)
    except KeyError:
        return frozenset()


def compile_globs(patterns):
    """Biên dịch danh sách mẫu glob thành hàm so khớp value -> bool.

    Mẫu không chứa ký tự đại diện được đặt vào một tập hợp (tra cứu O(1));
    các mẫu còn lại được gộp thành MỘT biểu thức chính quy (fnmatch.translate),
    nên chi phí mỗi lần so khớp không tăng tuyến tính theo số mẫu.
    Ngữ nghĩa giống fnmatch.fnmatchcase; chuỗi rỗng không khớp mẫu nào.
    """
    exact, globs = set(), []
    for p in patterns or ():
        p = str(p)
        if any(c in p for c in "*?["):
            globs.append(p)
        else:
            exact.add(p)
    if not globs:
        if not exact:
            return lambda value: False
        return lambda value: bool(value) and value in exact
    match = re.compile("|".join(f"(?:{fnmatch.translate(g)})" for g in globs)).match
    if not exact:
        return lambda value: bool(value) and match(value) is not None
    return lambda value: bool(value) and (value in exact or match(value) is not None)


@functools.lru_cache(maxsize=1024)
def _compiled_globs(patterns: tuple):
    return compile_globs(patterns)


def glob_any(value: str, patterns) -> bool:
    """So khớp value với danh sách mẫu (hỗ trợ ký tự đại diện * ? [])."""
    if not value or not patterns:
        return False
    return _compiled_globs(tuple(patterns))(value)


class RateLimiter:
    """Giới hạn tần suất theo khóa (dùng để tránh bão cảnh báo)."""

    def __init__(self, interval: float):
        self.interval = interval
        self._last: dict = {}

    def allow(self, key, t: float) -> bool:
        last = self._last.get(key)
        if last is not None and t - last < self.interval:
            return False
        self._last[key] = t
        if len(self._last) > 50000:
            cutoff = t - self.interval
            self._last = {k: v for k, v in self._last.items() if v >= cutoff}
        return True

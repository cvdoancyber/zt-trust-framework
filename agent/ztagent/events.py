"""Định nghĩa sự kiện và các hàm chuẩn hóa dùng chung.

Một sự kiện sau chuẩn hóa là một dict phẳng. Các khóa chính:
    type, ts, pid, tid, ppid, uid, euid, gid, auid, sessionid, comm, pcomm,
    exe, name, cmdline, path, path2, flags, access, mode, family, daddr, dport,
    laddr, sport, remote, target_pid, signal, ptrace_req, old_euid, new_euid,
    new_uid, in_exec, taints, cgroup_id
và các khóa làm giàu do proctree thêm vào (parent_name, lineage, tags, ...).
"""
from __future__ import annotations

import functools
import ipaddress
import os

# Đồng bộ với bpf/sensors.bpf.c
EVT_EXEC, EVT_EXIT, EVT_OPEN, EVT_UNLINK, EVT_RENAME, EVT_CHMOD, EVT_CONNECT = 1, 2, 3, 4, 5, 6, 7
EVT_BIND, EVT_PRIV, EVT_MODULE, EVT_PTRACE, EVT_MEMFD, EVT_BPF, EVT_KILL = 8, 9, 10, 11, 12, 13, 14
EVT_IOURING, EVT_IOURING_OP = 15, 16

TYPE_NAMES = {
    EVT_EXEC: "exec", EVT_EXIT: "exit", EVT_OPEN: "open", EVT_UNLINK: "unlink",
    EVT_RENAME: "rename", EVT_CHMOD: "chmod", EVT_CONNECT: "connect", EVT_BIND: "bind",
    EVT_PRIV: "priv", EVT_MODULE: "module", EVT_PTRACE: "ptrace", EVT_MEMFD: "memfd",
    EVT_BPF: "bpf", EVT_KILL: "kill", EVT_IOURING: "iouring", EVT_IOURING_OP: "iouring_op",
}
ALL_TYPES = set(TYPE_NAMES.values())

ACC_READ, ACC_WRITE, ACC_TRUNC, ACC_CREAT, ACC_UNLINK, ACC_RENAME = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20
ACCESS_BITS = {
    "read": ACC_READ, "write": ACC_WRITE, "trunc": ACC_TRUNC,
    "create": ACC_CREAT, "unlink": ACC_UNLINK, "rename": ACC_RENAME,
}

O_ACCMODE, O_RDONLY, O_CREAT, O_TRUNC, O_APPEND = 0o3, 0o0, 0o100, 0o1000, 0o2000
S_ISUID, S_ISGID = 0o4000, 0o2000
AUDIT_UNSET = 0xFFFFFFFF

# Ánh xạ sang ECS (Elastic Common Schema) cho đầu ra SIEM
ECS_CATEGORY = {
    "exec": ("process", "start"), "exit": ("process", "end"),
    "open": ("file", "access"), "unlink": ("file", "deletion"),
    "rename": ("file", "change"), "chmod": ("file", "change"),
    "connect": ("network", "connection"), "bind": ("network", "start"),
    "priv": ("iam", "change"), "module": ("driver", "start"),
    "ptrace": ("process", "access"), "memfd": ("process", "info"),
    "bpf": ("process", "info"), "kill": ("process", "end"),
    "iouring": ("process", "info"), "iouring_op": ("process", "info"),
}

# Opcode io_uring (UAPI include/uapi/linux/io_uring.h, ổn định giữa các phiên bản nhân)
IORING_OPS = {
    0: "nop", 1: "readv", 2: "writev", 3: "fsync", 9: "sendmsg", 10: "recvmsg", 13: "accept",
    16: "connect", 17: "fallocate", 18: "openat", 19: "close", 21: "statx", 22: "read",
    23: "write", 26: "send", 27: "recv", 28: "openat2", 34: "shutdown", 35: "renameat",
    36: "unlinkat", 37: "mkdirat", 38: "symlinkat", 39: "linkat", 41: "fsetxattr",
    42: "setxattr", 45: "socket", 46: "uring_cmd",
}
IORING_OP_CODES = {v: k for k, v in IORING_OPS.items()}
# Mặc định ghi nhận các opcode có thể dùng để né giám sát system call
IORING_DEFAULT_WATCH = ["connect", "openat", "openat2", "renameat", "unlinkat", "symlinkat",
                        "linkat", "socket", "accept"]


def access_from_flags(flags: int) -> list:
    """Suy ra danh sách loại truy cập từ cờ open(2)."""
    acc = []
    if (flags & O_ACCMODE) == O_RDONLY and not (flags & O_CREAT):
        acc.append("read")
    else:
        acc.append("write")
    if flags & O_TRUNC:
        acc.append("trunc")
    if flags & O_CREAT:
        acc.append("create")
    if flags & O_APPEND:
        acc.append("append")
    return acc


TEST_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24",
                                                "203.0.113.0/24", "2001:db8::/32")]


@functools.lru_cache(maxsize=65536)
def classify_ip(ip: str) -> str:
    """Phân loại địa chỉ đích: loopback | private | linklocal | multicast | public | unknown.

    Các dải TEST-NET (RFC 5737/3849) không xuất hiện trên Internet thật; chúng được
    coi là "public" để dữ liệu mô phỏng và ví dụ trong tài liệu phản ánh đúng kịch bản.
    """
    if not ip:
        return "unknown"
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "unknown"
    if any(a in n for n in TEST_NETS if n.version == a.version):
        return "public"
    if getattr(a, "ipv4_mapped", None):
        a = a.ipv4_mapped
    if a.is_loopback:
        return "loopback"
    if a.is_link_local:
        return "linklocal"
    if a.is_multicast:
        return "multicast"
    if a.is_private or a.is_reserved or a.is_unspecified:
        return "private"
    return "public"


def ip_from_bytes(family: int, raw: bytes) -> str:
    try:
        if family == 2:
            return str(ipaddress.IPv4Address(bytes(raw[:4])))
        if family == 10:
            return str(ipaddress.IPv6Address(bytes(raw[:16])))
    except ValueError:
        pass
    return ""


def basename(path: str) -> str:
    if not path:
        return ""
    return os.path.basename(path.rstrip("/")) or path


_NORM_STR_KEYS = ("comm", "pcomm", "exe", "cmdline", "path", "path2", "daddr", "laddr", "op")
_NORM_DEFAULTS = dict.fromkeys(("pid", "tid", "ppid", "uid", "euid", "gid", "flags", "dport",
                                "sport", "target_pid", "signal", "ptrace_req", "mode", "taints",
                                "opcode"), 0)
_NORM_DEFAULTS.update(dict.fromkeys(_NORM_STR_KEYS, ""))
_NORM_DEFAULTS.update(auid=AUDIT_UNSET, sessionid=AUDIT_UNSET)


def normalize(raw: dict) -> dict:
    """Chuẩn hóa một bản ghi thô (từ BCC hoặc tệp replay) thành sự kiện phẳng.

    Bản ghi thô có thể chứa 'type' dạng số hoặc chuỗi; các trường thiếu được
    gán giá trị mặc định để rule engine không phải kiểm tra None.
    """
    ev = {**_NORM_DEFAULTS, **raw}
    t = ev.get("type")
    if isinstance(t, int):
        ev["type"] = TYPE_NAMES.get(t, str(t))
    for k in _NORM_STR_KEYS:
        if not ev[k]:
            ev[k] = ""
    if not ev.get("tid"):
        ev["tid"] = ev["pid"]
    typ = ev["type"]
    if typ == "exec":
        ev["exe"] = ev.get("exe") or ev.get("filename") or ""
        if not ev["cmdline"]:
            ev["cmdline"] = ev["exe"]
    if typ == "open" and "access" not in ev:
        ev["access"] = access_from_flags(int(ev.get("flags", 0)))
    elif typ in ("unlink",):
        ev.setdefault("access", ["unlink"])
    elif typ == "rename":
        ev.setdefault("access", ["rename"])
    else:
        ev.setdefault("access", [])
    if typ == "chmod":
        ev["mode"] = int(ev.get("mode") or ev.get("flags") or 0)
    if typ in ("connect", "bind"):
        ip = ev.get("daddr") if typ == "connect" else ev.get("laddr")
        ev["remote"] = classify_ip(ip) if typ == "connect" else classify_ip(ip or "0.0.0.0")
    else:
        ev.setdefault("remote", "")
    if typ == "priv":
        ev.setdefault("old_euid", ev.get("euid", 0))
        ev.setdefault("new_euid", 0)
        ev.setdefault("new_uid", 0)
        ev["in_exec"] = bool(ev.get("in_exec", False))
    if typ == "iouring_op":
        if not ev["op"]:
            ev["op"] = IORING_OPS.get(int(ev.get("opcode", 0)), str(ev.get("opcode", 0)))
        ev.setdefault("op_class", "file" if ev["op"] in ("openat", "openat2", "renameat",
                                                         "unlinkat", "symlinkat", "linkat")
                      else "net" if ev["op"] in ("connect", "socket", "accept") else "other")
    return ev

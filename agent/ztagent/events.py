"""Định nghĩa sự kiện và các hàm chuẩn hóa dùng chung.

Một sự kiện sau chuẩn hóa là một dict phẳng. Các khóa chính:
    type, ts, pid, tid, ppid, uid, euid, gid, auid, sessionid, comm, pcomm,
    exe, name, cmdline, path, path2, flags, access, mode, family, daddr, dport,
    laddr, sport, remote, target_pid, signal, ptrace_req, old_euid, new_euid,
    new_uid, in_exec, taints, cgroup_id
và các khóa làm giàu do proctree thêm vào (parent_name, lineage, tags, ...).
"""
from __future__ import annotations

import ipaddress
import os

# Đồng bộ với bpf/sensors.bpf.c
EVT_EXEC, EVT_EXIT, EVT_OPEN, EVT_UNLINK, EVT_RENAME, EVT_CHMOD, EVT_CONNECT = 1, 2, 3, 4, 5, 6, 7
EVT_BIND, EVT_PRIV, EVT_MODULE, EVT_PTRACE, EVT_MEMFD, EVT_BPF, EVT_KILL = 8, 9, 10, 11, 12, 13, 14
EVT_IOURING = 15

TYPE_NAMES = {
    EVT_EXEC: "exec", EVT_EXIT: "exit", EVT_OPEN: "open", EVT_UNLINK: "unlink",
    EVT_RENAME: "rename", EVT_CHMOD: "chmod", EVT_CONNECT: "connect", EVT_BIND: "bind",
    EVT_PRIV: "priv", EVT_MODULE: "module", EVT_PTRACE: "ptrace", EVT_MEMFD: "memfd",
    EVT_BPF: "bpf", EVT_KILL: "kill", EVT_IOURING: "iouring",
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
    "iouring": ("process", "info"),
}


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


def normalize(raw: dict) -> dict:
    """Chuẩn hóa một bản ghi thô (từ BCC hoặc tệp replay) thành sự kiện phẳng.

    Bản ghi thô có thể chứa 'type' dạng số hoặc chuỗi; các trường thiếu được
    gán giá trị mặc định để rule engine không phải kiểm tra None.
    """
    ev = dict(raw)
    t = ev.get("type")
    if isinstance(t, int):
        ev["type"] = TYPE_NAMES.get(t, str(t))
    for k in ("pid", "tid", "ppid", "uid", "euid", "gid", "flags", "dport", "sport",
              "target_pid", "signal", "ptrace_req", "mode", "taints"):
        ev.setdefault(k, 0)
    ev.setdefault("auid", AUDIT_UNSET)
    ev.setdefault("sessionid", AUDIT_UNSET)
    for k in ("comm", "pcomm", "exe", "cmdline", "path", "path2", "daddr", "laddr"):
        ev[k] = ev.get(k) or ""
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
    return ev

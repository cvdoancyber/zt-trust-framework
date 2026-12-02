"""Kiểm thử phần giải mã bản ghi ring buffer và sinh watch_paths (không cần BCC/root)."""
import ctypes as ct

from ztagent import events as E
from ztagent.sensor_bcc import BccSensor, EventT, ExitT, build_watch_entries


def _sensor():
    s = BccSensor.__new__(BccSensor)        # bỏ qua __init__ (không import bcc)
    s.mono_offset = 0
    return s


def _buf(obj):
    raw = ct.create_string_buffer(bytes(obj), ct.sizeof(obj))
    return ct.cast(raw, ct.c_void_p), raw


def test_struct_layout_matches_c():
    assert ct.sizeof(EventT) == 640
    assert EventT.fname.offset == 128 and EventT.args.offset == 384
    assert EventT.ts_ns.offset == 8 and EventT.addr.offset == 80
    assert ct.sizeof(ExitT) == 24


def test_decode_exec_and_connect():
    e = EventT()
    e.type, e.pid, e.ppid, e.uid, e.euid, e.ts_ns = E.EVT_EXEC, 4321, 1000, 33, 33, 5_000_000_000
    e.comm = b"sh"
    e.pcomm = b"php-fpm8.1"
    fname = b"/usr/bin/dash\0"
    ct.memmove(ct.addressof(e) + EventT.fname.offset, fname, len(fname))
    args = b"sh\0-c\0id\0"
    ct.memmove(ct.addressof(e) + EventT.args.offset, args, len(args))
    e.args_len = len(args)
    p, keep = _buf(e)
    ev = _sensor().decode(p, ct.sizeof(e))
    assert ev["type"] == "exec" and ev["exe"] == "/usr/bin/dash"
    assert ev["cmdline"] == "sh -c id" and ev["ts"] == 5.0 and ev["pcomm"] == "php-fpm8.1"

    c = EventT()
    c.type, c.pid, c.family, c.dport, c.sport = E.EVT_CONNECT, 77, 2, 4444, 50000
    for i, b in enumerate([203, 0, 113, 9]):
        c.addr[i] = b
    p, keep = _buf(c)
    ev = _sensor().decode(p, ct.sizeof(c))
    assert ev["daddr"] == "203.0.113.9" and ev["dport"] == 4444
    assert E.normalize(ev)["remote"] == "public"


def test_decode_priv_rename_exit():
    e = EventT()
    e.type, e.pid, e.flags, e.target, e.extra, e.aux = E.EVT_PRIV, 9, 1000, 0, 0, 0
    p, keep = _buf(e)
    ev = _sensor().decode(p, ct.sizeof(e))
    assert ev["old_euid"] == 1000 and ev["new_euid"] == 0 and ev["in_exec"] is False

    r = EventT()
    r.type = E.EVT_RENAME
    for off, s in ((EventT.fname.offset, b"/etc/passwd\0"), (EventT.args.offset, b"/etc/sedX1\0")):
        ct.memmove(ct.addressof(r) + off, s, len(s))
    p, keep = _buf(r)
    ev = _sensor().decode(p, ct.sizeof(r))
    assert ev["path"] == "/etc/passwd" and ev["path2"] == "/etc/sedX1"

    x = ExitT()
    x.type, x.pid, x.ts_ns = E.EVT_EXIT, 55, 1_000_000_000
    p, keep = _buf(x)
    ev = _sensor().decode(p, ct.sizeof(x))
    assert ev == {"type": "exit", "pid": 55, "tid": 0, "exit_code": 0, "ts": 1.0}


def test_watch_entries_union_and_exact(cfg):
    cfg["sensor"]["watch_user_homes"] = False
    cfg["sensor"]["watch_paths"] = [
        {"path": "/etc/", "on": ["unlink"]},
        {"path": "/etc/shadow", "on": ["read"]},
        {"path": "/etc/passwd", "on": ["write"], "exact": True},
    ]
    ent = build_watch_entries(cfg)
    assert ent[b"/etc/shadow"] == E.ACC_READ | E.ACC_UNLINK      # hợp với tiền tố ngắn hơn
    assert ent[b"/etc/passwd\0"] == E.ACC_WRITE | E.ACC_UNLINK
    assert ent[b"/etc/"] == E.ACC_UNLINK

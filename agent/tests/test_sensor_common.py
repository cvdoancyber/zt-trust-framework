"""Giải mã bản ghi, watch_names, phân giải đường dẫn tương đối, mặt nạ io_uring, hàng đợi."""
import os
import struct

from ztagent import events as E
from ztagent import sensor_common as S


def _record(**kw):
    b = bytearray(640)
    hdr = [kw.get(k, 0) for k in ("type", "pid", "ts", "cg", "tid", "ppid", "uid", "euid", "gid",
                                  "auid", "ses", "flags", "aux", "aux2", "target", "extra", "fam",
                                  "sport", "dport", "alen")]
    S._HDR.pack_into(b, 0, *hdr)
    b[96:96 + len(kw.get("comm", b"x"))] = kw.get("comm", b"x")
    f = kw.get("fname", b"")
    b[128:128 + len(f)] = f
    a = kw.get("args", b"")
    b[384:384 + len(a)] = a
    return bytes(b)


def test_decode_iouring_op_and_relative_open():
    ev = S.decode_record(_record(type=E.EVT_IOURING_OP, pid=7, flags=18, comm=b"curing"))
    assert ev["type"] == "iouring_op" and ev["op"] == "openat" and ev["opcode"] == 18
    n = E.normalize(ev)
    assert n["op_class"] == "file"

    ev = S.decode_record(_record(type=E.EVT_OPEN, pid=9, aux=0x01 | S.F_REL, target=S.AT_FDCWD,
                                 fname=b"shadow\0"))
    assert ev["rel"] is True and ev["matched"] == 1 and ev["dirfd"] == S.AT_FDCWD
    ev = S.decode_record(_record(type=E.EVT_OPEN, pid=9, aux=0x02 | S.F_LSM, fname=b"/etc/x\0"))
    assert ev["via"] == "fentry" and ev["matched"] == 2


def test_user_match_follows_lpm_semantics():
    ent = {b"/etc/": 0x10, b"/etc/shadow": 0x11, b"/etc/passwd\0": 0x02}
    assert S.user_match("/etc/shadow", ent) == 0x11
    assert S.user_match("/etc/shadow-", ent) == 0x11       # tiền tố
    assert S.user_match("/etc/passwd", ent) == 0x02        # khớp đúng
    assert S.user_match("/etc/passwdX", ent) == 0x10       # không khớp exact -> rơi về /etc/
    assert S.user_match("/var/log/x", ent) == 0


def test_watch_names_from_file_entries(cfg):
    cfg["sensor"]["watch_names"] = [{"name": "id_rsa", "on": ["read"]}]
    ent = {b"/etc/shadow": 0x11, b"/etc/cron": 0x2A, b"/etc/pam.d/": 0x3A, b"/etc/passwd\0": 0x02}
    names = S.build_watch_names(cfg, ent)
    assert names[b"shadow"] == 0x11 and names[b"passwd"] == 0x02 and names[b"id_rsa"] == 0x01
    assert b"pam.d" not in names and b"cron" in names


def test_resolve_relative_uses_proc_cwd(cfg, tmp_path):
    s = S.SensorBase.__new__(S.SensorBase)
    S.SensorBase.__init__(s, cfg)
    s._watch_keys = {str(tmp_path).encode() + b"/": 0x01}
    old = os.getcwd()
    os.chdir(tmp_path)
    try:
        ev = {"type": "open", "pid": os.getpid(), "path": "secret.txt", "rel": True,
              "dirfd": S.AT_FDCWD, "matched": 0x01}
        out = s.resolve_relative(dict(ev))
        assert out["path"] == os.path.join(str(tmp_path), "secret.txt")
        assert out["path_relative"] == "secret.txt"
        # cùng tên tệp nhưng nằm ngoài vùng giám sát -> bị loại
        os.chdir("/")
        assert s.resolve_relative(dict(ev)) is None
        assert s.rel_filtered == 1
    finally:
        os.chdir(old)


def test_iouring_mask_default(cfg):
    m = S.iouring_mask(cfg)
    for op in ("openat", "connect", "unlinkat", "renameat"):
        assert m & (1 << E.IORING_OP_CODES[op])
    assert not m & (1 << E.IORING_OP_CODES["read"])


def test_queue_bound_and_drain(cfg):
    cfg["sensor"]["queue_max"] = 3
    s = S.SensorBase.__new__(S.SensorBase)
    S.SensorBase.__init__(s, cfg)

    class Sink:
        def __init__(self):
            self.n = 0

        def handle(self, ev):
            self.n += 1
    s.agent = Sink()
    for i in range(5):
        s._on_raw(_record(type=E.EVT_CONNECT, pid=i, fam=2, dport=80))
    assert len(s.queue) == 3 and s.queue_dropped == 2
    assert s.drain() == 3 and s.agent.n == 3


def test_lpm_and_name_keys():
    k = S.SensorBase.lpm_key(b"/etc/")
    assert len(k) == 68 and struct.unpack_from("<I", k)[0] == 40
    assert S.SensorBase.name_key(b"shadow") == b"shadow" + b"\0" * 26


def test_yaml_config_masks_not_zero():
    """Hồi quy: PyYAML đọc khóa `on` thành True -> trước đây mọi mặt nạ watch_paths bằng 0."""
    import os
    from ztagent.config import load_config
    here = os.path.dirname(os.path.abspath(__file__))
    cfg = load_config(os.path.join(here, "..", "config", "ztagent.yaml"), [])
    cfg["sensor"]["watch_user_homes"] = False
    ent = S.build_watch_entries(cfg)
    assert ent[b"/etc/shadow"] & E.ACC_READ
    assert ent[b"/etc/cron"] & E.ACC_WRITE
    assert all(v for v in ent.values())
    legacy = S.build_watch_entries({"sensor": {"watch_paths": [{"path": "/x", True: ["read"]}],
                                               "watch_user_homes": False}})
    assert legacy[b"/x"] == E.ACC_READ

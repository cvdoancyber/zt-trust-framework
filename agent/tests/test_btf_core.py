"""Kiểm thử bộ đọc BTF, relocation CO-RE và bộ nạp eBPF native.

- Phần phân tích ELF/BTF/CO-RE chỉ cần clang và /sys/kernel/btf/vmlinux (không cần quyền root).
- Phần nạp vào nhân chạy khi có quyền root, bpf() và tracefs; nếu không thì bỏ qua.
"""
import os
import re
import shutil
import subprocess

import pytest

from ztagent import btf as B
from ztagent import bpfload as L

HERE = os.path.dirname(os.path.abspath(__file__))
BPF_DIR = os.path.join(HERE, "..", "ztagent", "bpf")
VMLINUX = "/sys/kernel/btf/vmlinux"

need_clang = pytest.mark.skipif(shutil.which("clang") is None, reason="không có clang")
need_btf = pytest.mark.skipif(not os.path.exists(VMLINUX), reason="nhân không có BTF")

PROG = r"""
#define ZT_NATIVE
#include "zt_native.h"
BPF_ARRAY(out, u64, 4);
TRACEPOINT_PROBE(syscalls, sys_enter_getpid)
{
    struct task_struct *t = (struct task_struct *)bpf_get_current_task();
    struct task_struct *p = 0;
    const struct cred *c = 0;
    u32 v = 0;
    bpf_probe_read_kernel(&p, sizeof(p), &t->real_parent);
    bpf_probe_read_kernel(&c, sizeof(c), &t->cred);
    bpf_probe_read_kernel(&v, sizeof(v), &c->euid.val);
    u32 k = 0;
    u64 *slot = out.lookup(&k);
    if (slot)
        *slot = v;
    return 0;
}
"""


def _compile(tmp_path, header_dir, src=PROG):
    c = tmp_path / "t.bpf.c"
    c.write_text(src)
    o = tmp_path / "t.bpf.o"
    inc = ["-I", str(header_dir)] if header_dir else ["-I", BPF_DIR]
    r = subprocess.run(["clang", "-O2", "-g", "-target", "bpf", "-D__TARGET_ARCH_x86", *inc,
                        "-Wno-unused-function", "-c", str(c), "-o", str(o)],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return str(o)


@need_btf
def test_vmlinux_btf_lookups():
    v = B.BTF.from_file(VMLINUX)
    off, _ = v.member_path_offset("task_struct", "real_parent")
    assert off > 0
    assert v.enum_value("bpf_func_id", "BPF_FUNC_ringbuf_reserve") == 131
    assert v.enum_value("bpf_func_id", "BPF_FUNC_d_path") == 147
    assert v.func_id("security_file_open") > 0


@need_clang
@need_btf
def test_core_relocation_fixes_wrong_layout(tmp_path):
    """Header cục bộ cố ý sai offset (chèn 24 byte) -> CO-RE phải sửa về offset thật của nhân."""
    hdr = open(os.path.join(BPF_DIR, "vmlinux_zt.h")).read()
    shifted = hdr.replace("struct task_struct {", "struct task_struct {\n\tchar __zt_shift[24];", 1)
    shifted = shifted.replace("struct cred {", "struct cred {\n\tchar __zt_shift[16];", 1)
    hd = tmp_path / "hdr"
    hd.mkdir()
    (hd / "vmlinux_zt.h").write_text(shifted)
    shutil.copy(os.path.join(BPF_DIR, "zt_native.h"), hd)
    obj = L.BPFObject(_compile(tmp_path, hd))
    p = next(iter(obj.programs.values()))
    relos = obj.core[p.section]
    assert len(relos) == 3
    # không có map được tạo: chỉ áp CO-RE (không cần nhân)
    for r in relos:
        obj._apply_core(p, r)
    v = obj.vm
    real = {v.member_path_offset("task_struct", "real_parent")[0],
            v.member_path_offset("task_struct", "cred")[0],
            v.member_path_offset("cred", "euid.val")[0]}
    import struct
    got = set()
    for r in relos:
        base = (r.insn_off // 8) * 8
        code = p.insns[base]
        if (code & 0x07) in (4, 7):
            got.add(struct.unpack_from("<i", p.insns, base + 4)[0])
        else:
            got.add(struct.unpack_from("<h", p.insns, base + 2)[0])
    assert got == real
    assert obj.core_stats["changed"] == 3


@need_clang
@need_btf
def test_missing_field_is_poisoned(tmp_path):
    src = PROG.replace("&t->real_parent", "&t->zt_no_such_field")
    hdr = open(os.path.join(BPF_DIR, "vmlinux_zt.h")).read()
    hdr = hdr.replace("\tstruct task_struct * real_parent;",
                      "\tstruct task_struct * real_parent;\n\tstruct task_struct * zt_no_such_field;")
    hd = tmp_path / "hdr"
    hd.mkdir()
    (hd / "vmlinux_zt.h").write_text(hdr)
    shutil.copy(os.path.join(BPF_DIR, "zt_native.h"), hd)
    obj = L.BPFObject(_compile(tmp_path, hd, src))
    p = next(iter(obj.programs.values()))
    for r in obj.core[p.section]:
        obj._apply_core(p, r)
    assert obj.core_stats["poisoned"] == 1


def _can_load_bpf():
    if os.geteuid() != 0 or not os.path.exists(VMLINUX):
        return False
    try:
        m = L.create_map("zt_probe", 2, 4, 4, 1)
        os.close(m.fd)
        return L.tracefs_root() is not None
    except Exception:
        return False


@pytest.mark.skipif(not _can_load_bpf(), reason="cần root, bpf() và tracefs")
def test_native_object_loads_core_tracepoints():
    obj_path = os.path.join(BPF_DIR, "sensors.bpf.o")
    if not os.path.exists(obj_path):
        pytest.skip("chưa có sensors.bpf.o")
    o = L.BPFObject(obj_path)
    o.create_maps()
    try:
        must = ["tp__sched_process_exec", "tp__sys_enter_openat", "tp__inet_sock_set_state",
                "tp__sys_enter_renameat2", "tp__sys_enter_unlinkat"]
        for name in must:
            p = o.programs[name]
            assert o.load_and_attach(p), p.error
    finally:
        o.close()


def test_elf_reader_rejects_non_elf(tmp_path):
    f = tmp_path / "x.o"
    f.write_bytes(b"not an elf")
    with pytest.raises(L.BPFError):
        L.BPFObject(str(f), vmlinux_btf=None)


def test_generated_header_has_core_attribute():
    hdr = open(os.path.join(BPF_DIR, "vmlinux_zt.h")).read()
    assert "preserve_access_index" in hdr
    assert re.search(r"struct task_struct \{", hdr)

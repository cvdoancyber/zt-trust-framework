#!/usr/bin/env python3
"""Sinh ztagent/bpf/vmlinux_zt.h: kiểu nhân TỐI THIỂU cho backend native (CO-RE).

Chỉ khai báo các trường mà sensors.bpf.c dùng, đúng offset của nhân sinh header,
bọc trong `preserve_access_index`. Khi nạp trên nhân khác, bộ nạp (bpfload.py)
tính lại offset theo TÊN trường từ /sys/kernel/btf/vmlinux của nhân đích, nên
tệp đối tượng biên dịch một lần chạy được trên nhiều phiên bản nhân.

Dùng:  python3 tools/gen_vmlinux_zt.py [--btf /sys/kernel/btf/vmlinux] [-o ztagent/bpf/vmlinux_zt.h]
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from ztagent import btf as B  # noqa: E402

# struct -> các trường cấp 1 cần dùng (kiểu lấy từ BTF)
NEEDED = {
    "task_struct": ["pid", "tgid", "real_parent", "mm", "exit_code", "real_cred", "cred",
                    "comm", "loginuid", "sessionid"],
    "cred": ["uid", "gid", "euid"],
    "mm_struct": ["arg_start", "arg_end"],
    "path": ["mnt", "dentry"],
    "qstr": ["name"],
    "dentry": ["d_parent", "d_name"],
    "file": ["f_mode", "f_flags", "f_path"],
    "linux_binprm": ["file", "filename"],
    "trace_event_raw_sched_process_exec": ["__data_loc_filename", "pid", "old_pid"],
    "trace_event_raw_inet_sock_set_state": ["skaddr", "oldstate", "newstate", "sport", "dport",
                                            "family", "protocol", "saddr", "daddr",
                                            "saddr_v6", "daddr_v6"],
    "trace_event_raw_io_uring_create": ["fd", "ctx", "sq_entries", "cq_entries", "flags"],
    "trace_event_raw_io_uring_submit_req": ["ctx", "req", "user_data", "opcode", "flags",
                                            "sq_thread"],
}

# Kiểu không có trong BTF của mọi nhân (ví dụ nhân không bật module): định nghĩa dự phòng
# theo bố cục mainline; CO-RE vẫn sửa offset theo tên khi nhân đích có kiểu này.
FALLBACK = {
    "trace_event_raw_module_load": """struct trace_event_raw_module_load {
\tchar __pad_ent[8];
\tunsigned int taints;
\tunsigned int __data_loc_name;
};""",
    "trace_event_raw_io_uring_submit_sqe": """struct trace_event_raw_io_uring_submit_sqe {
\tchar __pad_ent[8];
\tvoid *ctx;
\tvoid *req;
\tunsigned char opcode;
\tunsigned long long user_data;
\tunsigned int flags;
};""",
}

ORDER = ["qstr", "path", "dentry", "file", "cred", "mm_struct", "task_struct", "linux_binprm",
         "trace_event_raw_sched_process_exec", "trace_event_raw_inet_sock_set_state",
         "trace_event_raw_io_uring_create", "trace_event_raw_io_uring_submit_req"]


def member_decl(v, tid, name, known):
    """Khai báo C cho một trường (mảng, con trỏ, struct theo giá trị, số nguyên)."""
    t = v.resolve(tid)
    if t is not None and t.kind == B.ARRAY:
        elem = v.resolve(t.elem)
        esz = v.sizeof(t.elem)
        if elem is not None and elem.kind == B.INT and esz == 1:
            return f"char {name}[{t.nelems}];"
        ctype = B.c_type_name(v, t.elem, known)
        return f"{ctype} {name}[{t.nelems}];"
    raw = v.types[tid]
    # kuid_t/kgid_t: typedef của struct ẩn danh { val }
    if raw is not None and raw.kind == B.TYPEDEF and raw.name in ("kuid_t", "kgid_t"):
        return f"{raw.name} {name};"
    if t is not None and t.kind in (B.STRUCT, B.UNION) and t.name in known:
        return f"struct {t.name} {name};"
    if t is not None and t.kind in (B.STRUCT, B.UNION):
        # struct không cần chi tiết: thay bằng mảng byte cùng kích thước
        return f"char {name}[{v.sizeof(tid)}];"
    return f"{B.c_type_name(v, tid, known)} {name};"


def gen(v):
    known = set(NEEDED) | set(FALLBACK)
    out = []
    out.append("/* SINH TỰ ĐỘNG bởi tools/gen_vmlinux_zt.py - không sửa tay. */")
    out.append("/* Kiểu nhân tối thiểu cho ztagent (CO-RE): offset được bộ nạp tính lại theo BTF của nhân đích. */")
    out.append("#ifndef __VMLINUX_ZT_H__\n#define __VMLINUX_ZT_H__\n")
    out.append("typedef struct { unsigned int val; } kuid_t;")
    out.append("typedef struct { unsigned int val; } kgid_t;\n")
    out.append("#pragma clang attribute push (__attribute__((preserve_access_index)), apply_to = record)\n")
    for sname in ORDER:
        if sname in FALLBACK:
            out.append(FALLBACK[sname] + "\n")
            continue
        cands = [t for t in v.find(sname, (B.STRUCT,)) if t.kind == B.STRUCT and t.size]
        if not cands:
            print(f"[!] không có {sname} trong BTF; bỏ qua", file=sys.stderr)
            continue
        st = cands[0]
        rows = []
        for mname in NEEDED[sname]:
            r = v.find_member(st, mname)
            if r is None:
                print(f"[!] {sname}.{mname} không tồn tại; bỏ qua", file=sys.stderr)
                continue
            boff, mtid = r
            rows.append((boff // 8, mname, mtid))
        rows.sort()
        lines = [f"struct {sname} {{"]
        pos = 0
        for off, mname, mtid in rows:
            if off > pos:
                lines.append(f"\tchar __pad_{pos}[{off - pos}];")
            lines.append("\t" + member_decl(v, mtid, mname, known))
            pos = off + v.sizeof(mtid)
        lines.append("};")
        out.append("\n".join(lines) + "\n")
    for sname, text in FALLBACK.items():
        if sname not in ORDER:
            out.append(text + "\n")
    out.append("#pragma clang attribute pop\n")
    out.append("#endif /* __VMLINUX_ZT_H__ */")
    return "\n".join(out) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--btf", default="/sys/kernel/btf/vmlinux")
    ap.add_argument("-o", "--out", default=os.path.join(os.path.dirname(__file__), "..",
                                                         "ztagent", "bpf", "vmlinux_zt.h"))
    a = ap.parse_args()
    v = B.BTF.from_file(a.btf)
    text = gen(v)
    with open(a.out, "w") as fh:
        fh.write(text)
    print("đã ghi", os.path.abspath(a.out))


if __name__ == "__main__":
    main()

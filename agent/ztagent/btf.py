"""Bộ đọc BTF (BPF Type Format) tối giản, thuần Python.

Dùng cho backend eBPF native (không cần BCC/libbpf):
  * đọc /sys/kernel/btf/vmlinux để tra kiểu, hàm (btf_id cho fentry/LSM), enum;
  * đọc .BTF / .BTF.ext của tệp đối tượng do clang sinh ra;
  * tính lại offset trường cho relocation CO-RE (compile once – run everywhere);
  * sinh header kiểu "tối thiểu" (chỉ các trường cần dùng, kèm preserve_access_index).

Định dạng: Documentation/bpf/btf.rst của nhân Linux.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Tuple

BTF_MAGIC = 0xEB9F

# Mã loại (kind)
INT, PTR, ARRAY, STRUCT, UNION, ENUM, FWD, TYPEDEF, VOLATILE, CONST, RESTRICT, \
    FUNC, FUNC_PROTO, VAR, DATASEC, FLOAT, DECL_TAG, TYPE_TAG, ENUM64 = range(1, 20)

KIND_NAMES = {
    0: "void", INT: "int", PTR: "ptr", ARRAY: "array", STRUCT: "struct", UNION: "union",
    ENUM: "enum", FWD: "fwd", TYPEDEF: "typedef", VOLATILE: "volatile", CONST: "const",
    RESTRICT: "restrict", FUNC: "func", FUNC_PROTO: "func_proto", VAR: "var",
    DATASEC: "datasec", FLOAT: "float", DECL_TAG: "decl_tag", TYPE_TAG: "type_tag",
    ENUM64: "enum64",
}
MODS = (VOLATILE, CONST, RESTRICT, TYPEDEF, TYPE_TAG)

# Loại relocation CO-RE (enum bpf_core_relo_kind)
RELO_FIELD_BYTE_OFFSET = 0
RELO_FIELD_BYTE_SIZE = 1
RELO_FIELD_EXISTS = 2
RELO_FIELD_SIGNED = 3
RELO_FIELD_LSHIFT_U64 = 4
RELO_FIELD_RSHIFT_U64 = 5
RELO_TYPE_ID_LOCAL = 6
RELO_TYPE_ID_TARGET = 7
RELO_TYPE_EXISTS = 8
RELO_TYPE_SIZE = 9
RELO_ENUMVAL_EXISTS = 10
RELO_ENUMVAL_VALUE = 11


class BTFError(Exception):
    pass


@dataclass
class Member:
    name: str
    type: int
    bit_offset: int
    bitfield_size: int = 0


@dataclass
class BType:
    id: int
    kind: int
    name: str
    size: int = 0          # STRUCT/UNION/INT/ENUM/FLOAT/DATASEC
    ref: int = 0           # PTR/TYPEDEF/mods/FUNC/VAR/...: kiểu được trỏ tới
    members: List[Member] = field(default_factory=list)
    elem: int = 0          # ARRAY
    nelems: int = 0        # ARRAY
    enums: List[Tuple[str, int]] = field(default_factory=list)
    params: List[Tuple[str, int]] = field(default_factory=list)
    int_bits: int = 0
    int_signed: bool = False
    kind_flag: int = 0


class BTF:
    """Bảng kiểu BTF đã giải mã."""

    def __init__(self, data: bytes, base: Optional["BTF"] = None):
        self.base = base
        self.types: List[Optional[BType]] = [None]   # id 0 = void
        self.by_name: Dict[str, List[int]] = {}
        self._parse(data)

    # ------------------------------------------------------------------ đọc
    @classmethod
    def from_file(cls, path: str) -> "BTF":
        with open(path, "rb") as fh:
            return cls(fh.read())

    def _parse(self, data: bytes) -> None:
        if len(data) < 24:
            raise BTFError("BTF quá ngắn")
        magic, ver, flags, hdr_len = struct.unpack_from("<HBBI", data, 0)
        if magic != BTF_MAGIC:
            raise BTFError("sai magic BTF (chỉ hỗ trợ little-endian)")
        type_off, type_len, str_off, str_len = struct.unpack_from("<IIII", data, 8)
        tstart = hdr_len + type_off
        sstart = hdr_len + str_off
        self.strings = data[sstart:sstart + str_len]
        pos, end = tstart, tstart + type_len
        tid = 1
        while pos < end:
            name_off, info, size_or_type = struct.unpack_from("<III", data, pos)
            pos += 12
            kind = (info >> 24) & 0x1F
            vlen = info & 0xFFFF
            kflag = info >> 31
            name = self.str_at(name_off)
            t = BType(id=tid, kind=kind, name=name, kind_flag=kflag)
            if kind == INT:
                (enc,) = struct.unpack_from("<I", data, pos)
                pos += 4
                t.size = size_or_type
                t.int_bits = enc & 0xFF
                t.int_signed = bool((enc >> 24) & 0x1)
            elif kind in (PTR, TYPEDEF, VOLATILE, CONST, RESTRICT, FUNC, FWD, TYPE_TAG):
                t.ref = size_or_type
            elif kind == ARRAY:
                t.elem, _idx, t.nelems = struct.unpack_from("<III", data, pos)
                pos += 12
            elif kind in (STRUCT, UNION):
                t.size = size_or_type
                for _ in range(vlen):
                    mn, mt, moff = struct.unpack_from("<III", data, pos)
                    pos += 12
                    if kflag:
                        t.members.append(Member(self.str_at(mn), mt, moff & 0xFFFFFF, moff >> 24))
                    else:
                        t.members.append(Member(self.str_at(mn), mt, moff))
            elif kind == ENUM:
                t.size = size_or_type
                for _ in range(vlen):
                    en, ev = struct.unpack_from("<Ii", data, pos)
                    pos += 8
                    t.enums.append((self.str_at(en), ev))
            elif kind == ENUM64:
                t.size = size_or_type
                for _ in range(vlen):
                    en, lo, hi = struct.unpack_from("<III", data, pos)
                    pos += 12
                    t.enums.append((self.str_at(en), (hi << 32) | lo))
            elif kind == FUNC_PROTO:
                t.ref = size_or_type
                for _ in range(vlen):
                    pn, pt = struct.unpack_from("<II", data, pos)
                    pos += 8
                    t.params.append((self.str_at(pn), pt))
            elif kind == VAR:
                t.ref = size_or_type
                pos += 4
            elif kind == DATASEC:
                t.size = size_or_type
                pos += 12 * vlen
            elif kind == FLOAT:
                t.size = size_or_type
            elif kind == DECL_TAG:
                t.ref = size_or_type
                pos += 4
            else:
                raise BTFError(f"kind BTF chưa hỗ trợ: {kind}")
            self.types.append(t)
            if name:
                self.by_name.setdefault(name, []).append(tid)
            tid += 1

    def str_at(self, off: int) -> str:
        end = self.strings.find(b"\0", off)
        return self.strings[off:end].decode("utf-8", "replace")

    # ------------------------------------------------------------------ tra cứu
    def __getitem__(self, tid: int) -> Optional[BType]:
        return self.types[tid]

    def find(self, name: str, kinds: Iterable[int] = ()) -> List[BType]:
        out = []
        for tid in self.by_name.get(name, []):
            t = self.types[tid]
            if not kinds or t.kind in kinds:
                out.append(t)
        return out

    def find_one(self, name: str, kinds: Iterable[int] = ()) -> BType:
        c = self.find(name, kinds)
        # ưu tiên định nghĩa đầy đủ (không phải FWD), struct có kích thước
        c = [t for t in c if t.kind != FWD] or c
        if not c:
            raise BTFError(f"không có kiểu '{name}' trong BTF")
        return c[0]

    def func_id(self, name: str) -> int:
        """btf_id của một hàm nhân (dùng cho fentry/fexit/LSM)."""
        for t in self.find(name, (FUNC,)):
            return t.id
        raise BTFError(f"không có hàm '{name}' trong BTF của nhân")

    def enum_value(self, enum_name: str, const: str) -> int:
        for t in self.find(enum_name, (ENUM, ENUM64)):
            for n, v in t.enums:
                if n == const:
                    return v
        raise BTFError(f"không có hằng {enum_name}.{const}")

    def resolve(self, tid: int) -> Optional[BType]:
        """Bỏ qua typedef/const/volatile/restrict."""
        t = self.types[tid] if tid else None
        while t is not None and t.kind in MODS:
            t = self.types[t.ref] if t.ref else None
        return t

    def sizeof(self, tid: int) -> int:
        t = self.resolve(tid)
        if t is None:
            return 0
        if t.kind in (INT, STRUCT, UNION, ENUM, ENUM64, FLOAT):
            return t.size
        if t.kind == PTR:
            return 8
        if t.kind == ARRAY:
            return t.nelems * self.sizeof(t.elem)
        raise BTFError(f"không tính được sizeof cho kind {KIND_NAMES.get(t.kind)}")

    # ------------------------------------------------------------------ tìm trường
    def find_member(self, comp: BType, name: str) -> Optional[Tuple[int, int]]:
        """Tìm trường theo tên, kể cả trong struct/union ẩn danh lồng nhau.
        Trả về (bit_offset tuyệt đối trong comp, type_id) hoặc None."""
        for m in comp.members:
            if m.name == name:
                return m.bit_offset, m.type
        for m in comp.members:
            if m.name == "":
                sub = self.resolve(m.type)
                if sub is not None and sub.kind in (STRUCT, UNION):
                    r = self.find_member(sub, name)
                    if r is not None:
                        return m.bit_offset + r[0], r[1]
        return None

    def member_path_offset(self, struct_name: str, path: str) -> Tuple[int, int]:
        """Offset (byte) và type_id của 'a.b.c' trong struct (theo tên, xuyên trường ẩn danh)."""
        t = self.find_one(struct_name, (STRUCT, UNION))
        off = 0
        tid = t.id
        for part in path.split("."):
            comp = self.resolve(tid)
            if comp is None or comp.kind not in (STRUCT, UNION):
                raise BTFError(f"{struct_name}.{path}: '{part}' không thuộc struct/union")
            r = self.find_member(comp, part)
            if r is None:
                raise BTFError(f"{struct_name}: không có trường '{part}'")
            off += r[0]
            tid = r[1]
        if off % 8:
            raise BTFError(f"{struct_name}.{path} là bitfield")
        return off // 8, tid


# ---------------------------------------------------------------------- .BTF.ext
@dataclass
class CoreRelo:
    insn_off: int      # byte offset trong section chương trình
    type_id: int       # kiểu cục bộ (BTF của đối tượng)
    access: str        # chuỗi truy cập "0:1:2"
    kind: int


def parse_btf_ext_core_relos(ext: bytes, local: BTF) -> Dict[str, List[CoreRelo]]:
    """Đọc phần core_relo của .BTF.ext: {tên section: [CoreRelo...]}."""
    magic, ver, flags, hdr_len = struct.unpack_from("<HBBI", ext, 0)
    if magic != BTF_MAGIC:
        raise BTFError("sai magic .BTF.ext")
    if hdr_len < 32:
        return {}
    (core_off, core_len) = struct.unpack_from("<II", ext, 24)
    if core_len == 0:
        return {}
    pos = hdr_len + core_off
    end = pos + core_len
    (rec_size,) = struct.unpack_from("<I", ext, pos)
    pos += 4
    out: Dict[str, List[CoreRelo]] = {}
    while pos < end:
        sec_name_off, num = struct.unpack_from("<II", ext, pos)
        pos += 8
        sec = local.str_at(sec_name_off)
        lst = out.setdefault(sec, [])
        for _ in range(num):
            insn_off, type_id, acc_off, kind = struct.unpack_from("<IIII", ext, pos)
            lst.append(CoreRelo(insn_off, type_id, local.str_at(acc_off), kind))
            pos += rec_size
    return out


def _strip_flavor(name: str) -> str:
    i = name.find("___")
    return name[:i] if i > 0 else name


def core_calc(local: BTF, target: BTF, relo: CoreRelo) -> Tuple[int, int]:
    """Tính (giá_trị_cục_bộ, giá_trị_đích) cho một relocation CO-RE.

    Hỗ trợ các loại thường dùng khi đọc cấu trúc nhân: FIELD_BYTE_OFFSET,
    FIELD_BYTE_SIZE, FIELD_EXISTS, TYPE_EXISTS, TYPE_SIZE. Giá trị đích = -1
    nghĩa là trường/kiểu không tồn tại ở nhân đích.
    """
    spec = [int(x) for x in relo.access.split(":") if x != ""]
    lt = local.resolve(relo.type_id)
    if lt is None:
        raise BTFError("relocation trên kiểu void")

    if relo.kind in (RELO_TYPE_EXISTS, RELO_TYPE_SIZE):
        cands = [t for t in target.find(_strip_flavor(lt.name), (lt.kind,)) if t.kind != FWD]
        lv = 1 if relo.kind == RELO_TYPE_EXISTS else local.sizeof(lt.id)
        if not cands:
            return lv, (0 if relo.kind == RELO_TYPE_EXISTS else -1)
        return lv, (1 if relo.kind == RELO_TYPE_EXISTS else target.sizeof(cands[0].id))

    # --- phía cục bộ: duyệt theo chỉ số, ghi lại tên trường
    names: List[Tuple[str, Optional[int]]] = []     # (tên trường | "" nếu chỉ số mảng, chỉ số)
    bit_off = spec[0] * 8 * local.sizeof(lt.id)
    cur = lt
    for idx in spec[1:]:
        cur = local.resolve(cur.id)
        if cur.kind in (STRUCT, UNION):
            m = cur.members[idx]
            bit_off += m.bit_offset
            names.append((m.name, None))
            cur = local.resolve(m.type)
        elif cur.kind == ARRAY:
            esz = local.sizeof(cur.elem)
            bit_off += idx * esz * 8
            names.append(("", idx))
            cur = local.resolve(cur.elem)
        else:
            raise BTFError(f"chuỗi truy cập {relo.access} không hợp lệ")
    local_size = local.sizeof(cur.id) if cur is not None else 0
    if relo.kind == RELO_FIELD_BYTE_OFFSET:
        local_val = bit_off // 8
    elif relo.kind == RELO_FIELD_BYTE_SIZE:
        local_val = local_size
    elif relo.kind == RELO_FIELD_EXISTS:
        local_val = 1
    else:
        raise BTFError(f"loại relocation CO-RE chưa hỗ trợ: {relo.kind}")

    # --- phía đích: tìm struct cùng tên, đi theo tên trường
    root_name = _strip_flavor(lt.name)
    cands = [t for t in target.find(root_name, (lt.kind,)) if t.kind != FWD]
    results = set()
    for rt in cands:
        toff = spec[0] * 8 * target.sizeof(rt.id)
        tcur: Optional[BType] = rt
        ok = True
        for name, aidx in names:
            tcur = target.resolve(tcur.id) if tcur is not None else None
            if tcur is None:
                ok = False
                break
            if aidx is None:
                if tcur.kind not in (STRUCT, UNION):
                    ok = False
                    break
                r = target.find_member(tcur, name)
                if r is None:
                    ok = False
                    break
                toff += r[0]
                tcur = target.resolve(r[1])
            else:
                if tcur.kind != ARRAY or aidx >= max(tcur.nelems, 1):
                    ok = False
                    break
                toff += aidx * target.sizeof(tcur.elem) * 8
                tcur = target.resolve(tcur.elem)
        if not ok:
            continue
        if relo.kind == RELO_FIELD_BYTE_OFFSET:
            results.add(toff // 8)
        elif relo.kind == RELO_FIELD_BYTE_SIZE:
            results.add(target.sizeof(tcur.id) if tcur is not None else 0)
        else:
            results.add(1)
    if not results:
        return local_val, (0 if relo.kind == RELO_FIELD_EXISTS else -1)
    if len(results) > 1:
        raise BTFError(f"CO-RE mơ hồ cho {root_name} {relo.access}: {sorted(results)}")
    return local_val, results.pop()


# ---------------------------------------------------------------------- sinh header
_C_INT = {
    (1, False): "unsigned char", (1, True): "signed char",
    (2, False): "unsigned short", (2, True): "short",
    (4, False): "unsigned int", (4, True): "int",
    (8, False): "unsigned long long", (8, True): "long long",
}


def c_type_name(btf: BTF, tid: int, known_structs: Iterable[str] = ()) -> str:
    """Tên kiểu C xấp xỉ (dùng trong header tối thiểu)."""
    t = btf.types[tid] if tid else None
    if t is None:
        return "void"
    if t.kind == INT:
        if t.name == "_Bool":
            return "_Bool"
        return _C_INT.get((t.size, t.int_signed), "unsigned long long")
    if t.kind in (ENUM, ENUM64):
        return _C_INT.get((t.size, False), "unsigned int")
    if t.kind == PTR:
        inner = btf.resolve(t.ref)
        if inner is not None and inner.kind in (STRUCT, UNION) and inner.name in known_structs:
            return f"{'struct' if inner.kind == STRUCT else 'union'} {inner.name} *"
        if inner is not None and inner.kind == INT and inner.size == 1:
            return "char *"
        return "void *"
    if t.kind in MODS:
        return c_type_name(btf, t.ref, known_structs)
    if t.kind in (STRUCT, UNION):
        return f"{'struct' if t.kind == STRUCT else 'union'} {t.name}"
    return "unsigned long long"

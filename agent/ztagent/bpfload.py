"""bpfload - bộ nạp eBPF thuần Python (không cần BCC, libbpf hay kernel headers).

Chức năng:
  * đọc tệp đối tượng ELF do `clang -target bpf -g` sinh ra (sensors.bpf.o);
  * tạo map từ section "maps" (định nghĩa kiểu cũ) và vá lệnh ld_imm64 bằng fd của map;
  * áp relocation CO-RE trong .BTF.ext theo BTF của nhân đích (/sys/kernel/btf/vmlinux):
    offset trường được tính lại theo TÊN, nên một tệp .o chạy được trên nhiều nhân;
  * nạp chương trình qua verifier (tracepoint, kprobe, fentry/fexit, LSM) và gắn vào nhân;
  * đọc BPF ring buffer qua mmap + epoll.

Chỉ hỗ trợ x86_64 little-endian (cùng phạm vi với prototype).
"""
from __future__ import annotations

import ctypes
import errno
import mmap
import os
import platform
import select
import struct
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

from . import btf as B

# ---------------------------------------------------------------------- syscall
_libc = ctypes.CDLL(None, use_errno=True)
_libc.syscall.restype = ctypes.c_long
SYS_BPF = 321
SYS_PERF_EVENT_OPEN = 298

BPF_MAP_CREATE = 0
BPF_MAP_LOOKUP_ELEM = 1
BPF_MAP_UPDATE_ELEM = 2
BPF_MAP_DELETE_ELEM = 3
BPF_MAP_GET_NEXT_KEY = 4
BPF_PROG_LOAD = 5
BPF_RAW_TRACEPOINT_OPEN = 17

BPF_PSEUDO_MAP_FD = 1
POISON_HELPER = 0xBAD2310          # cùng quy ước với libbpf

PERF_TYPE_TRACEPOINT = 2
PERF_FLAG_FD_CLOEXEC = 1 << 3
PERF_EVENT_IOC_ENABLE = 0x2400
PERF_EVENT_IOC_SET_BPF = 0x40042408

PAGE = mmap.PAGESIZE
TRACEFS = ("/sys/kernel/tracing", "/sys/kernel/debug/tracing")


class BPFError(OSError):
    def __init__(self, msg: str, err: int = 0, log: str = ""):
        super().__init__(err, msg)
        self.msg = msg
        self.log = log

    def __str__(self) -> str:
        s = f"{self.msg}: {os.strerror(self.errno)}" if self.errno else self.msg
        if self.log:
            tail = self.log.strip().splitlines()[-12:]
            s += "\n  verifier: " + "\n  verifier: ".join(tail)
        return s


def _bpf(cmd: int, attr: bytearray) -> int:
    buf = (ctypes.c_char * len(attr)).from_buffer(attr)
    r = _libc.syscall(SYS_BPF, cmd, buf, len(attr))
    if r < 0:
        e = ctypes.get_errno()
        raise BPFError(f"bpf(cmd={cmd})", e)
    return r


def _attr(size: int = 160) -> bytearray:
    return bytearray(size)


# ---------------------------------------------------------------------- ELF
SHT_SYMTAB = 2
SHT_REL = 9
SHF_EXECINSTR = 0x4


@dataclass
class Section:
    idx: int
    name: str
    type: int
    flags: int
    offset: int
    size: int
    link: int
    info: int
    data: bytes = b""


@dataclass
class Symbol:
    name: str
    value: int
    size: int
    shndx: int
    info: int


class ELF:
    def __init__(self, raw: bytes):
        if raw[:4] != b"\x7fELF" or raw[4] != 2 or raw[5] != 1:
            raise BPFError("không phải ELF64 little-endian")
        (e_shoff,) = struct.unpack_from("<Q", raw, 0x28)
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", raw, 0x3A)
        hdrs = []
        for i in range(e_shnum):
            o = e_shoff + i * e_shentsize
            name, typ, flags, _addr, off, size, link, info = struct.unpack_from("<IIQQQQII", raw, o)
            hdrs.append((name, typ, flags, off, size, link, info))
        shstr = raw[hdrs[e_shstrndx][3]:hdrs[e_shstrndx][3] + hdrs[e_shstrndx][4]]

        def cstr(tab, off):
            return tab[off:tab.index(b"\0", off)].decode()

        self.sections: List[Section] = []
        for i, (name, typ, flags, off, size, link, info) in enumerate(hdrs):
            s = Section(i, cstr(shstr, name), typ, flags, off, size, link, info,
                        raw[off:off + size] if typ != 8 else b"")
            self.sections.append(s)
        self.by_name = {s.name: s for s in self.sections}
        self.symbols: List[Symbol] = []
        symtab = next((s for s in self.sections if s.type == SHT_SYMTAB), None)
        if symtab is not None:
            strtab = self.sections[symtab.link].data
            for o in range(0, len(symtab.data), 24):
                n, info, _other, shndx, value, size = struct.unpack_from("<IBBHQQ", symtab.data, o)
                self.symbols.append(Symbol(cstr(strtab, n), value, size, shndx, info))

    def relocations(self, sec: Section):
        rel = self.by_name.get(".rel" + sec.name)
        if rel is None:
            return []
        out = []
        for o in range(0, len(rel.data), 16):
            r_offset, r_info = struct.unpack_from("<QQ", rel.data, o)
            out.append((r_offset, r_info >> 32, r_info & 0xFFFFFFFF))
        return out


# ---------------------------------------------------------------------- hằng từ BTF
def _consts(vm: Optional[B.BTF]):
    def g(enum, name, default):
        if vm is None:
            return default
        try:
            return vm.enum_value(enum, name)
        except B.BTFError:
            return default
    return {
        "PT_KPROBE": g("bpf_prog_type", "BPF_PROG_TYPE_KPROBE", 2),
        "PT_TRACEPOINT": g("bpf_prog_type", "BPF_PROG_TYPE_TRACEPOINT", 5),
        "PT_TRACING": g("bpf_prog_type", "BPF_PROG_TYPE_TRACING", 26),
        "PT_LSM": g("bpf_prog_type", "BPF_PROG_TYPE_LSM", 29),
        "AT_FENTRY": g("bpf_attach_type", "BPF_TRACE_FENTRY", 24),
        "AT_FEXIT": g("bpf_attach_type", "BPF_TRACE_FEXIT", 25),
        "AT_LSM": g("bpf_attach_type", "BPF_LSM_MAC", 27),
    }


def kernel_version_code() -> int:
    rel = platform.release().split("-")[0].split(".")
    nums = [int("".join(c for c in x if c.isdigit()) or 0) for x in (rel + ["0", "0"])[:3]]
    return (nums[0] << 16) | (nums[1] << 8) | min(nums[2], 255)


def tracefs_root() -> Optional[str]:
    for p in TRACEFS:
        if os.path.isdir(os.path.join(p, "events")):
            return p
    return None


def tracepoint_id(cat: str, name: str) -> Optional[int]:
    root = tracefs_root()
    if root is None:
        return None
    try:
        with open(os.path.join(root, "events", cat, name, "id")) as fh:
            return int(fh.read().strip())
    except OSError:
        return None


def ncpus_possible() -> int:
    try:
        with open("/sys/devices/system/cpu/possible") as fh:
            spec = fh.read().strip()
        n = 0
        for part in spec.split(","):
            a, _, b = part.partition("-")
            n = max(n, int(b or a) + 1)
        return n
    except OSError:
        return os.cpu_count() or 1


# ---------------------------------------------------------------------- map
@dataclass
class Map:
    name: str
    fd: int
    type: int
    key_size: int
    value_size: int
    max_entries: int
    flags: int

    def _elem(self, cmd, key: bytes, value: Optional[bytearray] = None, flags: int = 0) -> int:
        a = _attr(32)
        kb = ctypes.create_string_buffer(key, len(key))
        struct.pack_into("<I", a, 0, self.fd)
        struct.pack_into("<Q", a, 8, ctypes.addressof(kb))
        vb = None
        if value is not None:
            vb = (ctypes.c_char * len(value)).from_buffer(value)
            struct.pack_into("<Q", a, 16, ctypes.addressof(vb))
        struct.pack_into("<Q", a, 24, flags)
        return _bpf(cmd, a)

    def update(self, key: bytes, value: bytes, flags: int = 0) -> None:
        self._elem(BPF_MAP_UPDATE_ELEM, key, bytearray(value), flags)

    def lookup(self, key: bytes) -> Optional[bytes]:
        size = self.value_size
        if self.type in (5, 6, 10):      # PERCPU_HASH, PERCPU_ARRAY, LRU_PERCPU_HASH
            size = ((self.value_size + 7) // 8) * 8 * ncpus_possible()
        out = bytearray(size)
        try:
            self._elem(BPF_MAP_LOOKUP_ELEM, key, out)
        except BPFError as e:
            if e.errno == errno.ENOENT:
                return None
            raise
        return bytes(out)

    def delete(self, key: bytes) -> bool:
        try:
            self._elem(BPF_MAP_DELETE_ELEM, key)
            return True
        except BPFError as e:
            if e.errno == errno.ENOENT:
                return False
            raise

    def percpu_values(self, key: bytes) -> List[bytes]:
        raw = self.lookup(key) or b""
        step = ((self.value_size + 7) // 8) * 8
        return [raw[i:i + self.value_size] for i in range(0, len(raw), step)]


def create_map(name: str, mtype: int, key_size: int, value_size: int, max_entries: int,
               flags: int = 0) -> Map:
    a = _attr(72)
    struct.pack_into("<IIIII", a, 0, mtype, key_size, value_size, max_entries, flags)
    nm = name.encode()[:15]
    a[28:28 + len(nm)] = nm
    try:
        fd = _bpf(BPF_MAP_CREATE, a)
    except BPFError as e:
        raise BPFError(f"tạo map '{name}' (type={mtype})", e.errno) from None
    return Map(name, fd, mtype, key_size, value_size, max_entries, flags)


# ---------------------------------------------------------------------- ring buffer
class RingBuffer:
    """Đọc BPF_MAP_TYPE_RINGBUF: trang consumer (RW) + trang producer và dữ liệu (RO, ánh xạ đôi)."""

    BUSY = 1 << 31
    DISCARD = 1 << 30
    HDR = 8

    def __init__(self, m: Map):
        self.map = m
        self.size = m.max_entries
        self.mask = self.size - 1
        self.cons = mmap.mmap(m.fd, PAGE, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE, offset=0)
        self.prod = mmap.mmap(m.fd, PAGE + 2 * self.size, mmap.MAP_SHARED, mmap.PROT_READ, offset=PAGE)
        self.ep = select.epoll()
        self.ep.register(m.fd, select.EPOLLIN)

    def _consume(self, cb: Callable[[memoryview], None], limit: int) -> int:
        n = 0
        (cpos,) = struct.unpack_from("<Q", self.cons, 0)
        while n < limit:
            (ppos,) = struct.unpack_from("<Q", self.prod, 0)
            if cpos >= ppos:
                break
            off = PAGE + (cpos & self.mask)
            (hdr,) = struct.unpack_from("<I", self.prod, off)
            if hdr & self.BUSY:
                break
            ln = hdr & ~(self.BUSY | self.DISCARD)
            if not hdr & self.DISCARD:
                cb(memoryview(self.prod)[off + self.HDR: off + self.HDR + ln])
                n += 1
            cpos += (ln + self.HDR + 7) & ~7
            struct.pack_into("<Q", self.cons, 0, cpos)
        return n

    def poll(self, cb: Callable[[memoryview], None], timeout_ms: int = 100, limit: int = 1 << 30) -> int:
        n = self._consume(cb, limit)
        if n:
            return n
        self.ep.poll(timeout_ms / 1000.0)
        return self._consume(cb, limit)

    def close(self) -> None:
        try:
            self.ep.close()
            self.cons.close()
            self.prod.close()
        except Exception:
            pass


# ---------------------------------------------------------------------- chương trình
@dataclass
class Program:
    name: str              # tên hàm
    section: str
    kind: str              # tracepoint | kprobe | fentry | fexit | lsm
    target: str            # "cat/event" hoặc tên hàm/hook
    insns: bytearray
    fd: int = -1
    links: List[int] = field(default_factory=list)
    status: str = "chưa nạp"
    error: str = ""


def _patch_imm(insns: bytearray, idx: int, value: int) -> None:
    struct.pack_into("<i", insns, idx * 8 + 4, value)


class BPFObject:
    """Một tệp đối tượng eBPF: map + chương trình, sẵn sàng nạp vào nhân."""

    def __init__(self, path: str, vmlinux_btf: Optional[str] = "/sys/kernel/btf/vmlinux",
                 map_overrides: Optional[Dict[str, Dict[str, int]]] = None):
        with open(path, "rb") as fh:
            self.elf = ELF(fh.read())
        self.path = path
        self.vm = B.BTF.from_file(vmlinux_btf) if vmlinux_btf and os.path.exists(vmlinux_btf) else None
        self.C = _consts(self.vm)
        self.map_overrides = map_overrides or {}
        self.maps: Dict[str, Map] = {}
        self._map_by_sym: Dict[int, Map] = {}
        self.programs: Dict[str, Program] = {}
        self.license = "GPL"
        lic = self.elf.by_name.get("license")
        if lic is not None:
            self.license = lic.data.split(b"\0", 1)[0].decode() or "GPL"
        self.local_btf = None
        self.core = {}
        if ".BTF" in self.elf.by_name:
            self.local_btf = B.BTF(self.elf.by_name[".BTF"].data)
            if ".BTF.ext" in self.elf.by_name:
                self.core = B.parse_btf_ext_core_relos(self.elf.by_name[".BTF.ext"].data,
                                                       self.local_btf)
        self.core_stats = {"applied": 0, "poisoned": 0, "changed": 0}
        self._collect_programs()

    # -------------------------------------------------------------- map
    def create_maps(self) -> None:
        sec = self.elf.by_name.get("maps")
        if sec is None:
            return
        for i, sym in enumerate(self.elf.symbols):
            if sym.shndx != sec.idx or not sym.name:
                continue
            mtype, ks, vs, maxe, flags = struct.unpack_from("<IIIII", sec.data, sym.value)
            name = sym.name[:-5] if sym.name.endswith("__def") else sym.name
            ov = self.map_overrides.get(name, {})
            maxe = ov.get("max_entries", maxe)
            m = create_map(name, mtype, ks, vs, maxe, flags)
            self.maps[name] = m
            self._map_by_sym[i] = m

    # -------------------------------------------------------------- chương trình
    def _collect_programs(self) -> None:
        funcs = {}
        for sym in self.elf.symbols:
            if (sym.info & 0xF) == 2 and sym.name:          # STT_FUNC
                funcs.setdefault(sym.shndx, sym.name)
        for s in self.elf.sections:
            if not (s.flags & SHF_EXECINSTR) or s.size == 0 or s.name == ".text":
                continue
            kind, _, target = s.name.partition("/")
            if kind not in ("tracepoint", "kprobe", "fentry", "fexit", "lsm"):
                continue
            name = funcs.get(s.idx, s.name.replace("/", "__"))
            self.programs[name] = Program(name, s.name, kind, target, bytearray(s.data))

    def _relocate(self, p: Program) -> None:
        sec = self.elf.by_name[p.section]
        for r_off, sym_idx, _typ in self.elf.relocations(sec):
            m = self._map_by_sym.get(sym_idx)
            if m is None:
                sym = self.elf.symbols[sym_idx]
                raise BPFError(f"{p.name}: relocation tới '{sym.name}' không hỗ trợ "
                               f"(chỉ map; hàm phải __always_inline, tránh biến toàn cục)")
            idx = r_off // 8
            code = p.insns[idx * 8]
            if code != 0x18:
                raise BPFError(f"{p.name}: relocation map không nằm trên ld_imm64")
            p.insns[idx * 8 + 1] = (p.insns[idx * 8 + 1] & 0x0F) | (BPF_PSEUDO_MAP_FD << 4)
            _patch_imm(p.insns, idx, m.fd)
        for relo in self.core.get(p.section, []):
            self._apply_core(p, relo)

    def _apply_core(self, p: Program, relo: B.CoreRelo) -> None:
        if self.vm is None or self.local_btf is None:
            raise BPFError("cần /sys/kernel/btf/vmlinux để áp relocation CO-RE")
        local_val, target_val = B.core_calc(self.local_btf, self.vm, relo)
        idx = relo.insn_off // 8
        base = idx * 8
        code = p.insns[base]
        cls = code & 0x07
        if target_val < 0:
            # trường không tồn tại ở nhân đích: "đầu độc" lệnh; verifier chỉ báo lỗi nếu đường này chạy được
            struct.pack_into("<BBhi", p.insns, base, 0x85, 0, 0, POISON_HELPER)
            self.core_stats["poisoned"] += 1
            return
        if cls in (4, 7) and not (code & 0x08):            # ALU/ALU64, toán hạng hằng
            (old,) = struct.unpack_from("<i", p.insns, base + 4)
            struct.pack_into("<i", p.insns, base + 4, target_val)
        elif cls in (1, 2, 3):                             # LDX / ST / STX: trường off
            (old,) = struct.unpack_from("<h", p.insns, base + 2)
            if not -32768 <= target_val <= 32767:
                raise BPFError(f"{p.name}: offset CO-RE {target_val} vượt 16 bit")
            struct.pack_into("<h", p.insns, base + 2, target_val)
        elif code == 0x18:                                 # ld_imm64
            (old,) = struct.unpack_from("<i", p.insns, base + 4)
            struct.pack_into("<I", p.insns, base + 4, target_val & 0xFFFFFFFF)
            struct.pack_into("<I", p.insns, base + 12, (target_val >> 32) & 0xFFFFFFFF)
        else:
            raise BPFError(f"{p.name}: không vá được lệnh 0x{code:02x} cho CO-RE")
        if old != local_val:
            raise BPFError(f"{p.name}: CO-RE lệnh #{idx} có giá trị {old}, mong đợi {local_val}")
        self.core_stats["applied"] += 1
        if target_val != local_val:
            self.core_stats["changed"] += 1

    def load(self, p: Program) -> int:
        self._relocate(p)
        C = self.C
        attach_btf_id = 0
        expected = 0
        if p.kind == "tracepoint":
            ptype = C["PT_TRACEPOINT"]
        elif p.kind == "kprobe":
            ptype = C["PT_KPROBE"]
        elif p.kind in ("fentry", "fexit"):
            ptype = C["PT_TRACING"]
            expected = C["AT_FENTRY"] if p.kind == "fentry" else C["AT_FEXIT"]
            attach_btf_id = self.vm.func_id(p.target) if self.vm else 0
        elif p.kind == "lsm":
            ptype = C["PT_LSM"]
            expected = C["AT_LSM"]
            attach_btf_id = self.vm.func_id("bpf_lsm_" + p.target) if self.vm else 0
        else:
            raise BPFError(f"loại chương trình chưa hỗ trợ: {p.kind}")

        insn_buf = (ctypes.c_char * len(p.insns)).from_buffer(p.insns)
        lic = ctypes.create_string_buffer(self.license.encode())

        def attempt(log_level: int, log_size: int):
            logbuf = ctypes.create_string_buffer(log_size) if log_size else None
            a = _attr(160)
            struct.pack_into("<IIQQ", a, 0, ptype, len(p.insns) // 8,
                             ctypes.addressof(insn_buf), ctypes.addressof(lic))
            if logbuf is not None:
                struct.pack_into("<IIQ", a, 24, log_level, log_size, ctypes.addressof(logbuf))
            struct.pack_into("<I", a, 40, kernel_version_code())
            nm = p.name.encode()[:15]
            a[48:48 + len(nm)] = nm
            struct.pack_into("<I", a, 68, expected)
            struct.pack_into("<I", a, 108, attach_btf_id)
            buf = (ctypes.c_char * len(a)).from_buffer(a)
            fd = _libc.syscall(SYS_BPF, BPF_PROG_LOAD, buf, len(a))
            err = ctypes.get_errno() if fd < 0 else 0
            log = logbuf.value.decode("utf-8", "replace") if logbuf is not None else ""
            return fd, err, log

        fd, err, _ = attempt(0, 0)
        if fd < 0:
            fd2, err2, log = attempt(1, 4 << 20)
            if fd2 < 0:
                raise BPFError(f"verifier từ chối {p.name}", err2 or err, log)
            fd = fd2
        p.fd = fd
        p.status = "đã nạp"
        return fd

    def attach(self, p: Program) -> None:
        if p.kind == "tracepoint":
            cat, _, ev = p.target.partition("/")
            tid = tracepoint_id(cat, ev)
            if tid is None:
                raise BPFError(f"không thấy tracepoint {p.target} (tracefs đã mount?)")
            attr = bytearray(112)
            struct.pack_into("<IIQQ", attr, 0, PERF_TYPE_TRACEPOINT, 112, tid, 1)
            struct.pack_into("<I", attr, 48, 1)
            ab = (ctypes.c_char * 112).from_buffer(attr)
            pfd = _libc.syscall(SYS_PERF_EVENT_OPEN, ab, -1, 0, -1, PERF_FLAG_FD_CLOEXEC)
            if pfd < 0:
                raise BPFError(f"perf_event_open({p.target})", ctypes.get_errno())
            if _libc.ioctl(pfd, PERF_EVENT_IOC_SET_BPF, p.fd) < 0:
                e = ctypes.get_errno()
                os.close(pfd)
                raise BPFError(f"PERF_EVENT_IOC_SET_BPF({p.target})", e)
            _libc.ioctl(pfd, PERF_EVENT_IOC_ENABLE, 0)
            p.links.append(pfd)
        elif p.kind == "kprobe":
            try:
                with open("/sys/bus/event_source/devices/kprobe/type") as fh:
                    ktype = int(fh.read())
            except OSError:
                raise BPFError("nhân không có PMU kprobe (CONFIG_KPROBES?)") from None
            fname = ctypes.create_string_buffer(p.target.encode())
            attr = bytearray(112)
            struct.pack_into("<IIQQ", attr, 0, ktype, 112, 0, 1)
            struct.pack_into("<I", attr, 48, 1)
            struct.pack_into("<QQ", attr, 56, ctypes.addressof(fname), 0)
            ab = (ctypes.c_char * 112).from_buffer(attr)
            pfd = _libc.syscall(SYS_PERF_EVENT_OPEN, ab, -1, 0, -1, PERF_FLAG_FD_CLOEXEC)
            if pfd < 0:
                raise BPFError(f"perf_event_open(kprobe {p.target})", ctypes.get_errno())
            if _libc.ioctl(pfd, PERF_EVENT_IOC_SET_BPF, p.fd) < 0:
                e = ctypes.get_errno()
                os.close(pfd)
                raise BPFError(f"PERF_EVENT_IOC_SET_BPF(kprobe {p.target})", e)
            _libc.ioctl(pfd, PERF_EVENT_IOC_ENABLE, 0)
            p.links.append(pfd)
        else:                                               # fentry/fexit/lsm
            a = _attr(16)
            struct.pack_into("<QI", a, 0, 0, p.fd)
            p.links.append(_bpf(BPF_RAW_TRACEPOINT_OPEN, a))
        p.status = "đã gắn"

    def load_and_attach(self, p: Program) -> bool:
        try:
            self.load(p)
            self.attach(p)
            return True
        except (BPFError, B.BTFError) as e:
            p.status = "lỗi"
            p.error = str(e)
            if p.fd >= 0:
                os.close(p.fd)
                p.fd = -1
            return False

    def release_btf(self):
        """Giải phóng BTF của nhân và của đối tượng sau khi đã nạp xong chương trình.

        BTF vmlinux (~10^5 kiểu) chiếm phần lớn bộ nhớ của tiến trình Python; nó chỉ cần
        trong lúc áp relocation CO-RE và tra attach_btf_id.
        """
        self.vm = None
        self.local_btf = None
        import gc
        gc.collect()

    def ringbuf(self, name: str) -> RingBuffer:
        return RingBuffer(self.maps[name])

    def close(self) -> None:
        for p in self.programs.values():
            for l in p.links:
                try:
                    os.close(l)
                except OSError:
                    pass
            p.links.clear()
            if p.fd >= 0:
                try:
                    os.close(p.fd)
                except OSError:
                    pass
                p.fd = -1
        for m in self.maps.values():
            try:
                os.close(m.fd)
            except OSError:
                pass
        self.maps.clear()


def feature_probe() -> Dict[str, bool]:
    """Khả năng của nhân đang chạy, dùng cho `ztagent check`."""
    caps = {
        "btf": os.path.exists("/sys/kernel/btf/vmlinux"),
        "tracefs": tracefs_root() is not None,
        "kprobe_pmu": os.path.exists("/sys/bus/event_source/devices/kprobe/type"),
        "bpf_lsm": False,
    }
    try:
        with open("/sys/kernel/security/lsm") as fh:
            caps["bpf_lsm"] = "bpf" in fh.read().split(",")
    except OSError:
        pass
    return caps

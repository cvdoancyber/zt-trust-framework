"""Bảng tiến trình: dòng dõi (lineage), nhãn ngữ cảnh, ánh xạ cgroup -> unit systemd.

Nhãn (tag) được kế thừa từ tiến trình cha khi exec, ví dụ:
    network_service : tiến trình thuộc cây của dịch vụ mạng (nginx, php-fpm, ...)
    package_manager : tiến trình thuộc cây của trình quản lý gói (apt, dpkg, ...)
    interactive     : phiên đăng nhập tương tác (sshd-session, login, ...)
    cron            : tác vụ định kỳ
    container       : tiến trình trong container
"""
from __future__ import annotations

import os
import time

from . import util
from .container import MetadataResolver, label_of, parse_cgroup_path
from .events import AUDIT_UNSET, basename

INHERITABLE = {"network_service", "package_manager", "interactive", "cron", "container"}


class ProcInfo:
    __slots__ = ("pid", "ppid", "exe", "name", "comm", "cmdline", "uid", "euid", "auid",
                 "sessionid", "start", "tags", "cgroup_id", "unit", "exited", "exit_ts",
                 "seen_exec", "container")

    def __init__(self, pid, ppid=0, exe="", comm="", cmdline="", uid=0, euid=0,
                 auid=AUDIT_UNSET, sessionid=AUDIT_UNSET, start=0.0, cgroup_id=0):
        self.pid = pid
        self.ppid = ppid
        self.exe = exe
        self.comm = comm
        self.name = basename(exe) or comm
        self.cmdline = cmdline
        self.uid = uid
        self.euid = euid
        self.auid = auid
        self.sessionid = sessionid
        self.start = start
        self.tags = set()
        self.cgroup_id = cgroup_id
        self.unit = ""
        self.exited = False
        self.exit_ts = 0.0
        self.seen_exec = False
        self.container = None       # ContainerInfo | None

    def label(self) -> str:
        return f"{self.name or self.comm}({self.pid})"


class ProcTree:
    def __init__(self, cfg: dict, live: bool = True):
        self.cfg = cfg
        self.live = live
        ctx = cfg["context"]
        self.network_services = ctx.get("network_services", [])
        self.package_managers = ctx.get("package_managers", [])
        self.interactive_roots = ctx.get("interactive_roots", [])
        self.cron_roots = ctx.get("cron_roots", [])
        self.container_runtimes = ctx.get("container_runtimes", [])
        self.session_roots = ctx.get("session_roots", [])
        self.procs: dict = {}
        self._cg_map: dict = {}
        self._cg_last_scan = 0.0
        cc = cfg.get("container", {}) or {}
        # trong DaemonSet (cgroup namespace riêng) cần gắn cgroup2 của nút, vd /host/sys/fs/cgroup
        self._cg_root = (cc.get("cgroup_root") or self._find_cgroup2_root()) if live else None
        self.container_enabled = bool(cc.get("enabled", True))
        self.meta = MetadataResolver(cc) if (live and self.container_enabled) else None

    # ------------------------------------------------------------ nhãn
    def classify(self, name: str, comm: str) -> set:
        tags = set()
        if util.glob_any(name, self.network_services) or util.glob_any(comm, self.network_services):
            tags.add("network_service")
        if util.glob_any(name, self.package_managers) or util.glob_any(comm, self.package_managers):
            tags.add("package_manager")
        if util.glob_any(name, self.container_runtimes) or util.glob_any(comm, self.container_runtimes):
            tags.add("container_runtime")
        return tags

    def _child_tags(self, parent: ProcInfo | None, name: str, comm: str) -> set:
        tags = self.classify(name, comm)
        if parent is not None:
            tags |= (parent.tags & INHERITABLE)
            pname = parent.name or parent.comm
            if util.glob_any(pname, self.interactive_roots) or util.glob_any(parent.comm, self.interactive_roots):
                tags.add("interactive")
            if util.glob_any(pname, self.cron_roots) or util.glob_any(parent.comm, self.cron_roots):
                tags.add("cron")
            if "container_runtime" in parent.tags:
                tags.add("container")
        # Dịch vụ phiên (sshd-session...) không mang nhãn network_service cho con của nó
        if "interactive" in tags:
            tags.discard("network_service")
        return tags

    # ------------------------------------------------------------ cgroup
    @staticmethod
    def _find_cgroup2_root():
        for line in util.read_text("/proc/self/mounts").splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[2] == "cgroup2":
                return parts[1]
        return None

    def _scan_cgroups(self, t: float):
        if not self._cg_root or t - self._cg_last_scan < 10:
            return
        self._cg_last_scan = t
        mapping = {}
        root = self._cg_root
        for dirpath, dirnames, _ in os.walk(root):
            try:
                ino = os.stat(dirpath).st_ino
            except OSError:
                continue
            mapping[ino] = dirpath[len(root):] or "/"
            if dirpath.count("/") - root.count("/") > 6:
                dirnames[:] = []
        self._cg_map = mapping

    def cgroup_path(self, cgroup_id: int, t: float | None = None) -> str:
        if not cgroup_id or not self.live:
            return ""
        path = self._cg_map.get(cgroup_id)
        if path is None:
            self._scan_cgroups(t or time.time())
            path = self._cg_map.get(cgroup_id, "")
        return path

    @staticmethod
    def unit_from_cgroup(path: str) -> str:
        if not path:
            return ""
        last = path.rstrip("/").rsplit("/", 1)[-1]
        return last

    # ------------------------------------------------------------ /proc
    def _from_proc(self, pid: int) -> ProcInfo | None:
        if not self.live or pid <= 0:
            return None
        st = util.proc_stat(pid)
        if st is None:
            return None
        comm, ppid, _start = st
        exe = util.read_link(f"/proc/{pid}/exe")
        if exe.endswith(" (deleted)"):
            exe = exe[:-10]
        uid, euid = util.proc_status_ids(pid)
        auid = util.proc_int(f"/proc/{pid}/loginuid", AUDIT_UNSET)
        ses = util.proc_int(f"/proc/{pid}/sessionid", AUDIT_UNSET)
        p = ProcInfo(pid, ppid, exe, comm, util.proc_cmdline(pid), uid, euid, auid, ses,
                     time.time())
        cg = util.read_text(f"/proc/{pid}/cgroup", 2048)
        for line in cg.splitlines():
            if line.startswith("0::"):
                cgp = line[3:].strip()
                p.unit = self.unit_from_cgroup(cgp)
                if self.container_enabled:
                    p.container = parse_cgroup_path(cgp)
                if p.container is not None or \
                        any(x in line for x in ("docker", "containerd", "kubepods", "libpod")):
                    p.tags.add("container")
        return p

    def bootstrap(self):
        """Nạp toàn bộ tiến trình đang chạy khi agent khởi động (chế độ live)."""
        if not self.live:
            return 0
        found = {}
        for d in os.listdir("/proc"):
            if d.isdigit():
                p = self._from_proc(int(d))
                if p:
                    found[p.pid] = p
        # gán nhãn từ trên xuống: xử lý cha trước con
        order = sorted(found.values(), key=lambda x: (x.ppid != 0, x.pid))
        done = set()

        def tag(p, depth=0):
            if p.pid in done or depth > 64:
                return
            parent = found.get(p.ppid)
            if parent and parent.pid != p.pid:
                tag(parent, depth + 1)
            p.tags |= self._child_tags(parent, p.name, p.comm)
            done.add(p.pid)

        for p in order:
            tag(p)
        self.procs.update(found)
        return len(found)

    # ------------------------------------------------------------ cập nhật
    def get(self, pid: int, ev: dict | None = None, _depth: int = 0) -> ProcInfo | None:
        p = self.procs.get(pid)
        if p is not None:
            return p
        p = self._from_proc(pid)
        if p is None and ev is not None:
            # chế độ replay hoặc tiến trình đã thoát: dựng bản ghi tối thiểu từ sự kiện
            p = ProcInfo(pid, ev.get("ppid", 0), ev.get("exe", ""), ev.get("comm", ""),
                         ev.get("cmdline", ""), ev.get("uid", 0), ev.get("euid", 0),
                         ev.get("auid", AUDIT_UNSET), ev.get("sessionid", AUDIT_UNSET),
                         ev.get("ts", time.time()), ev.get("cgroup_id", 0))
            if not p.name:
                p.name = ev.get("comm", "")
        if p is not None:
            parent = None
            if p.ppid and p.ppid != pid and _depth < 32:
                parent = self.procs.get(p.ppid)
                if parent is None and self.live:
                    parent = self.get(p.ppid, None, _depth + 1)   # dựng đệ quy chuỗi cha
            p.tags |= self._child_tags(parent, p.name, p.comm)
            if p.container is None and parent is not None and self.container_enabled:
                p.container = parent.container
            self.procs[pid] = p
        return p

    def on_exec(self, ev: dict) -> ProcInfo:
        pid = ev["pid"]
        parent = self.get(ev["ppid"]) if ev.get("ppid") else None
        exe = ev.get("exe", "")
        p = ProcInfo(pid, ev.get("ppid", 0), exe, ev.get("comm", ""), ev.get("cmdline", ""),
                     ev.get("uid", 0), ev.get("euid", 0), ev.get("auid", AUDIT_UNSET),
                     ev.get("sessionid", AUDIT_UNSET), ev.get("ts", time.time()),
                     ev.get("cgroup_id", 0))
        p.seen_exec = True
        p.tags = self._child_tags(parent, p.name, p.comm)
        cgp = ev.get("cgroup_path") or self.cgroup_path(p.cgroup_id, p.start)
        unit = ev.get("unit") or self.unit_from_cgroup(cgp)
        p.unit = unit
        if self.container_enabled:
            p.container = parse_cgroup_path(cgp) if cgp else None
            if p.container is None and not cgp and parent is not None:
                p.container = parent.container          # không tra được cgroup: kế thừa từ cha
        if p.container is not None or \
                any(x in unit for x in ("docker", "containerd", "kubepods", "libpod")):
            p.tags.add("container")
        self.procs[pid] = p
        return p

    def on_exit(self, pid: int, ts: float):
        p = self.procs.get(pid)
        if p:
            p.exited = True
            p.exit_ts = ts

    def gc(self, t: float, grace: float = 60.0):
        dead = [pid for pid, p in self.procs.items() if p.exited and t - p.exit_ts > grace]
        for pid in dead:
            self.procs.pop(pid, None)
        if self.live:
            for pid, p in list(self.procs.items()):
                if not p.exited and not os.path.exists(f"/proc/{pid}"):
                    p.exited = True
                    p.exit_ts = t
        return len(dead)

    # ------------------------------------------------------------ truy vấn
    def lineage(self, pid: int, max_depth: int = 12) -> list:
        chain, seen = [], set()
        p = self.procs.get(pid)
        while p is not None and len(chain) < max_depth and p.pid not in seen:
            chain.append(p)
            seen.add(p.pid)
            if p.ppid in (0, p.pid):
                break
            p = self.procs.get(p.ppid) or (self.get(p.ppid) if self.live else None)
        return chain

    def is_session_root(self, p: ProcInfo) -> bool:
        return p.pid <= 2 or util.glob_any(p.name, self.session_roots) or \
            util.glob_any(p.comm, self.session_roots)

    def correlation_key(self, p: ProcInfo, chain: list) -> str:
        if p.sessionid not in (AUDIT_UNSET, 0, None):
            return f"sess:{p.sessionid}"
        if p.unit and p.unit not in ("init.scope", "-.slice", "system.slice", "user.slice"):
            return f"unit:{p.unit}"
        root = chain[-1] if chain else p
        for q in chain:
            if q.ppid in (0, 1):
                root = q
                break
        return f"root:{root.name}:{root.pid}"

    def enrich(self, ev: dict) -> dict:
        """Gắn thông tin tiến trình, dòng dõi và nhãn ngữ cảnh vào sự kiện."""
        if ev["type"] == "exec":
            p = self.on_exec(ev)
        else:
            p = self.get(ev["pid"], ev)
        if p is None:
            p = ProcInfo(ev["pid"], ev.get("ppid", 0), ev.get("exe", ""), ev.get("comm", ""))
        if not ev.get("exe"):
            ev["exe"] = p.exe
        if not ev.get("cmdline"):
            ev["cmdline"] = p.cmdline
        if not ev.get("ppid"):
            ev["ppid"] = p.ppid
        ev["name"] = basename(ev["exe"]) or ev.get("comm", "")
        chain = self.lineage(p.pid)
        parent = chain[1] if len(chain) > 1 else self.procs.get(p.ppid)
        ev["parent_name"] = (parent.name or parent.comm) if parent else ev.get("pcomm", "")
        ev["parent_exe"] = parent.exe if parent else ""
        ev["parent_pid"] = parent.pid if parent else ev.get("ppid", 0)
        ev["lineage"] = [q.name or q.comm for q in chain]
        ev["lineage_pids"] = [q.pid for q in chain]
        ev["lineage_keys"] = [f"{q.pid}:{int(q.start)}" for q in chain]
        ev["lineage_str"] = " > ".join(q.label() for q in reversed(chain))
        ev["tags"] = set(p.tags)
        ev["interactive"] = "interactive" in p.tags
        ev["container"] = "container" in p.tags
        ev["unit"] = p.unit
        ev["user"] = ev.get("user") or util.username(ev.get("uid", 0))
        ev["auser"] = ev.get("auser") or util.username(ev.get("auid", AUDIT_UNSET))
        ev["corr_key"] = self.correlation_key(p, chain)
        ev["proc_start"] = p.start
        c = p.container
        if c is not None and not ev.get("container_id"):
            meta = self.meta.lookup(c, ev.get("ts")) if self.meta else {}
            ev["container_id"] = c.short_id
            ev["container_full_id"] = c.id
            ev["container_runtime"] = c.runtime
            ev["container_label"] = label_of(c, meta)
            ev["cgroup_path"] = c.cgroup
            ev["pod_uid"] = c.pod_uid
            for k in ("pod", "namespace", "container_name", "image"):
                ev[k] = meta.get(k, "")
            ev["container"] = True
        elif ev.get("container_id"):
            ev.setdefault("container_label", ev["container_id"])
            ev["container"] = True
        return ev

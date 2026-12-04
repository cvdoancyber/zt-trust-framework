"""Phản ứng tự động (điểm thực thi chính sách cục bộ - PEP).

Chế độ (response.mode):
    monitor : chỉ ghi nhận, không hành động (mặc định, an toàn cho giai đoạn thử nghiệm)
    local   : agent tự hành động theo quyết định của chính nó
    siem    : agent không hành động; hành động do Wazuh Active Response kích hoạt
dry_run=true: chỉ ghi lệnh sẽ chạy vào nhật ký, không thực thi.

Hành động:
    process ISOLATE -> SIGKILL cây tiến trình gây rủi ro (không đụng tới tổ tiên là dịch vụ)
    user RESTRICT   -> chặn kết nối do tài khoản đó khởi tạo (nftables, meta skuid)
    host ISOLATE    -> cô lập mạng toàn nút, chỉ giữ kênh tới SIEM và dải IP quản trị
    container ISOLATE -> (container_action) network: chặn mạng của container — nếu container
                       có network namespace riêng thì cài bảng nft chặn mọi lưu lượng trừ lo
                       bên trong namespace đó (nsenter); nếu dùng mạng của nút (hostNetwork)
                       thì chặn theo cgroup (nft "socket cgroupv2"); freeze: đóng băng cgroup
                       (cgroup.freeze=1, giữ nguyên trạng thái cho điều tra số); both: cả hai.
"""
from __future__ import annotations

import logging
import os
import signal
import subprocess
import time

from .util import glob_any

log = logging.getLogger("ztagent.response")

NFT_TABLE = "zt"
NFT_ISOLATE = "zt_isolate"
NFT_CONTAINER = "zt_ciso"
CGROUP2_ROOT = "/sys/fs/cgroup"


class Responder:
    def __init__(self, cfg: dict, proctree=None):
        rc = cfg["response"]
        self.mode = rc.get("mode", "monitor")
        self.dry_run = bool(rc.get("dry_run", True))
        self.kill_on_isolate = bool(rc.get("kill_on_process_isolate", True))
        self.restrict_egress = bool(rc.get("restrict_user_egress", True))
        self.isolate_host = bool(rc.get("isolate_host", True))
        self.iso_timeout = float(rc.get("isolation_timeout_seconds", 3600))
        self.siem = list(rc.get("siem_addresses", []))
        self.admin = list(rc.get("admin_cidrs", []))
        self.never_kill = rc.get("never_kill", [])
        self.never_restrict = set(int(u) for u in rc.get("never_restrict_uids", [0]))
        self.proctree = proctree
        self.actions: list = []
        self.isolated_since = None
        self.restricted_uids: set = set()
        self.self_pid = os.getpid()
        self.isolate_container_on = bool(rc.get("isolate_container", True))
        self.container_action = str(rc.get("container_action", "network"))
        self.isolated_containers: dict = {}
        self.cgroup_root = rc.get("cgroup_root", CGROUP2_ROOT)

    @property
    def active(self) -> bool:
        return self.mode == "local"

    def _run(self, cmd: list, stdin: str | None = None) -> bool:
        rec = {"ts": time.time(), "cmd": " ".join(cmd), "dry_run": self.dry_run}
        self.actions.append(rec)
        if self.dry_run:
            log.warning("[dry-run] %s", rec["cmd"])
            return True
        try:
            subprocess.run(cmd, input=stdin, text=True, check=True, timeout=10,
                           capture_output=True)
            return True
        except (OSError, subprocess.SubprocessError) as exc:
            log.error("lệnh phản ứng thất bại: %s (%s)", rec["cmd"], exc)
            rec["error"] = str(exc)
            return False

    # ------------------------------------------------------------------ tiến trình
    def _descendants(self, pid: int) -> list:
        if not self.proctree:
            return [pid]
        kids = {}
        for p in self.proctree.procs.values():
            kids.setdefault(p.ppid, []).append(p.pid)
        out, stack = [], [pid]
        while stack:
            cur = stack.pop()
            out.append(cur)
            stack.extend(kids.get(cur, []))
        return out

    def kill_tree(self, pid: int, name: str) -> dict:
        if pid in (0, 1, self.self_pid) or glob_any(name, self.never_kill):
            return {"action": "kill", "pid": pid, "skipped": "protected"}
        victims = self._descendants(pid)
        for v in reversed(victims):
            if self.dry_run:
                self._run(["kill", "-9", str(v)])
            else:
                self.actions.append({"ts": time.time(), "cmd": f"kill -9 {v}", "dry_run": False})
                try:
                    os.kill(v, signal.SIGKILL)
                except OSError:
                    pass
        return {"action": "kill", "pid": pid, "victims": victims}

    # ------------------------------------------------------------------ người dùng
    def _ensure_table(self):
        script = (f"add table inet {NFT_TABLE}\n"
                  f"add set inet {NFT_TABLE} restricted_uids {{ typeof meta skuid; }}\n"
                  f"add chain inet {NFT_TABLE} output {{ type filter hook output priority 0; "
                  f"policy accept; }}\n")
        ok = self._run(["nft", "-f", "-"], script)
        if ok and not getattr(self, "_rule_added", False):
            # chặn gói theo chiều gốc (kết nối do tài khoản khởi tạo), giữ phản hồi cho kết nối vào
            self._run(["nft", "add", "rule", "inet", NFT_TABLE, "output", "oifname", "!=", "lo",
                       "meta", "skuid", "@restricted_uids", "ct", "direction", "original",
                       "counter", "drop"])
            self._rule_added = True

    def restrict_user(self, uid: int) -> dict:
        if uid in self.never_restrict or uid in self.restricted_uids:
            return {"action": "restrict_user", "uid": uid, "skipped": True}
        self._ensure_table()
        self._run(["nft", "add", "element", "inet", NFT_TABLE, "restricted_uids", f"{{ {uid} }}"])
        self.restricted_uids.add(uid)
        return {"action": "restrict_user", "uid": uid}

    def unrestrict_user(self, uid: int) -> dict:
        if uid not in self.restricted_uids:
            return {"action": "unrestrict_user", "uid": uid, "skipped": True}
        self._run(["nft", "delete", "element", "inet", NFT_TABLE, "restricted_uids",
                   f"{{ {uid} }}"])
        self.restricted_uids.discard(uid)
        return {"action": "unrestrict_user", "uid": uid}

    # ------------------------------------------------------------------ cô lập nút
    def isolation_ruleset(self) -> str:
        allow_in, allow_out = [], []
        for ip in self.siem:
            fam = "ip6" if ":" in ip else "ip"
            allow_in.append(f"        {fam} saddr {ip} accept")
            allow_out.append(f"        {fam} daddr {ip} accept")
        for cidr in self.admin:
            fam = "ip6" if ":" in cidr else "ip"
            allow_in.append(f"        {fam} saddr {cidr} tcp dport 22 accept")
            allow_out.append(f"        {fam} daddr {cidr} tcp sport 22 accept")
        return "\n".join([
            f"table inet {NFT_ISOLATE} {{",
            "    chain input {",
            "        type filter hook input priority -10; policy drop;",
            "        iifname \"lo\" accept",
            *allow_in,
            "    }",
            "    chain output {",
            "        type filter hook output priority -10; policy drop;",
            "        oifname \"lo\" accept",
            *allow_out,
            "    }",
            "}",
        ]) + "\n"

    def isolate(self) -> dict:
        if self.isolated_since is not None:
            return {"action": "isolate", "skipped": "already"}
        if not self.siem:
            log.error("từ chối cô lập: chưa cấu hình response.siem_addresses (sẽ mất kênh SIEM)")
            return {"action": "isolate", "skipped": "no_siem_address"}
        self._run(["nft", "-f", "-"], self.isolation_ruleset())
        self.isolated_since = time.time()
        return {"action": "isolate"}

    def unisolate(self) -> dict:
        if self.isolated_since is None:
            return {"action": "unisolate", "skipped": True}
        self._run(["nft", "delete", "table", "inet", NFT_ISOLATE])
        self.isolated_since = None
        return {"action": "unisolate"}

    # ------------------------------------------------------------------ container
    @staticmethod
    def _same_netns(pid: int) -> bool:
        try:
            return os.readlink(f"/proc/{pid}/ns/net") == os.readlink("/proc/1/ns/net")
        except OSError:
            return False

    def container_ruleset(self) -> str:
        """Bảng nft cài BÊN TRONG network namespace của container: chỉ giữ loopback."""
        return (f"table inet {NFT_CONTAINER} {{\n"
                f"  chain in {{ type filter hook input priority -10; policy drop; iifname \"lo\" accept; }}\n"
                f"  chain out {{ type filter hook output priority -10; policy drop; oifname \"lo\" accept; }}\n"
                f"}}\n")

    def _write_freeze(self, cgroup_path: str, value: int) -> bool:
        path = os.path.join(self.cgroup_root, cgroup_path.lstrip("/"), "cgroup.freeze")
        rec = {"ts": time.time(), "cmd": f"echo {value} > {path}", "dry_run": self.dry_run}
        self.actions.append(rec)
        if self.dry_run:
            log.warning("[dry-run] %s", rec["cmd"])
            return True
        try:
            with open(path, "w") as fh:
                fh.write(str(value))
            return True
        except OSError as e:
            log.error("không ghi được %s: %s", path, e)
            return False

    def isolate_container(self, cid: str, pid: int, cgroup_path: str) -> dict:
        if cid in self.isolated_containers:
            return {"action": "isolate_container", "container": cid, "skipped": True}
        info = {"pid": pid, "cgroup": cgroup_path, "mode": [], "ts": time.time()}
        act = self.container_action
        if act in ("network", "both") and pid > 1:
            if self._same_netns(pid) and cgroup_path:
                rel = cgroup_path.strip("/")
                level = len(rel.split("/"))
                tbl = f"zt_c_{cid[:12]}"
                self._run(["nft", "-f", "-"],
                          f"add table inet {tbl}\n"
                          f"add chain inet {tbl} out {{ type filter hook output priority -10; policy accept; }}\n"
                          f"add rule inet {tbl} out oifname != \"lo\" socket cgroupv2 level {level} "
                          f"\"{rel}\" counter drop\n")
                info["mode"].append("cgroup-socket")
                info["table"] = tbl
            else:
                self._run(["nsenter", "--target", str(pid), "--net", "nft", "-f", "-"],
                          self.container_ruleset())
                info["mode"].append("netns")
        if act in ("freeze", "both") and cgroup_path:
            if self._write_freeze(cgroup_path, 1):
                info["mode"].append("freeze")
        self.isolated_containers[cid] = info
        return {"action": "isolate_container", "container": cid, "mode": info["mode"]}

    def unisolate_container(self, cid: str) -> dict:
        info = self.isolated_containers.pop(cid, None)
        if info is None:
            return {"action": "unisolate_container", "container": cid, "skipped": True}
        if "cgroup-socket" in info["mode"]:
            self._run(["nft", "delete", "table", "inet", info["table"]])
        if "netns" in info["mode"]:
            self._run(["nsenter", "--target", str(info["pid"]), "--net", "nft", "delete", "table",
                       "inet", NFT_CONTAINER])
        if "freeze" in info["mode"]:
            self._write_freeze(info["cgroup"], 0)
        return {"action": "unisolate_container", "container": cid}

    def maintenance(self, t: float):
        if self.isolated_since is not None and t - self.isolated_since > self.iso_timeout:
            log.warning("hết thời gian cô lập (%ss), gỡ cô lập", int(self.iso_timeout))
            return self.unisolate()
        return None

    # ------------------------------------------------------------------ điều phối
    def on_change(self, ch: dict, ev: dict | None) -> list:
        """Ánh xạ thay đổi mức chính sách -> hành động (chỉ ở chế độ local)."""
        if not self.active:
            return []
        out = []
        ent, lvl = ch["entity"], ch["level"]
        if ent == "process" and lvl == "ISOLATE" and self.kill_on_isolate and ev:
            if ch["key"].split(":")[0] == str(ev.get("pid")):
                out.append(self.kill_tree(int(ev["pid"]), ev.get("name", "")))
        elif ent == "user" and lvl in ("RESTRICT", "ISOLATE") and self.restrict_egress:
            out.append(self.restrict_user(int(ch["key"])))
        elif ent == "user" and lvl in ("ALLOW", "MONITOR") and ch["previous_level"] in ("RESTRICT", "ISOLATE"):
            out.append(self.unrestrict_user(int(ch["key"])))
        elif ent == "container" and lvl == "ISOLATE" and self.isolate_container_on and ev \
                and ev.get("container_id") == ch["key"]:
            out.append(self.isolate_container(ch["key"], int(ev.get("pid", 0)),
                                              ev.get("cgroup_path", "")))
        elif ent == "container" and lvl in ("ALLOW", "MONITOR") and ch["key"] in self.isolated_containers:
            out.append(self.unisolate_container(ch["key"]))
        elif ent == "host" and lvl == "ISOLATE" and self.isolate_host:
            out.append(self.isolate())
        elif ent == "host" and lvl in ("ALLOW", "MONITOR") and self.isolated_since is not None:
            out.append(self.unisolate())
        return out

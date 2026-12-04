"""Bộ phát hiện có trạng thái (tương quan theo thời gian ở phía agent).

- DownloadExec  : công cụ tải xuống được chạy, sau đó một tệp trong thư mục ghi được bị thực thi
- DiscoveryBurst: nhiều lệnh trinh sát khác nhau trong một cửa sổ ngắn (cùng khóa tương quan)
- PortScan      : một tiến trình mở kết nối tới nhiều cặp (địa chỉ, cổng) khác nhau
- KillChain     : các chỉ báo thuộc >= N chiến thuật (tactic) MITRE khác nhau trong một cửa sổ
- PrivTracker   : (dự phòng khi nhân không có kprobe/fentry cho commit_creds) phát hiện chuyển
                  euid/uid sang 0 ở user space và sinh sự kiện "priv" tổng hợp cho rule ZT-PRV-*
"""
from __future__ import annotations

from collections import Counter, defaultdict, deque

from .rules import Indicator
from .util import RateLimiter, glob_any

DEFAULT_DOWNLOADERS = ["curl", "wget", "fetch", "aria2c", "tftp", "ftp", "scp", "sftp",
                       "lwp-download", "axel"]
DEFAULT_WRITABLE = ["/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/run/shm/"]
DEFAULT_DISCOVERY = ["id", "whoami", "uname", "hostname", "hostnamectl", "ifconfig", "ip",
                     "netstat", "ss", "ps", "w", "who", "last", "lastlog", "lsb_release",
                     "arp", "route", "lscpu", "lsmod", "getent", "groups", "users",
                     "dmidecode", "lsblk", "df", "mount", "env", "printenv", "nproc",
                     "systemd-detect-virt", "iptables", "nft"]


class DownloadExec:
    def __init__(self, cfg: dict):
        self.window = float(cfg.get("window_seconds", 120))
        self.weight = float(cfg.get("weight", 0.8))
        self.downloaders = cfg.get("downloaders") or DEFAULT_DOWNLOADERS
        self.writable = tuple(cfg.get("writable_dirs") or DEFAULT_WRITABLE)
        self.last_dl: dict = {}

    def process(self, ev: dict, found: list) -> list:
        if ev["type"] != "exec":
            return []
        key = ev.get("corr_key", "")
        t = ev["ts"]
        name = ev.get("name", "")
        cmd = ev.get("cmdline", "")
        is_dl = glob_any(name, self.downloaders) or (
            name.startswith(("python", "perl", "php", "ruby")) and ("http://" in cmd or "https://" in cmd))
        if is_dl:
            self.last_dl[key] = t
            self.last_dl[f"u:{ev.get('uid')}"] = t
            return []
        if ev.get("exe", "").startswith(self.writable):
            t0 = self.last_dl.get(key) or self.last_dl.get(f"u:{ev.get('uid')}")
            if t0 is not None and 0 <= t - t0 <= self.window:
                return [Indicator("DET-DLX", "Tải xuống rồi thực thi tệp từ thư mục ghi được",
                                  self.weight, ["T1105", "T1204.002"], "execution", False,
                                  "detector")]
        if len(self.last_dl) > 20000:
            cutoff = t - self.window
            self.last_dl = {k: v for k, v in self.last_dl.items() if v >= cutoff}
        return []


class DiscoveryBurst:
    def __init__(self, cfg: dict):
        self.window = float(cfg.get("window_seconds", 120))
        self.min_distinct = int(cfg.get("min_distinct", 4))
        self.weight = float(cfg.get("weight", 0.5))
        self.commands = set(cfg.get("commands") or DEFAULT_DISCOVERY)
        self.hist = defaultdict(deque)
        self.rl = RateLimiter(self.window)

    def _cmd_id(self, ev: dict) -> str | None:
        name = ev.get("name", "")
        if name in self.commands:
            return name
        cmd = ev.get("cmdline", "")
        if name in ("cat", "head", "less", "more", "grep") and any(
                p in cmd for p in ("/etc/passwd", "/etc/group", "/etc/os-release", "/etc/issue",
                                   "/proc/version", "/etc/hosts", "/etc/resolv.conf")):
            return f"{name}:sysfile"
        if name == "sudo" and " -l" in cmd:
            return "sudo-l"
        if name == "find" and ("-perm" in cmd and ("4000" in cmd or "u=s" in cmd)):
            return "find-suid"
        if name == "crontab" and " -l" in cmd:
            return "crontab-l"
        return None

    def process(self, ev: dict, found: list) -> list:
        if ev["type"] != "exec":
            return []
        cid = self._cmd_id(ev)
        if cid is None:
            return []
        key, t = ev.get("corr_key", ""), ev["ts"]
        dq = self.hist[key]
        dq.append((t, cid))
        while dq and t - dq[0][0] > self.window:
            dq.popleft()
        distinct = {c for _, c in dq}
        if len(distinct) >= self.min_distinct and self.rl.allow(key, t):
            return [Indicator("DET-DSC", f"Chuỗi lệnh trinh sát ({len(distinct)} lệnh khác nhau)",
                              self.weight, ["T1082", "T1033", "T1016", "T1057"], "discovery",
                              False, "detector")]
        return []


class PortScan:
    """Phát hiện quét cổng / di chuyển ngang trong cửa sổ trượt.

    Bộ đếm được cập nhật tăng dần (thêm phần tử mới, bớt phần tử hết hạn), nên
    chi phí mỗi sự kiện là O(1) khấu hao thay vì O(kích thước cửa sổ).
    """
    LATERAL_PORTS = (22, 23, 445, 3389, 5985)

    def __init__(self, cfg: dict):
        self.window = float(cfg.get("window_seconds", 10))
        self.min_distinct = int(cfg.get("min_distinct", 20))
        self.lateral_min_hosts = int(cfg.get("lateral_min_hosts", 15))
        self.weight = float(cfg.get("weight", 0.6))
        self.hist = {}      # pid -> [deque[(t, addr, port)], Counter[(addr, port)], {port: Counter[addr]}]
        self.rl = RateLimiter(60)

    def process(self, ev: dict, found: list) -> list:
        if ev["type"] != "connect":
            return []
        key, t = ev["pid"], ev["ts"]
        st = self.hist.get(key)
        if st is None:
            st = self.hist[key] = [deque(), Counter(), {}]
        dq, pairs, by_port = st
        a, p = ev.get("daddr", ""), ev.get("dport", 0)
        dq.append((t, a, p))
        pairs[(a, p)] += 1
        if p in self.LATERAL_PORTS:
            by_port.setdefault(p, Counter())[a] += 1
        while dq and t - dq[0][0] > self.window:
            _, oa, op = dq.popleft()
            k = (oa, op)
            pairs[k] -= 1
            if pairs[k] <= 0:
                del pairs[k]
            hosts = by_port.get(op)
            if hosts is not None:
                hosts[oa] -= 1
                if hosts[oa] <= 0:
                    del hosts[oa]
        out = []
        if len(pairs) >= self.min_distinct and self.rl.allow(("scan", key), t):
            out.append(Indicator("DET-SCN", f"Quét cổng/dịch vụ ({len(pairs)} đích trong "
                                 f"{int(self.window)} s)", self.weight, ["T1046"], "discovery",
                                 False, "detector"))
        for port, hosts in by_port.items():
            if len(hosts) >= self.lateral_min_hosts and self.rl.allow(("lat", key, port), t):
                out.append(Indicator("DET-LAT", f"Kết nối tới {len(hosts)} máy qua cổng {port}",
                                     self.weight, ["T1021"], "lateral-movement", False,
                                     "detector"))
        if len(self.hist) > 20000:
            self.hist = {k: v for k, v in self.hist.items()
                         if v[0] and t - v[0][-1][0] <= self.window}
        return out


class KillChain:
    def __init__(self, cfg: dict):
        self.window = float(cfg.get("window_seconds", 1800))
        self.min_tactics = int(cfg.get("min_tactics", 3))
        self.min_weight = float(cfg.get("min_weight", 0.4))
        self.weights = [float(w) for w in cfg.get("weights", [0.7, 0.85, 0.95])]
        self.state: dict = defaultdict(dict)     # corr_key -> {tactic: ts}
        self.reported: dict = defaultdict(int)   # corr_key -> số tactic đã báo

    def process(self, ev: dict, found: list) -> list:
        tactics = {i.tactic for i in found
                   if i.tactic and i.weight >= self.min_weight and i.id != "DET-KC"}
        if not tactics:
            return []
        key, t = ev.get("corr_key", ""), ev["ts"]
        st = self.state[key]
        for tac in list(st):
            if t - st[tac] > self.window:
                del st[tac]
        if not st:
            self.reported[key] = 0
        for tac in tactics:
            st[tac] = t
        n = len(st)
        if n >= self.min_tactics and n > self.reported[key]:
            self.reported[key] = n
            idx = min(n - self.min_tactics, len(self.weights) - 1)
            return [Indicator("DET-KC", f"Chuỗi tấn công qua {n} chiến thuật: "
                              + ", ".join(sorted(st)), self.weights[idx], [], "multi-stage",
                              True, "detector")]
        return []


class DetectorSet:
    def __init__(self, cfg: dict):
        d = cfg.get("detectors", {})
        self.pre = []
        if d.get("download_exec", {}).get("enabled", True):
            self.pre.append(DownloadExec(d.get("download_exec", {})))
        if d.get("discovery_burst", {}).get("enabled", True):
            self.pre.append(DiscoveryBurst(d.get("discovery_burst", {})))
        if d.get("port_scan", {}).get("enabled", True):
            self.pre.append(PortScan(d.get("port_scan", {})))
        self.chain = KillChain(d.get("kill_chain", {})) \
            if d.get("kill_chain", {}).get("enabled", True) else None

    def process(self, ev: dict, found: list) -> list:
        extra = []
        for det in self.pre:
            extra += det.process(ev, found)
        if self.chain is not None:
            extra += self.chain.process(ev, found + extra)
        return extra


class PrivTracker:
    """Theo dõi uid/euid cuối cùng của mỗi tiến trình để phát hiện leo thang đặc quyền mà không
    cần hook commit_creds trong nhân.

    - exec với euid = 0 trong khi tiến trình (hoặc tiến trình cha, nếu đây là exec đầu tiên sau
      fork) trước đó có euid != 0: leo thang lúc exec (SUID) -> in_exec = True;
    - sự kiện bất kỳ không phải exec có euid/uid = 0 trong khi trước đó != 0, không có exec xen
      giữa: leo thang lúc chạy (dấu hiệu khai thác nhân) -> in_exec = False.
    Độ trễ phát hiện bằng thời gian tới hành vi được giám sát kế tiếp của tiến trình đó.
    """

    def __init__(self, max_entries: int = 65536):
        self.state: dict = {}          # pid -> (uid, euid)
        self.max_entries = max_entries

    def forget(self, pid: int) -> None:
        self.state.pop(pid, None)

    def observe(self, ev: dict):
        typ = ev.get("type")
        if typ in ("exit", "priv"):
            return None
        pid = int(ev.get("pid", 0))
        uid, euid = int(ev.get("uid", 0)), int(ev.get("euid", ev.get("uid", 0)))
        prev = self.state.get(pid)
        if prev is None and typ == "exec":
            prev = self.state.get(int(ev.get("ppid", 0)))
        self.state[pid] = (uid, euid)
        if len(self.state) > self.max_entries:
            for k in list(self.state)[: self.max_entries // 4]:
                del self.state[k]
        if prev is None:
            return None
        puid, peuid = prev
        esc = (peuid != 0 and euid == 0) or (puid != 0 and uid == 0)
        if not esc:
            return None
        return {"type": "priv", "ts": ev.get("ts"), "pid": pid, "tid": ev.get("tid", pid),
                "ppid": ev.get("ppid", 0), "uid": uid, "euid": euid, "gid": ev.get("gid", 0),
                "auid": ev.get("auid"), "sessionid": ev.get("sessionid"),
                "cgroup_id": ev.get("cgroup_id", 0), "comm": ev.get("comm", ""),
                "pcomm": ev.get("pcomm", ""), "exe": ev.get("exe", ""),
                "old_euid": peuid, "new_euid": euid, "new_uid": uid,
                "in_exec": typ == "exec", "synthetic": True}

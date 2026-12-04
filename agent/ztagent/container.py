"""Nhận diện container/Kubernetes từ đường dẫn cgroup v2 và siêu dữ liệu trên nút.

Cảm biến eBPF gửi ``cgroup_id`` (inode của thư mục cgroup v2); proctree ánh xạ id
-> đường dẫn (quét /sys/fs/cgroup). Từ đường dẫn, module này rút ra:

* mã container (64 hex) và runtime — các dạng phổ biến:
    docker (systemd)      /system.slice/docker-<id>.scope
    docker (cgroupfs)     /docker/<id>
    containerd + k8s      /kubepods.slice/kubepods-burstable.slice/
                              kubepods-burstable-pod<uid>.slice/cri-containerd-<id>.scope
    CRI-O                 .../crio-<id>.scope       (bỏ qua crio-conmon-<id>.scope)
    k8s cgroupfs          /kubepods/besteffort/pod<uid>/<id>
    podman                /machine.slice/libpod-<id>.scope (cả rootless trong user@.service)
    nerdctl/containerd    /system.slice/nerdctl-<id>.scope, /default/<id>
    LXC                   /lxc.payload.<tên>
* UID của pod Kubernetes và lớp QoS.

``MetadataResolver`` bổ sung tên (không bắt buộc, chỉ đọc tệp cục bộ, không gọi API):
    /var/log/containers/<pod>_<namespace>_<container>-<id>.log   (kubelet tạo)
    /var/log/pods/<namespace>_<pod>_<uid>/                        (kubelet tạo)
    /var/lib/docker/containers/<id>/config.v2.json                (tên, image Docker)
"""
from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass

_HEX64 = r"[0-9a-f]{64}"
_SCOPE_RE = re.compile(r"(?:^|/)(docker|cri-containerd|crio|libpod|nerdctl)-(" + _HEX64 + r")\.scope(?=/|$)")
_PLAIN_RE = re.compile(r"(?:^|/)(" + _HEX64 + r")(?=/|$)")
_POD_RE = re.compile(r"pod([0-9a-f]{8}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{12})")
_QOS_RE = re.compile(r"kubepods[-/.](burstable|besteffort)")
_LXC_RE = re.compile(r"(?:^|/)lxc\.payload\.([^/]+)")

RUNTIME_OF_PREFIX = {"docker": "docker", "cri-containerd": "containerd", "crio": "cri-o",
                     "libpod": "podman", "nerdctl": "containerd"}


@dataclass(frozen=True)
class ContainerInfo:
    id: str                 # mã đầy đủ (64 hex) hoặc tên với LXC
    runtime: str            # docker | containerd | cri-o | podman | lxc | unknown
    pod_uid: str = ""       # UID pod Kubernetes (dạng có gạch nối)
    qos: str = ""           # guaranteed | burstable | besteffort (khi là pod)
    cgroup: str = ""        # đường dẫn cgroup (tương đối gốc cgroup2)

    @property
    def short_id(self) -> str:
        return self.id[:12]

    @property
    def kubernetes(self) -> bool:
        return bool(self.pod_uid)


def parse_cgroup_path(path: str) -> ContainerInfo | None:
    """Trả về ContainerInfo nếu đường dẫn cgroup thuộc một container, ngược lại None."""
    if not path or path == "/":
        return None
    pod = _POD_RE.search(path)
    pod_uid = pod.group(1).replace("_", "-") if pod else ""
    qos = ""
    if "kubepods" in path:
        m = _QOS_RE.search(path)
        qos = m.group(1) if m else "guaranteed"
    # mọi ứng viên (dạng .scope và dạng thư mục 64 hex); container lồng nhau -> cấp sâu nhất
    cands = [(m.end(), m.group(2), RUNTIME_OF_PREFIX[m.group(1)]) for m in _SCOPE_RE.finditer(path)]
    cands += [(m.end(), m.group(1), "") for m in _PLAIN_RE.finditer(path)]
    if cands:
        end, cid, rt = max(cands)
        if not rt:
            head = path[:end]
            if "kubepods" in head:
                rt = "unknown"                      # CRI qua cgroupfs: không lộ tên runtime
            elif "/docker/" in head or head.startswith("docker/"):
                rt = "docker"
            elif "/default/" in head or head.startswith("default/"):
                rt = "containerd"
            else:
                rt = "unknown"
        return ContainerInfo(cid, rt, pod_uid, qos, path)
    m = _LXC_RE.search(path)
    if m:
        return ContainerInfo(m.group(1), "lxc", "", "", path)
    return None


class MetadataResolver:
    """Tra cứu tên pod/namespace/container/image từ tệp cục bộ (có bộ nhớ đệm)."""

    def __init__(self, cfg: dict | None = None):
        cfg = cfg or {}
        self.containers_log_dir = cfg.get("k8s_containers_log_dir", "/var/log/containers")
        self.pods_log_dir = cfg.get("k8s_pods_log_dir", "/var/log/pods")
        self.docker_dir = cfg.get("docker_containers_dir", "/var/lib/docker/containers")
        self.refresh = float(cfg.get("metadata_refresh_seconds", 30))
        self._k8s_by_cid: dict = {}
        self._pods_by_uid: dict = {}
        self._docker: dict = {}
        self._last = -1e18

    def _scan(self, now: float):
        if now - self._last < self.refresh:
            return
        self._last = now
        by_cid = {}
        try:
            for name in os.listdir(self.containers_log_dir):
                # <pod>_<namespace>_<container>-<id>.log
                if not name.endswith(".log"):
                    continue
                stem = name[:-4]
                parts = stem.split("_")
                if len(parts) < 3 or "-" not in parts[-1]:
                    continue
                cont, cid = parts[-1].rsplit("-", 1)
                if not re.fullmatch(_HEX64, cid):
                    continue
                by_cid[cid] = {"pod": "_".join(parts[:-2]), "namespace": parts[-2],
                               "container_name": cont}
        except OSError:
            pass
        pods = {}
        try:
            for name in os.listdir(self.pods_log_dir):
                parts = name.split("_")
                if len(parts) >= 3:
                    pods[parts[-1]] = {"namespace": parts[0], "pod": "_".join(parts[1:-1])}
        except OSError:
            pass
        self._k8s_by_cid, self._pods_by_uid = by_cid, pods

    def _docker_meta(self, cid: str) -> dict:
        if cid in self._docker:
            return self._docker[cid]
        meta = {}
        try:
            with open(os.path.join(self.docker_dir, cid, "config.v2.json"), "r", encoding="utf-8") as fh:
                d = json.load(fh)
            meta = {"container_name": str(d.get("Name", "")).lstrip("/"),
                    "image": (d.get("Config") or {}).get("Image", "")}
        except (OSError, ValueError):
            pass
        if len(self._docker) > 4096:
            self._docker.clear()
        self._docker[cid] = meta
        return meta

    def lookup(self, c: ContainerInfo, now: float | None = None) -> dict:
        now = time.time() if now is None else now
        out = {}
        if c.kubernetes or c.runtime in ("containerd", "cri-o", "unknown"):
            self._scan(now)
            k = self._k8s_by_cid.get(c.id)
            if k is None and c.pod_uid:
                k = self._pods_by_uid.get(c.pod_uid)
                if k is None:                       # pod mới: quét lại ngay một lần
                    self._last = -1e18
                    self._scan(now)
                    k = self._k8s_by_cid.get(c.id) or self._pods_by_uid.get(c.pod_uid)
            if k:
                out.update(k)
        if c.runtime == "docker":
            out.update({k: v for k, v in self._docker_meta(c.id).items() if v})
        return out


def label_of(c: ContainerInfo, meta: dict) -> str:
    if meta.get("pod"):
        name = f"{meta.get('namespace', '?')}/{meta['pod']}"
        if meta.get("container_name"):
            name += f"/{meta['container_name']}"
        return name
    if meta.get("container_name"):
        return f"{meta['container_name']}({c.short_id})"
    return f"{c.runtime}:{c.short_id}"

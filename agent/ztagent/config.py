"""Nạp cấu hình YAML, trộn với giá trị mặc định và hỗ trợ ghi đè dạng a.b.c=giá_trị."""
from __future__ import annotations

import copy
import os
import socket

try:
    import yaml
except ImportError:  # pragma: no cover - python3-yaml là phụ thuộc bắt buộc
    yaml = None

DEFAULTS: dict = {
    "agent": {
        "hostname": "",
        "state_dir": "/var/lib/ztagent",
        "log_dir": "/var/log/ztagent",
        "rules_paths": ["/etc/ztagent/rules.d"],
        "tick_seconds": 10,
        "heartbeat_seconds": 60,
        "posture_seconds": 300,
    },
    "sensor": {
        "backend": "auto",              # auto | bcc | native
        "native_object": "",
        "file_open_hook": "auto",       # auto | fentry | syscall
        "relative_paths": True,
        "watch_names": [],
        "iouring_ops": ["connect", "openat", "openat2", "renameat", "unlinkat", "symlinkat",
                        "linkat", "socket", "accept"],
        "dedup": {"file_seconds": 10, "connect_seconds": 30, "iouring_seconds": 5},
        "reader_thread": True,
        "queue_max": 200000,
        "batch_size": 2000,
        "ringbuf_pages": 256,
        "poll_timeout_ms": 200,
        "watch_paths": [],
        "watch_user_homes": True,
        "home_min_uid": 1000,
        "home_files": [".ssh/", ".bashrc", ".bash_profile", ".profile", ".zshrc",
                       ".config/autostart/", ".config/systemd/user/"],
        "home_refresh_seconds": 300,
        "protected_process_names": ["wazuh-agentd", "wazuh-execd", "wazuh-logcollector",
                                    "wazuh-modulesd", "wazuh-syscheckd", "filebeat",
                                    "elastic-agent", "auditd"],
        "disable_probes": [],
    },
    "context": {
        "network_services": [], "package_managers": [], "interactive_roots": [],
        "cron_roots": [], "container_runtimes": [], "session_roots": [],
        "admin_groups": ["sudo", "wheel", "adm"],
        "admin_users": [],
        "critical_weight": 0.85,
        "multipliers": {"network_service": 1.5, "package_manager": 0.3,
                        "root_noninteractive": 1.2, "interactive_discovery": 0.8,
                        "admin_interactive": 0.5, "container": 1.0},
        "package_manager_event_types": ["open", "unlink", "rename", "chmod", "module"],
        "min": 0.1,
        "max": 2.0,
    },
    "trust": {
        "beta": 0.6,
        "half_life_seconds": {"process": 900, "user": 3600, "host": 3600, "container": 1800},
        "persistent_fraction": 0.5,
        "lineage_gamma": 0.5,
        "lineage_depth": 3,
        "weights": {"user": 1.0, "host": 1.0, "host_interactive": 0.5, "container": 0.8,
                    "host_from_container": 0.5},
        "anomaly_eta": 0.1,
        "anomaly_cap": 0.3,
        "thresholds": {"allow": 80.0, "monitor": 60.0, "restrict": 40.0},
        "hysteresis_delta": 5.0,
        "dwell_seconds": 120,
        "process_ttl_seconds": 3600,
        "max_risk_per_event": 1.0,
        "repeat_window_seconds": 600,
        "repeat_factor": 0.2,
    },
    "baseline": {
        "enabled": True,
        "learning_hours": 24,
        "file": "baseline.json",
        "save_seconds": 300,
        "emit_novelty_alerts": True,
        "novelty_alert_min": 0.8,
        "novelty_min_count": 1,
        "scorer": "binary",                  # binary | rarity
        "rarity": {"full_score_p0": 0.005, "rare_count": 2, "min_score": 0.2},
        "window": {"enabled": False, "seconds": 60, "min_events": 3, "min_train_windows": 64,
                   "max_train_windows": 20000, "trees": 100, "sample_size": 256,
                   "threshold_quantile": 0.99, "envelope_z0": 4.0, "envelope_z1": 8.0,
                   "rare_event_min": 0.5, "alert_min": 0.5,
                   "seed": 7, "file": "anomaly_model.json"},
    },
    "detectors": {
        "priv_fallback": "auto",        # auto | on | off (phát hiện chuyển euid ở user space)
        "download_exec": {"enabled": True, "window_seconds": 120, "weight": 0.8,
                          "downloaders": [], "writable_dirs": []},
        "discovery_burst": {"enabled": True, "window_seconds": 120, "min_distinct": 4,
                            "weight": 0.45, "commands": []},
        "port_scan": {"enabled": True, "window_seconds": 10, "min_distinct": 20,
                      "weight": 0.6, "lateral_min_hosts": 15},
        "kill_chain": {"enabled": True, "window_seconds": 1800, "min_tactics": 3,
                       "min_weight": 0.4, "weights": [0.7, 0.85, 0.95]},
    },
    "posture": {
        "enabled": True, "tainted_kernel": 0.95, "no_lsm": 0.95,
        "secure_boot_off": 1.0, "sensor_degraded": 0.9,
        "drop_rate_threshold": 0.01, "floor": 0.5,
    },
    "output": {
        "alerts_file": "alerts.json",
        "telemetry_file": "telemetry.json",
        "telemetry_enabled": False,
        "max_bytes": 50 * 1024 * 1024,
        "backups": 5,
        "emit_process_levels": ["RESTRICT", "ISOLATE"],
        "emit_user_levels": ["ALLOW", "MONITOR", "RESTRICT", "ISOLATE"],
        "emit_container_levels": ["MONITOR", "RESTRICT", "ISOLATE"],
        "integrity": {"enabled": False, "key_file": "/etc/ztagent/log.key",
                      "state_file": "chain.json", "persist_every": 1},
        "stdout": False,
    },
    "api": {"enabled": True, "listen": "127.0.0.1", "port": 8787,
            "token_file": "/etc/ztagent/api_token"},
    "response": {
        "mode": "monitor",              # monitor | local | siem
        "dry_run": True,
        "kill_on_process_isolate": True,
        "restrict_user_egress": True,
        "isolate_host": True,
        "isolation_timeout_seconds": 3600,
        "siem_addresses": [],
        "admin_cidrs": [],
        "never_kill": ["systemd", "init", "sshd", "sshd-session", "wazuh-*"],
        "never_restrict_uids": [0],
        "isolate_container": True,
        "container_action": "network",  # network | freeze | both
        "cgroup_root": "/sys/fs/cgroup",
    },
    "container": {
        "enabled": True,
        "k8s_containers_log_dir": "/var/log/containers",
        "k8s_pods_log_dir": "/var/log/pods",
        "docker_containers_dir": "/var/lib/docker/containers",
        "metadata_refresh_seconds": 30,
        "cgroup_root": "",              # trống = tự tìm điểm gắn cgroup2 trong /proc/self/mounts
    },
}


def deep_merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def _parse_scalar(text: str):
    if yaml is not None:
        try:
            return yaml.safe_load(text)
        except Exception:
            return text
    return text


def apply_overrides(cfg: dict, overrides) -> dict:
    """Ghi đè dạng 'trust.beta=0.7' (dùng cho thử nghiệm độ nhạy tham số)."""
    for item in overrides or []:
        if "=" not in item:
            raise ValueError(f"ghi đè không hợp lệ: {item!r} (cần dạng khóa=giá_trị)")
        key, val = item.split("=", 1)
        node = cfg
        parts = key.strip().split(".")
        for p in parts[:-1]:
            node = node.setdefault(p, {})
        node[parts[-1]] = _parse_scalar(val)
    return cfg


def load_config(path: str | None = None, overrides=None) -> dict:
    data: dict = {}
    if path:
        if yaml is None:
            raise RuntimeError("thiếu PyYAML: cài gói python3-yaml")
        with open(path, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
    cfg = deep_merge(DEFAULTS, data)
    apply_overrides(cfg, overrides)
    if not cfg["agent"].get("hostname"):
        cfg["agent"]["hostname"] = socket.gethostname()
    cfg["_config_path"] = os.path.abspath(path) if path else None
    return cfg

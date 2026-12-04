"""Đầu ra cho SIEM: bản ghi JSON một dòng (NDJSON), tương thích ECS và Wazuh.

Các loại bản ghi (trường zt.kind):
    alert      sự kiện có chỉ báo rủi ro (kèm Trust Score tức thời)
    trust      thay đổi mức chính sách của một thực thể (host/user/process)
    heartbeat  ảnh chụp định kỳ trạng thái tin cậy của nút
    agent      trạng thái agent (khởi động, dừng, cảm biến suy giảm)
Mảng được tránh trong các trường dùng cho rule Wazuh (dùng chuỗi phân tách dấu phẩy).
"""
from __future__ import annotations

import json
import os
import sys
import threading

from . import __version__
from .events import ECS_CATEGORY
from .trust import severity_of
from .util import iso_ts

SEV_NUM = {"info": 1, "low": 3, "medium": 5, "high": 8, "critical": 10}


class RotatingJsonWriter:
    def __init__(self, path: str, max_bytes: int, backups: int):
        self.path = path
        self.max_bytes = int(max_bytes)
        self.backups = int(backups)
        self.lock = threading.Lock()
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self.fh = open(path, "a", encoding="utf-8")

    def write(self, rec: dict):
        line = json.dumps(rec, ensure_ascii=False, separators=(",", ":"), default=str)
        with self.lock:
            self.fh.write(line + "\n")
            self.fh.flush()
            if self.max_bytes and self.fh.tell() >= self.max_bytes:
                self._rotate()

    def _rotate(self):
        self.fh.close()
        for i in range(self.backups - 1, 0, -1):
            src, dst = f"{self.path}.{i}", f"{self.path}.{i + 1}"
            if os.path.exists(src):
                os.replace(src, dst)
        if self.backups > 0:
            os.replace(self.path, f"{self.path}.1")
        self.fh = open(self.path, "a", encoding="utf-8")

    def close(self):
        with self.lock:
            self.fh.close()


class Output:
    def __init__(self, cfg: dict, hostname: str, log_dir: str | None = None):
        oc = cfg["output"]
        self.hostname = hostname
        self.cfg = oc
        d = log_dir or cfg["agent"]["log_dir"]
        self.alerts = RotatingJsonWriter(os.path.join(d, oc["alerts_file"]), oc["max_bytes"],
                                         oc["backups"])
        self.telemetry = None
        if oc.get("telemetry_enabled"):
            self.telemetry = RotatingJsonWriter(os.path.join(d, oc["telemetry_file"]),
                                                oc["max_bytes"], oc["backups"])
        self.stdout = bool(oc.get("stdout"))
        self.emit_proc = set(oc.get("emit_process_levels", []))
        self.emit_user = set(oc.get("emit_user_levels", []))
        self.emit_container = set(oc.get("emit_container_levels", ["MONITOR", "RESTRICT", "ISOLATE"]))
        self.chain = None
        ic = oc.get("integrity") or {}
        if ic.get("enabled"):
            from .integrity import HmacChain, load_or_create_key
            st = ic.get("state_file", "chain.json")
            sd = cfg["agent"].get("state_dir", "")
            if st and not os.path.isabs(st):
                st = os.path.join(sd, st) if sd else ""
            self.chain = HmacChain(load_or_create_key(ic.get("key_file", "/etc/ztagent/log.key")),
                                   st, ic.get("persist_every", 1))
        self.counts = {"alert": 0, "trust": 0, "heartbeat": 0, "agent": 0, "telemetry": 0}

    # ------------------------------------------------------------------ dựng bản ghi
    def _base(self, ts: float, kind: str) -> dict:
        return {"timestamp": iso_ts(ts),
                "zt": {"source": "ztagent", "version": __version__, "kind": kind},
                "host": {"hostname": self.hostname}}

    @staticmethod
    def _ecs_event(ev: dict) -> dict:
        typ = ev["type"]
        proc = {"pid": ev.get("pid"), "ppid": ev.get("ppid"), "name": ev.get("name") or ev.get("comm"),
                "executable": ev.get("exe", ""), "command_line": ev.get("cmdline", "")[:1024],
                "parent": {"pid": ev.get("parent_pid", ev.get("ppid")),
                           "name": ev.get("parent_name", ""),
                           "executable": ev.get("parent_exe", "")}}
        if ev.get("sessionid") not in (None, 0xFFFFFFFF):
            proc["session_id"] = ev.get("sessionid")
        if ev.get("unit"):
            proc["unit"] = ev.get("unit")
        user = {"id": str(ev.get("uid", "")), "name": ev.get("user", ""),
                "effective": {"id": str(ev.get("euid", ""))}}
        if ev.get("auid") not in (None, 0xFFFFFFFF):
            user["audit"] = {"id": str(ev.get("auid")), "name": ev.get("auser", "")}
        out = {"process": proc, "user": user}
        if ev.get("container_id"):
            c = {"id": ev.get("container_full_id") or ev["container_id"],
                 "runtime": ev.get("container_runtime", "")}
            if ev.get("container_name"):
                c["name"] = ev["container_name"]
            if ev.get("image"):
                c["image"] = {"name": ev["image"]}
            out["container"] = c
            if ev.get("pod") or ev.get("pod_uid"):
                out["orchestrator"] = {"type": "kubernetes", "namespace": ev.get("namespace", ""),
                                       "resource": {"type": "pod", "name": ev.get("pod", ""),
                                                    "id": ev.get("pod_uid", "")}}
        if typ in ("open", "unlink", "rename", "chmod"):
            f = {"path": ev.get("path", ""), "access": ",".join(ev.get("access", []))}
            if ev.get("path2"):
                f["source_path"] = ev["path2"]
            if typ == "chmod":
                f["mode"] = oct(int(ev.get("mode", 0)))
            out["file"] = f
        elif typ == "connect":
            out["destination"] = {"ip": ev.get("daddr", ""), "port": ev.get("dport", 0),
                                  "class": ev.get("remote", "")}
            out["source"] = {"port": ev.get("sport", 0)}
        elif typ == "bind":
            out["server"] = {"ip": ev.get("laddr", ""), "port": ev.get("sport", 0)}
        elif typ == "priv":
            out["zt_priv"] = {"old_euid": ev.get("old_euid"), "new_euid": ev.get("new_euid"),
                              "in_exec": bool(ev.get("in_exec"))}
        elif typ == "module":
            out["zt_module"] = {"name": ev.get("path", ""), "taints": ev.get("taints", 0)}
        elif typ in ("ptrace", "kill"):
            tgt = {"pid": ev.get("target_pid", 0), "name": ev.get("target_name", "")}
            if typ == "kill":
                tgt["signal"] = ev.get("signal", 0)
            else:
                tgt["request"] = ev.get("ptrace_req", 0)
            out["target"] = tgt
        elif typ == "memfd":
            out["zt_memfd"] = {"name": ev.get("path", "")}
        return out

    def alert_record(self, ev: dict, indicators: list, res: dict) -> dict:
        rec = self._base(ev["ts"], "alert")
        top = max(indicators, key=lambda i: i.weight) if indicators else None
        mitre = []
        for i in indicators:
            for m in i.mitre:
                if m not in mitre:
                    mitre.append(m)
        tactics = []
        for i in indicators:
            if i.tactic and i.tactic not in tactics:
                tactics.append(i.tactic)
        sev = severity_of(res["risk"])
        z = rec["zt"]
        z.update({
            "event_type": ev["type"],
            "rule": ({"id": top.id, "name": top.name, "mitre": ",".join(top.mitre),
                      "tactic": top.tactic, "weight": top.weight}
                     if top else {"id": "ANOMALY", "name": "Hành vi chưa từng thấy (baseline)",
                                  "mitre": "", "tactic": "", "weight": 0.0}),
            "rules": ",".join(i.id for i in indicators) or "ANOMALY",
            "mitre": ",".join(mitre),
            "tactics": ",".join(tactics),
            # mảng chuỗi (an toàn cho bộ giải mã JSON của Wazuh): id:trọng_số:tactic:mitre
            "indicators": [f"{i.id}:{i.weight:.2f}:{i.tactic}:{'/'.join(i.mitre)}"
                           for i in indicators],
            "severity": sev,
            "risk": res["risk"], "risk_indicators": res["risk_indicators"],
            "risk_anomaly": res["risk_anomaly"], "base": res["base"], "context": res["context"],
            "anomaly": res["anomaly"], "persistent": res["persistent"],
            "trust": res["trust"], "level": res["level"],
            "decision": res["level"].get("host", "ALLOW"),
            "correlation_key": ev.get("corr_key", ""),
            "lineage": ev.get("lineage_str", ""),
            "tags": ",".join(sorted(ev.get("tags", []))),
        })
        cat, typ = ECS_CATEGORY.get(ev["type"], ("process", "info"))
        rec["event"] = {"kind": "alert", "category": cat, "type": typ, "action": ev["type"],
                        "severity": SEV_NUM[sev], "risk_score": round(min(1.0, res["risk"]) * 100, 1)}
        rec.update(self._ecs_event(ev))
        return rec

    def trust_record(self, ch: dict, host_level: str) -> dict:
        rec = self._base(ch["ts"], "trust")
        # tên trường khác với bản ghi alert/heartbeat (zt.trust, zt.level là object ở đó)
        # để tránh xung đột kiểu dữ liệu trong chỉ mục OpenSearch/Elasticsearch
        rec["zt"].update({"entity": ch["entity"], "entity_id": ch["key"],
                          "entity_label": ch["label"], "entity_trust": ch["trust"],
                          "previous_level": ch["previous_level"], "new_level": ch["level"],
                          "decision": host_level, "reason": ch["reason"],
                          "risk_transient": ch["risk_transient"],
                          "risk_persistent": ch["risk_persistent"],
                          "risk_anomaly": ch.get("risk_anomaly", 0.0),
                          "direction": "degrade" if _rank(ch["level"]) > _rank(ch["previous_level"])
                          else "recover"})
        rec["event"] = {"kind": "state", "category": "configuration", "type": "change",
                        "action": "trust-level-change"}
        return rec

    def heartbeat_record(self, t: float, snap: dict, stats: dict, posture: dict) -> dict:
        rec = self._base(t, "heartbeat")
        h = snap["host"]
        rec["zt"].update({"trust": {"host": h["trust"]}, "level": {"host": h["level"]},
                          "decision": h["level"], "risk_transient": h["risk_transient"],
                          "risk_persistent": h["risk_persistent"],
                          "risk_anomaly": h["risk_anomaly"], "posture": snap["posture"],
                          "posture_details": posture, "stats": stats,
                          "top_users": ",".join(f"{u['label']}:{u['trust']}"
                                                for u in snap["users"][:5])})
        rec["event"] = {"kind": "metric", "category": "host", "type": "info",
                        "action": "trust-heartbeat"}
        return rec

    def agent_record(self, t: float, status: str, detail: dict | None = None) -> dict:
        rec = self._base(t, "agent")
        rec["zt"].update({"status": status, "detail": detail or {}})
        rec["event"] = {"kind": "state", "category": "host", "type": "info", "action": status}
        return rec

    def telemetry_record(self, ev: dict) -> dict:
        rec = self._base(ev["ts"], "telemetry")
        rec["zt"]["event_type"] = ev["type"]
        rec.update(self._ecs_event(ev))
        return rec

    # ------------------------------------------------------------------ ghi
    def should_emit_change(self, ch: dict) -> bool:
        if ch["entity"] == "host":
            return True
        if ch["entity"] == "user":
            return ch["level"] in self.emit_user
        if ch["entity"] == "container":
            return ch["level"] in self.emit_container
        return ch["level"] in self.emit_proc

    def write(self, rec: dict):
        kind = rec["zt"]["kind"]
        if kind == "telemetry":
            if self.telemetry:
                self.telemetry.write(rec)
                self.counts["telemetry"] += 1
            return
        if self.chain is not None:
            rec = self.chain.seal(rec)
        self.alerts.write(rec)
        self.counts[kind] = self.counts.get(kind, 0) + 1
        if self.stdout:
            sys.stdout.write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")
            sys.stdout.flush()

    def close(self):
        if self.chain is not None:
            self.chain.save()
        self.alerts.close()
        if self.telemetry:
            self.telemetry.close()


def _rank(level: str) -> int:
    return {"ALLOW": 0, "MONITOR": 1, "RESTRICT": 2, "ISOLATE": 3}.get(level, 0)

"""Bộ điều phối: sự kiện -> chuẩn hóa/làm giàu -> chỉ báo -> rủi ro -> Trust Score -> chính sách -> SIEM.

Luồng xử lý một sự kiện (thuật toán 2.1 trong tài liệu):
    1. normalize + enrich (dòng dõi, nhãn ngữ cảnh, khóa tương quan)
    2. M_k = rules(e_k) U detectors(e_k)
    3. a_k = baseline.novelty(e_k)
    4. r_k = min(1, c_k * noisyOR(M_k) + eta * a_k); cập nhật R và T cho mọi thực thể đích
    5. phát bản ghi alert/trust; nếu mức chính sách đổi -> phản ứng (PEP)
"""
from __future__ import annotations

import dataclasses
import logging
import os
import threading
import time

from .anomaly import WindowAnomaly
from .baseline import Baseline
from .detectors import DetectorSet, PrivTracker
from .events import normalize
from .output import Output
from .posture import Posture
from .proctree import ProcTree
from .response import Responder
from .rules import RuleEngine
from .trust import TrustEngine
from . import util

log = logging.getLogger("ztagent")


class Agent:
    def __init__(self, cfg: dict, live: bool = True, log_dir: str | None = None,
                 state_dir: str | None = None, start_ts: float | None = None):
        self.cfg = cfg
        self.live = live
        self.hostname = cfg["agent"]["hostname"]
        self.lock = threading.RLock()
        self.state_dir = state_dir if state_dir is not None else cfg["agent"]["state_dir"]
        if self.state_dir:
            os.makedirs(self.state_dir, exist_ok=True)
        self.proctree = ProcTree(cfg, live=live)
        self.rules = RuleEngine()
        self.rule_files = self.rules.load_paths(cfg["agent"]["rules_paths"])
        self.detectors = DetectorSet(cfg)
        self.baseline = Baseline(cfg, self.state_dir, start_ts)
        self.windows = WindowAnomaly(cfg, self.state_dir)
        self.window_alert_min = float((cfg["baseline"].get("window") or {}).get("alert_min", 0.5))
        self.trust = TrustEngine(cfg, self.hostname)
        self.posture = Posture(cfg, live=live)
        self.output = Output(cfg, self.hostname, log_dir)
        self.responder = Responder(cfg, self.proctree)
        self.sensor = None
        pf = cfg.get("detectors", {}).get("priv_fallback", "auto")
        pf = {True: "on", False: "off"}.get(pf, str(pf))   # YAML 1.1: on/off không trích dẫn -> bool
        self.priv_fallback_mode = pf                 # auto | on | off
        self.priv_tracker = PrivTracker() if pf != "off" else None
        self.started = start_ts or time.time()
        self.stats = {"events": 0, "alerts": 0, "trust_changes": 0, "dropped": 0,
                      "submitted": 0, "by_type": {}}
        self._last = {"tick": 0.0, "heartbeat": 0.0, "posture": -1e18, "baseline": 0.0,
                      "gc": 0.0}
        self._prev_drop = (0, 0)
        self.drop_rate = 0.0
        self.tick_s = float(cfg["agent"]["tick_seconds"])
        self.hb_s = float(cfg["agent"]["heartbeat_seconds"])
        self.posture_s = float(cfg["agent"]["posture_seconds"])
        self.bl_save_s = float(cfg["baseline"]["save_seconds"])
        self.novelty_alert_min = float(cfg["baseline"].get("novelty_alert_min", 1.0))
        self.emit_novelty = bool(cfg["baseline"].get("emit_novelty_alerts", True))
        self.repeat_window = float(cfg["trust"].get("repeat_window_seconds", 600))
        self.repeat_factor = float(cfg["trust"].get("repeat_factor", 0.2))
        self._seen_tech: dict = {}
        self.last_records: list = []

    # ------------------------------------------------------------------ vòng đời
    def start(self, t: float | None = None):
        t = t or time.time()
        n = self.proctree.bootstrap()
        self.trust.posture = self.posture.evaluate()
        self.output.write(self.output.agent_record(t, "started", {
            "procs": n, "rules": len(self.rules.rules), "rule_files": self.rule_files,
            "live": self.live, "response_mode": self.responder.mode,
            "dry_run": self.responder.dry_run, "posture": self.posture.details,
            "baseline_learning": self.baseline.learning(t)}))
        self._last.update(tick=t, heartbeat=t, posture=t, baseline=t, gc=t)
        log.info("ztagent khởi động: %d tiến trình, %d rule, posture=%.3f", n,
                 len(self.rules.rules), self.trust.posture)

    def stop(self, t: float | None = None):
        t = t or time.time()
        with self.lock:
            self.baseline.save()
            self.windows.save()
            self.output.write(self.output.agent_record(t, "stopped", {"stats": self._stats_view()}))
            self.output.close()

    # ------------------------------------------------------------------ xử lý sự kiện
    def _resolve_targets(self, ev: dict):
        typ = ev["type"]
        if typ in ("ptrace", "kill") and ev.get("target_pid"):
            tp = self.proctree.get(int(ev["target_pid"]))
            ev["target_name"] = (tp.name or tp.comm) if tp else ""
        if typ == "chmod" and not ev.get("path") and self.live and ev.get("fd"):
            ev["path"] = util.read_link(f"/proc/{ev['pid']}/fd/{ev['fd']}")

    def handle(self, raw: dict) -> list:
        """Xử lý một sự kiện thô; trả về danh sách bản ghi đã phát (để kiểm thử)."""
        with self.lock:
            ev = normalize(raw)
            if "ts" not in ev:
                ev["ts"] = time.time()
            self.stats["events"] += 1
            bt = self.stats["by_type"]
            bt[ev["type"]] = bt.get(ev["type"], 0) + 1
            if ev["type"] == "exit":
                self.proctree.on_exit(ev["pid"], ev["ts"])
                if self.priv_tracker is not None:
                    self.priv_tracker.forget(ev["pid"])
                return []
            self.proctree.enrich(ev)
            self._resolve_targets(ev)
            records = []
            if self._priv_fallback_active():
                synth = self.priv_tracker.observe(ev)
                if synth is not None:
                    records += self.handle(synth)     # sự kiện "priv" tổng hợp đi qua rule ZT-PRV-*
            if self.output.telemetry is not None:
                self.output.write(self.output.telemetry_record(ev))

            indicators = self.rules.evaluate(ev)
            indicators += self.detectors.process(ev, indicators)
            if self.rules.det_except:
                indicators = self.rules.filter_detectors(ev, indicators)
            indicators = self._damp_repeats(ev, indicators)
            anomaly = self.baseline.novelty(ev)
            self.baseline.update(ev, bool(indicators))
            learning = self.baseline.learning(ev["ts"])
            for w in self.windows.observe(ev, anomaly, learning):
                records += self._apply_window(w)

            if self.sensor is not None and ev.get("path", "").startswith("/etc/passwd") and \
                    (ev["type"] == "rename" or "write" in ev.get("access", [])):
                self.sensor.request_watch_refresh()      # tài khoản mới -> cập nhật danh sách home

            if not indicators and anomaly <= 0:
                return records                           # sự kiện sạch: không cộng rủi ro
            res = self.trust.apply(ev, indicators, anomaly)
            if indicators or (self.emit_novelty and anomaly >= self.novelty_alert_min):
                rec = self.output.alert_record(ev, indicators, res)
                if anomaly > 0 and self.baseline.rarity is not None:
                    rec["zt"]["anomaly_pairs"] = [
                        f"{x['context']}>{x['item']} (a={x['score']}, n={x['n_context']}, "
                        f"N1={x['singletons']}, seen={x['seen']})"
                        for x in self.baseline.explain(ev) if x["score"] > 0]
                self.output.write(rec)
                records.append(rec)
                self.stats["alerts"] += 1
            records += self._handle_changes(res["changes"], ev)
            self.last_records = records
            return records

    def _priv_fallback_active(self) -> bool:
        if self.priv_tracker is None:
            return False
        if self.priv_fallback_mode == "on":
            return True
        # auto: chỉ bật khi đang chạy thật và cảm biến không có probe commit_creds trong nhân
        return self.sensor is not None and not getattr(self.sensor, "priv_probe", True)

    def _damp_repeats(self, ev: dict, indicators: list) -> list:
        """Bằng chứng lặp lại (cùng tiến trình, cùng kỹ thuật MITRE trong cửa sổ W) không độc lập:
        trọng số của lần lặp được nhân với repeat_factor."""
        if not indicators:
            return indicators
        t = ev["ts"]
        pk = (ev.get("lineage_keys") or [str(ev["pid"])])[0]
        out, keys = [], []
        for i in indicators:
            k = (pk, i.mitre[0] if i.mitre else i.id)
            last = self._seen_tech.get(k)
            if last is not None and t - last < self.repeat_window:
                i = dataclasses.replace(i, weight=i.weight * self.repeat_factor,
                                        name=i.name + " (lặp lại)")
            out.append(i)
            keys.append(k)
        for k in keys:
            self._seen_tech[k] = t
        if len(self._seen_tech) > 50000:
            cutoff = t - self.repeat_window
            self._seen_tech = {k: v for k, v in self._seen_tech.items() if v >= cutoff}
        return out

    def _apply_window(self, w: dict) -> list:
        """Rủi ro bất thường của một cửa sổ hành vi: cộng một lần vào R^A của thực thể.

        Cửa sổ chương trình tác động lên tiến trình cuối cùng của chương trình đó, container,
        người dùng và nút; cửa sổ người dùng chỉ tác động lên người dùng và nút.
        """
        last = w.get("last_ev")
        if not last:
            return []
        ev = dict(last)
        ev.update(type="behavior_window", ts=float(w["end"]))
        kinds = {"process", "container", "user", "host"} if w["kind"] == "prog" else {"user", "host"}
        res = self.trust.apply(ev, [], float(w["a"]), only_kinds=kinds)
        recs = []
        if w["a"] >= self.window_alert_min:
            rec = self.output.alert_record(ev, [], res)
            rec["zt"]["anomaly_window"] = {
                "entity_kind": w["kind"], "entity": w["entity"], "score": w["s"],
                "threshold": w["s_q"], "a": w["a"], "start": round(float(w["start"]), 3),
                "end": round(float(w["end"]), 3), "events": w["n_events"],
                "pids": [int(x) for x in w.get("pids", [])],
                "top": [f"{x['feature']}={x['value']} (z={x['z']})" for x in w["top"]]}
            self.output.write(rec)
            recs.append(rec)
            self.stats["alerts"] += 1
        recs += self._handle_changes(res["changes"], ev)
        return recs

    def _handle_changes(self, changes: list, ev: dict | None) -> list:
        out = []
        host_level = self.trust.host.level
        for ch in changes:
            self.stats["trust_changes"] += 1
            if self.output.should_emit_change(ch):
                rec = self.output.trust_record(ch, host_level)
                actions = self.responder.on_change(ch, ev)
                if actions:
                    rec["zt"]["actions"] = [str(a) for a in actions]
                self.output.write(rec)
                out.append(rec)
            else:
                self.responder.on_change(ch, ev)
        return out

    # ------------------------------------------------------------------ định kỳ
    def _stats_view(self) -> dict:
        s = dict(self.stats)
        s["by_type"] = ",".join(f"{k}:{v}" for k, v in sorted(self.stats["by_type"].items()))
        s["uptime_s"] = int(time.time() - self.started) if self.live else None
        s["drop_rate"] = round(self.drop_rate, 6)
        return {k: v for k, v in s.items() if v is not None}

    def _update_drops(self):
        if self.sensor is None:
            return
        dropped, submitted = self.sensor.read_stats()
        pd, ps = self._prev_drop
        dd, ds = dropped - pd, submitted - ps
        self._prev_drop = (dropped, submitted)
        self.stats["dropped"], self.stats["submitted"] = dropped, submitted
        self.drop_rate = dd / (dd + ds) if (dd + ds) > 0 else 0.0

    def tick(self, t: float | None = None, force_heartbeat: bool = False) -> list:
        t = t or time.time()
        out = []
        with self.lock:
            if t - self._last["posture"] >= self.posture_s:
                self._update_drops()
                self.trust.posture = self.posture.evaluate(self.drop_rate)
                self._last["posture"] = t
            changes = self.trust.tick(t)
            out += self._handle_changes(changes, None)
            learning = self.baseline.learning(t)
            for kind, n in self.windows.maybe_fit(learning):
                self.output.write(self.output.agent_record(t, "anomaly_model_trained",
                                                           {"entity_kind": kind, "windows": n}))
            for w in self.windows.flush(t, learning):
                out += self._apply_window(w)
            if force_heartbeat or t - self._last["heartbeat"] >= self.hb_s:
                snap = self.trust.snapshot(t)
                rec = self.output.heartbeat_record(t, snap, self._stats_view(),
                                                   self.posture.details)
                self.output.write(rec)
                out.append(rec)
                self._last["heartbeat"] = t
            if t - self._last["baseline"] >= self.bl_save_s:
                self.baseline.save()
                self.windows.save()
                self._last["baseline"] = t
            if t - self._last["gc"] >= 30:
                self.proctree.gc(t)
                self._last["gc"] = t
            act = self.responder.maintenance(t)
            if act and not act.get("skipped"):
                self.output.write(self.output.agent_record(t, "isolation_timeout", act))
            self._last["tick"] = t
        return out

    # ------------------------------------------------------------------ API
    def health(self) -> dict:
        return {"status": "ok", "hostname": self.hostname, "live": self.live,
                "sensor": type(self.sensor).__name__ if self.sensor else "replay",
                "host_trust": self.trust.entity_view(self.trust.host),
                "posture": self.posture.factor, "stats": self._stats_view(),
                "response_mode": self.responder.mode, "dry_run": self.responder.dry_run,
                "baseline_learning": self.baseline.learning(time.time())}

    def acknowledge(self, entity: str, key: str, full: bool = False):
        t = time.time()
        ch = self.trust.ack(entity, key, t, full)
        detail = {"entity": entity, "id": key, "full": full}
        if ch:
            detail["new_level"] = ch["level"]
            detail["entity_trust"] = ch["trust"]
        self.output.write(self.output.agent_record(t, "soc_ack", detail))
        if ch:
            self._handle_changes([ch], None)
        return ch

    def on_authz(self, res: dict):
        if not res.get("allow"):
            self.output.write(self.output.agent_record(time.time(), "authz_denied", {
                "user_id": str(res.get("user_id") or ""), "service": str(res.get("service") or ""),
                "effective": float(res.get("effective", 0.0)), "min": float(res.get("min", 0.0))}))

    # ------------------------------------------------------------------ chạy
    def run_replay(self, events, tail_seconds: float = 0.0) -> dict:
        """Chạy trên luồng sự kiện có dấu thời gian (giả lập đồng hồ theo sự kiện)."""
        first = True
        last_t = None
        for raw in events:
            t = float(raw["ts"])
            if first:
                self.start(t)
                first = False
            if last_t is not None:
                nt = self._last["tick"] + self.tick_s
                while nt <= t:
                    self.tick(nt)
                    nt += self.tick_s
            self.handle(raw)
            last_t = t
        if last_t is not None:
            end = last_t + tail_seconds
            nt = self._last["tick"] + self.tick_s
            while nt <= end:
                self.tick(nt)
                nt += self.tick_s
            self.tick(end, force_heartbeat=True)
            self.stop(end)
        return self.stats

    def run_live(self, sensor, stop_event: threading.Event):
        self.sensor = sensor
        sensor.agent = self
        self.start()
        sensor.start()
        try:
            while not stop_event.is_set():
                sensor.poll()
                now = time.time()
                if now - self._last["tick"] >= self.tick_s:
                    self.tick(now)
                    sensor.maintenance(now)
        finally:
            sensor.close()
            self.stop()

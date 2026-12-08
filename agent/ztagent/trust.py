"""Mô hình toán học Trust Score (Chương 2 của luận văn).

Ký hiệu (khớp với tài liệu):
    w_i            trọng số chỉ báo i, trong [0, 1]
    B_k            = 1 - prod_{i in M_k} (1 - w_i)            (kết hợp noisy-OR)
    c_k            hệ số ngữ cảnh, kẹp trong [c_min, c_max]
    a_k            điểm mới lạ từ baseline, trong [0, 1]
    q_k            = min(r_max, c_k * B_k)                    (rủi ro do chỉ báo của sự kiện k)
    u_k            = c_k * eta * a_k                          (rủi ro do bất thường của sự kiện k)
    R_s(t)         = R^T + R^P + R^A: rủi ro tích lũy của thực thể s (tiến trình / người dùng / nút)
    R^T(t_k)       = R^T(t_{k-1}) * exp(-lambda_s dt) + (1 - rho * pi_k) * omega_s * q_k
    R^P(t_k)       = R^P(t_{k-1}) + rho * pi_k * omega_s * q_k     (pi_k = 1 nếu có chỉ báo bền vững)
    R^A(t_k)       = min(A_max, R^A(t_{k-1}) * exp(-lambda_s dt) + omega_s * u_k)
    T_s(t)         = 100 * P_s * exp(-beta * R_s(t))             (P_s: hệ số tư thế, chỉ áp cho nút)
Tính chất: chỉ riêng bất thường không thể đưa T xuống dưới 100*exp(-beta*A_max) (~83.5 với A_max=0.3, tức vẫn ở mức ALLOW).
Mức chính sách: ALLOW (T >= 80), MONITOR [60, 80), RESTRICT [40, 60), ISOLATE (< 40),
đi xuống ngay lập tức, đi lên khi T vượt ngưỡng thêm delta và duy trì >= dwell giây.
"""
from __future__ import annotations

import math

from .events import AUDIT_UNSET
from .util import glob_any, user_groups

LEVELS = ["ALLOW", "MONITOR", "RESTRICT", "ISOLATE"]
RANK = {lvl: i for i, lvl in enumerate(LEVELS)}
KINDS = ("process", "user", "host", "container")
DEFAULT_HALF_LIFE = {"process": 900, "user": 3600, "host": 3600, "container": 1800}


def noisy_or(weights) -> float:
    prod = 1.0
    for w in weights:
        prod *= (1.0 - max(0.0, min(1.0, float(w))))
    return 1.0 - prod


def severity_of(risk: float) -> str:
    if risk >= 0.85:
        return "critical"
    if risk >= 0.6:
        return "high"
    if risk >= 0.3:
        return "medium"
    if risk > 0:
        return "low"
    return "info"


class TrustModel:
    """Phần toán thuần túy, tách riêng để kiểm thử và minh họa."""

    def __init__(self, beta=0.6, thresholds=None, delta=5.0, t_max=100.0):
        self.beta = float(beta)
        th = thresholds or {"allow": 80.0, "monitor": 60.0, "restrict": 40.0}
        self.th_allow = float(th["allow"])
        self.th_monitor = float(th["monitor"])
        self.th_restrict = float(th["restrict"])
        self.delta = float(delta)
        self.t_max = float(t_max)

    def trust(self, risk: float, posture: float = 1.0) -> float:
        return self.t_max * posture * math.exp(-self.beta * max(0.0, risk))

    def raw_level(self, T: float) -> str:
        if T >= self.th_allow:
            return "ALLOW"
        if T >= self.th_monitor:
            return "MONITOR"
        if T >= self.th_restrict:
            return "RESTRICT"
        return "ISOLATE"

    @staticmethod
    def event_risk(weights, context=1.0, anomaly=0.0, eta=0.2, r_max=1.0) -> float:
        return min(r_max, context * noisy_or(weights) + eta * anomaly)

    def risk_for_trust(self, T: float, posture: float = 1.0) -> float:
        """Rủi ro tương ứng một mức Trust Score: R = ln(100 P / T) / beta."""
        return math.log(self.t_max * posture / T) / self.beta

    def recovery_time(self, r_t: float, r_p: float, theta: float, half_life: float) -> float:
        """Thời gian (giây) để T hồi phục lên theta khi không còn sự kiện mới."""
        need = self.risk_for_trust(theta) - r_p
        if need <= 0:
            return math.inf
        if r_t <= need:
            return 0.0
        return half_life * math.log2(r_t / need)

    def steady_state_risk(self, r: float, interval: float, half_life: float) -> float:
        """Rủi ro dừng R* khi một sự kiện rủi ro r lặp lại mỗi `interval` giây."""
        lam = math.log(2) / half_life
        return r / (1.0 - math.exp(-lam * interval))


class EntityState:
    __slots__ = ("kind", "key", "label", "r_t", "r_p", "r_a", "t_last", "level", "level_since",
                 "up_since", "last_reason", "n_events", "last_event")

    def __init__(self, kind: str, key: str, t: float, label: str = ""):
        self.kind = kind
        self.key = key
        self.label = label or key
        self.r_t = 0.0
        self.r_p = 0.0
        self.r_a = 0.0
        self.t_last = t
        self.level = "ALLOW"
        self.level_since = t
        self.up_since = None
        self.last_reason = ""
        self.n_events = 0
        self.last_event = 0.0

    def decay_to(self, t: float, lam: float):
        if t > self.t_last:
            f = math.exp(-lam * (t - self.t_last))
            self.r_t *= f
            self.r_a *= f
            self.t_last = t

    def risk(self) -> float:
        return self.r_t + self.r_p + self.r_a


class TrustEngine:
    def __init__(self, cfg: dict, hostname: str):
        tc = cfg["trust"]
        self.cfg = cfg
        self.hostname = hostname
        self.model = TrustModel(tc["beta"], tc["thresholds"], tc["hysteresis_delta"])
        hl = tc["half_life_seconds"]
        self.half_life = {k: float(hl.get(k, DEFAULT_HALF_LIFE[k])) for k in KINDS}
        self.lam = {k: math.log(2) / self.half_life[k] for k in KINDS}
        self.rho = float(tc["persistent_fraction"])
        self.gamma = float(tc["lineage_gamma"])
        self.depth = int(tc["lineage_depth"])
        self.omega = {"user": float(tc["weights"]["user"]), "host": float(tc["weights"]["host"]),
                      "host_interactive": float(tc["weights"].get("host_interactive", 0.5)),
                      "container": float(tc["weights"].get("container", 0.8)),
                      "host_from_container": float(tc["weights"].get("host_from_container", 0.5))}
        self.eta = float(tc["anomaly_eta"])
        self.a_max = float(tc.get("anomaly_cap", 0.3))
        self.r_max = float(tc.get("max_risk_per_event", 1.0))
        self.dwell = float(tc["dwell_seconds"])
        self.proc_ttl = float(tc["process_ttl_seconds"])
        ctx = cfg["context"]
        self.mult = ctx["multipliers"]
        self.pm_types = set(ctx.get("package_manager_event_types", []))
        self.c_min, self.c_max = float(ctx["min"]), float(ctx["max"])
        self.session_roots = ctx.get("session_roots", [])
        self.admin_users = set(ctx.get("admin_users", []))
        self.admin_groups = set(ctx.get("admin_groups", []))
        self.w_crit = float(ctx.get("critical_weight", 0.85))
        self.entities: dict = {}
        self.posture = 1.0
        self.host = self._get("host", hostname, 0.0, hostname)

    # ------------------------------------------------------------------ thực thể
    def _get(self, kind: str, key: str, t: float, label: str = "") -> EntityState:
        st = self.entities.get((kind, key))
        if st is None:
            st = EntityState(kind, key, t, label)
            self.entities[(kind, key)] = st
        return st

    @staticmethod
    def user_key(ev: dict):
        auid = ev.get("auid", AUDIT_UNSET)
        if auid not in (AUDIT_UNSET, None, -1):
            return str(auid), (ev.get("auser") or str(auid))
        return str(ev.get("uid", 0)), (ev.get("user") or str(ev.get("uid", 0)))

    def is_admin(self, ev: dict) -> bool:
        name = ev.get("auser") or ev.get("user") or ""
        return bool(name) and (name in self.admin_users or bool(user_groups(name) & self.admin_groups))

    def targets(self, ev: dict, max_w: float = 0.0) -> list:
        """Danh sách (kind, key, omega, nhãn) nhận rủi ro của sự kiện.

        Nút nhận trọng số đầy đủ, trừ sự kiện trong phiên tương tác không có chỉ báo
        nghiêm trọng (w < w_crit): khi đó rủi ro quy chủ yếu cho danh tính người dùng.
        """
        keys = ev.get("lineage_keys") or [f"{ev['pid']}:0"]
        names = ev.get("lineage") or [ev.get("name", "")]
        pids = ev.get("lineage_pids") or [ev["pid"]]
        out = [("process", keys[0], 1.0, f"{names[0]}({pids[0]})")]
        for d in range(1, min(len(keys), self.depth + 1)):
            name, pid = names[d], pids[d]
            if pid <= 1 or glob_any(name, self.session_roots):
                break
            out.append(("process", keys[d], self.gamma ** d, f"{name}({pid})"))
        cid = ev.get("container_id")
        if cid:
            out.append(("container", cid, self.omega["container"],
                        ev.get("container_label") or cid))
        ukey, ulabel = self.user_key(ev)
        out.append(("user", ukey, self.omega["user"], ulabel))
        w_host = self.omega["host"]
        if ev.get("interactive") and max_w < self.w_crit:
            w_host *= self.omega["host_interactive"]
        if cid and max_w < self.w_crit:
            # ranh giới container giảm (không triệt tiêu) ảnh hưởng lên nút; chỉ báo
            # nghiêm trọng (w >= w_crit, vd thoát container, nạp module) vẫn tính đủ
            w_host *= self.omega["host_from_container"]
        out.append(("host", self.hostname, w_host, self.hostname))
        return out

    # ------------------------------------------------------------------ rủi ro sự kiện
    def context_multiplier(self, ev: dict, indicators: list) -> float:
        m = 1.0
        tags = ev.get("tags", set())
        if "network_service" in tags:
            m *= float(self.mult.get("network_service", 1.0))
        if "package_manager" in tags and ev["type"] in self.pm_types:
            m *= float(self.mult.get("package_manager", 1.0))
        if ev.get("euid", 0) == 0 and not ev.get("interactive") and \
                not (tags & {"package_manager", "cron"}):
            m *= float(self.mult.get("root_noninteractive", 1.0))
        if ev.get("interactive") and indicators and \
                all(i.tactic == "discovery" for i in indicators):
            m *= float(self.mult.get("interactive_discovery", 1.0))
        if ev.get("interactive") and self.is_admin(ev) and \
                all(i.weight < self.w_crit for i in indicators):
            m *= float(self.mult.get("admin_interactive", 1.0))
        if ev.get("container"):
            m *= float(self.mult.get("container", 1.0))
        return max(self.c_min, min(self.c_max, m))

    def event_risk(self, ev: dict, indicators: list, anomaly: float):
        """Trả về (q_k, u_k, B_k, c_k): rủi ro do chỉ báo, rủi ro do bất thường, noisy-OR, ngữ cảnh."""
        base = noisy_or(i.weight for i in indicators)
        ctx = self.context_multiplier(ev, indicators)
        q = min(self.r_max, ctx * base)
        u = ctx * self.eta * anomaly
        return q, u, base, ctx

    # ------------------------------------------------------------------ cập nhật
    def _trust_of(self, st: EntityState) -> float:
        return self.model.trust(st.risk(), self.posture if st.kind == "host" else 1.0)

    def _update_level(self, st: EntityState, T: float, t: float, force: bool = False):
        new = self.model.raw_level(T)
        old = st.level
        if RANK[new] > RANK[old]:
            st.level, st.level_since, st.up_since = new, t, None
            return self._change(st, old, new, T, t)
        if RANK[new] < RANK[old]:
            target = new if force else self.model.raw_level(T - self.model.delta)
            if RANK[target] < RANK[old]:
                if force:
                    st.level, st.level_since, st.up_since = target, t, None
                    return self._change(st, old, target, T, t)
                if st.up_since is None:
                    st.up_since = t
                elif t - st.up_since >= self.dwell:
                    st.level, st.level_since, st.up_since = target, t, None
                    return self._change(st, old, target, T, t)
            else:
                st.up_since = None
        else:
            st.up_since = None
        return None

    @staticmethod
    def _change(st: EntityState, old: str, new: str, T: float, t: float) -> dict:
        return {"entity": st.kind, "key": st.key, "label": st.label, "previous_level": old,
                "level": new, "trust": round(T, 2), "ts": t, "reason": st.last_reason,
                "risk_transient": round(st.r_t, 4), "risk_persistent": round(st.r_p, 4),
                "risk_anomaly": round(st.r_a, 4)}

    def apply(self, ev: dict, indicators: list, anomaly: float = 0.0, only_kinds=None) -> dict:
        t = ev["ts"]
        q, u, base, ctx = self.event_risk(ev, indicators, anomaly)
        r = q + u
        persistent = any(i.persistent for i in indicators)
        reason = max(indicators, key=lambda i: i.weight).id if indicators else \
            ("ANOMALY" if anomaly > 0 else "")
        changes, values, levels = [], {}, {}
        max_w = max((i.weight for i in indicators), default=0.0)
        for kind, key, omega, label in self.targets(ev, max_w):
            if only_kinds is not None and kind not in only_kinds:
                continue
            st = self._get(kind, key, t, label)
            st.decay_to(t, self.lam[kind])
            if r > 0:
                add = omega * q
                if persistent:
                    st.r_p += self.rho * add
                    st.r_t += (1.0 - self.rho) * add
                else:
                    st.r_t += add
                if u > 0:
                    st.r_a = min(self.a_max, st.r_a + omega * u)
                st.n_events += 1
                st.last_event = t
                st.last_reason = reason
            T = self._trust_of(st)
            ch = self._update_level(st, T, t)
            if ch:
                changes.append(ch)
            if kind not in values:          # tiến trình gây sự kiện, không phải tổ tiên
                values[kind] = round(T, 2)
                levels[kind] = st.level
        return {"risk": round(r, 4), "risk_indicators": round(q, 4), "risk_anomaly": round(u, 4),
                "base": round(base, 4), "context": round(ctx, 3),
                "anomaly": round(anomaly, 3), "persistent": persistent, "trust": values,
                "level": levels, "changes": changes, "reason": reason}

    def tick(self, t: float, posture: float | None = None) -> list:
        if posture is not None:
            self.posture = posture
        changes = []
        for (kind, key), st in list(self.entities.items()):
            st.decay_to(t, self.lam[kind])
            ch = self._update_level(st, self._trust_of(st), t)
            if ch:
                changes.append(ch)
            if kind == "process" and st.risk() < 1e-3 and st.level == "ALLOW" and \
                    t - max(st.last_event, st.level_since) > self.proc_ttl:
                del self.entities[(kind, key)]
            elif kind == "user" and st.risk() < 1e-3 and st.level == "ALLOW" and \
                    t - max(st.last_event, st.level_since) > 86400:
                del self.entities[(kind, key)]
        return changes

    def ack(self, kind: str, key: str, t: float, full: bool = False):
        """Xác nhận của SOC: xóa rủi ro bền vững (và rủi ro tạm nếu full=True)."""
        st = self.entities.get((kind, key))
        if st is None:
            return None
        st.decay_to(t, self.lam[kind])
        st.r_p = 0.0
        if full:
            st.r_t = 0.0
            st.r_a = 0.0
        st.last_reason = "SOC_ACK"
        return self._update_level(st, self._trust_of(st), t, force=True)

    # ------------------------------------------------------------------ truy vấn
    def entity_view(self, st: EntityState) -> dict:
        T = self._trust_of(st)
        return {"entity": st.kind, "key": st.key, "label": st.label, "trust": round(T, 2),
                "level": st.level, "risk_transient": round(st.r_t, 4),
                "risk_persistent": round(st.r_p, 4), "risk_anomaly": round(st.r_a, 4),
                "events": st.n_events,
                "last_reason": st.last_reason}

    def snapshot(self, t: float, top: int = 10) -> dict:
        for (kind, _), st in self.entities.items():
            st.decay_to(t, self.lam[kind])
        users = sorted((s for (k, _), s in self.entities.items() if k == "user"),
                       key=lambda s: -s.risk())[:top]
        procs = sorted((s for (k, _), s in self.entities.items() if k == "process"),
                       key=lambda s: -s.risk())[:top]
        conts = sorted((s for (k, _), s in self.entities.items() if k == "container"),
                       key=lambda s: -s.risk())[:top]
        return {"host": self.entity_view(self.host), "posture": round(self.posture, 3),
                "users": [self.entity_view(s) for s in users],
                "processes": [self.entity_view(s) for s in procs],
                "containers": [self.entity_view(s) for s in conts]}

    def authz(self, user_key: str | None, t: float) -> dict:
        self.host.decay_to(t, self.lam["host"])
        th = self._trust_of(self.host)
        tu = 100.0
        if user_key is not None:
            st = self.entities.get(("user", str(user_key)))
            if st is not None:
                st.decay_to(t, self.lam["user"])
                tu = self._trust_of(st)
        return {"host": round(th, 2), "user": round(tu, 2), "effective": round(min(th, tu), 2),
                "host_level": self.host.level}

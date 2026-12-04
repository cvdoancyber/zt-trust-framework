"""Rule engine: ánh xạ sự kiện -> tập chỉ báo (indicator) gắn với MITRE ATT&CK.

Định dạng một rule (YAML):

    - id: ZT-EXE-001
      name: "Shell được sinh bởi dịch vụ mạng"
      event: exec                     # một loại hoặc danh sách loại sự kiện
      weight: 0.75                    # trọng số w_i trong [0, 1]
      mitre: [T1505.003, T1059.004]
      tactic: persistence
      persistent: false               # true -> một phần rủi ro không tự suy giảm
      match:      {comm: [sh, bash], lineage_tag: network_service}
      match_any:  [{...}, {...}]      # tùy chọn: ít nhất một nhóm phải đúng
      except:     [{exe: [/usr/sbin/sshd]}]

Vị từ (predicate) hỗ trợ - xem PREDICATE_DOC ở cuối tệp.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field

from .events import ALL_TYPES, S_ISGID, S_ISUID
from .util import compile_globs, glob_any

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

STR_FIELDS = {"comm", "pcomm", "name", "exe", "parent_name", "parent_exe", "path", "path2",
              "cmdline", "user", "auser", "unit", "corr_key", "target_name", "daddr", "laddr",
              "op", "op_class", "via", "container_id", "pod", "namespace", "container_name",
              "image", "container_runtime"}
NUM_FIELDS = {"uid", "euid", "gid", "auid", "sessionid", "dport", "sport", "signal",
              "ptrace_req", "old_euid", "new_euid", "new_uid", "flags", "mode", "target_pid",
              "taints", "opcode"}
BOOL_FIELDS = {"interactive", "container", "in_exec"}
MODE_BITS = {"suid": S_ISUID, "sgid": S_ISGID}


@dataclass
class Indicator:
    id: str
    name: str
    weight: float
    mitre: list = field(default_factory=list)
    tactic: str = ""
    persistent: bool = False
    source: str = "rule"          # rule | detector | anomaly

    def to_dict(self):
        return {"id": self.id, "name": self.name, "weight": round(self.weight, 3),
                "mitre": self.mitre, "tactic": self.tactic, "persistent": self.persistent,
                "source": self.source}


def _as_list(v):
    if v is None:
        return []
    if isinstance(v, (list, tuple, set)):
        return list(v)
    return [v]


def _compile_pred(key: str, val):
    """Biên dịch một cặp khóa/giá trị thành hàm f(ev) -> bool."""
    vals = _as_list(val)
    if key == "lineage_tag":
        s = set(vals)
        return lambda ev: bool(ev.get("tags", set()) & s)
    if key == "not_lineage_tag":
        s = set(vals)
        return lambda ev: not (ev.get("tags", set()) & s)
    if key == "ancestor":
        m = compile_globs([str(v) for v in vals])
        return lambda ev: any(m(n) for n in ev.get("lineage", [])[1:])
    if key == "not_ancestor":
        m = compile_globs([str(v) for v in vals])
        return lambda ev: not any(m(n) for n in ev.get("lineage", [])[1:])
    if key == "access":
        s = set(vals)
        return lambda ev: bool(s & set(ev.get("access", [])))
    if key == "remote":
        s = set(vals)
        return lambda ev: ev.get("remote", "") in s
    if key == "flags_any":
        mask = int(val)
        return lambda ev: bool(int(ev.get("flags", 0)) & mask)
    if key == "mode_any":
        mask = 0
        for v in vals:
            mask |= MODE_BITS[v] if isinstance(v, str) else int(v)
        return lambda ev: bool(int(ev.get("mode", 0)) & mask)
    if key == "path_any_re":
        rx = re.compile(str(val))
        return lambda ev: bool(rx.search(ev.get("path", "")) or rx.search(ev.get("path2", "")))
    if key in BOOL_FIELDS:
        b = bool(val)
        return lambda ev: bool(ev.get(key, False)) == b

    # Hậu tố toán tử: _re, _prefix, _suffix, _contains, _not, _gte, _lte, _ne
    for suffix in ("_re", "_prefix", "_suffix", "_contains", "_not", "_gte", "_lte", "_ne"):
        if key.endswith(suffix):
            base = key[: -len(suffix)]
            break
    else:
        base, suffix = key, ""

    if base in STR_FIELDS:
        if suffix == "_re":
            rx = re.compile(str(val))
            return lambda ev: bool(rx.search(ev.get(base, "") or ""))
        if suffix == "_prefix":
            ps = tuple(str(v) for v in vals)
            return lambda ev: (ev.get(base, "") or "").startswith(ps)
        if suffix == "_suffix":
            ps = tuple(str(v) for v in vals)
            return lambda ev: (ev.get(base, "") or "").endswith(ps)
        if suffix == "_contains":
            return lambda ev: any(str(v) in (ev.get(base, "") or "") for v in vals)
        if suffix == "_not":
            m = compile_globs([str(v) for v in vals])
            return lambda ev: not m(ev.get(base, "") or "")
        if suffix == "":
            m = compile_globs([str(v) for v in vals])
            return lambda ev: m(ev.get(base, "") or "")
    if base in NUM_FIELDS:
        nums = [int(v) for v in vals]
        if suffix == "":
            s = set(nums)
            return lambda ev: int(ev.get(base, 0) or 0) in s
        if suffix == "_not":
            s = set(nums)
            return lambda ev: int(ev.get(base, 0) or 0) not in s
        if suffix == "_gte":
            return lambda ev: int(ev.get(base, 0) or 0) >= nums[0]
        if suffix == "_lte":
            return lambda ev: int(ev.get(base, 0) or 0) <= nums[0]
        if suffix == "_ne":
            return lambda ev: int(ev.get(base, 0) or 0) != nums[0]
    raise ValueError(f"vị từ không hỗ trợ: {key!r}")


def _compile_group(group: dict):
    preds = tuple(_compile_pred(k, v) for k, v in (group or {}).items())
    if not preds:
        return lambda ev: True
    if len(preds) == 1:
        return preds[0]
    if len(preds) == 2:
        a, b = preds
        return lambda ev: a(ev) and b(ev)

    def group_fn(ev):
        for p in preds:
            if not p(ev):
                return False
        return True
    return group_fn


class Rule:
    def __init__(self, spec: dict):
        self.id = spec["id"]
        self.name = spec.get("name", self.id)
        self.events = set(_as_list(spec.get("event")))
        bad = self.events - ALL_TYPES
        if not self.events or bad:
            raise ValueError(f"{self.id}: loại sự kiện không hợp lệ {bad or '(trống)'}")
        self.weight = float(spec.get("weight", 0.4))
        if not 0.0 <= self.weight <= 1.0:
            raise ValueError(f"{self.id}: weight phải trong [0,1]")
        self.mitre = [str(m) for m in _as_list(spec.get("mitre"))]
        self.tactic = spec.get("tactic", "")
        self.persistent = bool(spec.get("persistent", False))
        self.enabled = bool(spec.get("enabled", True))
        self.description = spec.get("description", "")
        self._match = _compile_group(spec.get("match", {}))
        self._any = [_compile_group(g) for g in _as_list(spec.get("match_any"))]
        self._except = [_compile_group(g) for g in _as_list(spec.get("except"))]

    def matches(self, ev: dict) -> bool:
        if not self._match(ev):
            return False
        if self._any:
            for g in self._any:
                if g(ev):
                    break
            else:
                return False
        for g in self._except:
            if g(ev):
                return False
        return True

    def indicator(self) -> Indicator:
        return Indicator(self.id, self.name, self.weight, list(self.mitre), self.tactic,
                         self.persistent, "rule")


OVERRIDE_KEYS = {"weight", "enabled", "mitre", "tactic", "persistent", "description", "name",
                 "event", "match", "match_any", "except", "except_add"}
OVERRIDE_META = {"override", "id", "reason", "source"}


class RuleEngine:
    """Tập rule + lớp ghi đè (override).

    Tệp YAML có thể là danh sách rule, hoặc dict với khóa ``rules`` và/hoặc
    ``overrides``. Mỗi override tham chiếu một rule đã có theo ``override: <id>``
    và chỉ được đổi các khóa trong OVERRIDE_KEYS; ``except_add`` NỐI THÊM ngoại lệ
    thay vì thay thế. Override được áp dụng sau khi nạp xong mọi rule, theo thứ tự
    tệp (rules.d/90-local.yaml thắng rules.d/50-calibrated.yaml), nên không phải sửa
    tệp rule gốc khi hiệu chỉnh trọng số hay thêm ngoại lệ cho môi trường cụ thể.
    """

    def __init__(self):
        self.rules: list = []
        self.by_type: dict = {}
        self.all_rules: dict = {}
        self.specs: dict = {}        # id -> spec gốc, theo thứ tự nạp
        self.overrides: list = []    # [(nguồn, override)]
        self.override_log: list = []
        self.det_except: dict = {}   # id chỉ báo bộ phát hiện (DET-*) -> [nhóm điều kiện đã biên dịch]

    def load_specs(self, specs: list, source: str = "<inline>"):
        for spec in specs or []:
            if not isinstance(spec, dict):
                raise ValueError(f"{source}: phần tử rule phải là dict")
            if "override" in spec:
                self.add_override(spec, source)
                continue
            Rule(spec)                       # kiểm tra hợp lệ sớm, báo lỗi đúng tệp
            rid = spec["id"]
            if rid in self.specs:
                raise ValueError(f"trùng id rule: {rid}")
            self.specs[rid] = dict(spec)
        self._build()

    def add_override(self, ov: dict, source: str = "<inline>"):
        rid = ov.get("override") or ov.get("id")
        if not rid:
            raise ValueError(f"{source}: override thiếu 'override: <id>'")
        bad = set(ov) - OVERRIDE_KEYS - OVERRIDE_META
        if bad:
            raise ValueError(f"{source}: override {rid}: khóa không hỗ trợ {sorted(bad)}")
        self.overrides.append((source, dict(ov, override=rid)))

    def _build(self):
        specs = {k: dict(v) for k, v in self.specs.items()}
        log = []
        for source, ov in self.overrides:
            rid = ov["override"]
            sp = specs.get(rid)
            if sp is None:
                log.append(f"{source}: BỎ QUA override cho rule không tồn tại {rid}")
                continue
            changed = []
            for k, v in ov.items():
                if k in OVERRIDE_META:
                    continue
                if k == "except_add":
                    sp["except"] = _as_list(sp.get("except")) + _as_list(v)
                else:
                    sp[k] = v
                changed.append(k)
            log.append(f"{source}: {rid} <- {', '.join(sorted(changed)) or '(không đổi)'}")
        built = []
        for sp in specs.values():
            try:
                built.append(Rule(sp))
            except ValueError as e:
                raise ValueError(f"sau khi áp override: {e}") from None
        self.all_rules = {r.id: r for r in built}
        self.rules = [r for r in built if r.enabled]
        self.override_log = log + [x for x in self.override_log if "detector except" in x]
        self._index()

    def load_paths(self, paths):
        if yaml is None:
            raise RuntimeError("thiếu PyYAML")
        files = []
        for p in paths or []:
            if os.path.isdir(p):
                files += sorted(os.path.join(p, f) for f in os.listdir(p)
                                if f.endswith((".yaml", ".yml")))
            elif os.path.isfile(p):
                files.append(p)
        for f in files:
            with open(f, "r", encoding="utf-8") as fh:
                data = yaml.safe_load(fh) or []
            if isinstance(data, dict):
                for ov in _as_list(data.get("overrides")):
                    self.add_override(ov, f)
                for de in _as_list(data.get("detector_exceptions")):
                    self.add_detector_exception(de, f)
                data = data.get("rules", [])
            self.load_specs(data, f)
        self._build()
        return files

    def add_detector_exception(self, de: dict, source: str = "<inline>"):
        """Ngoại lệ cho chỉ báo của bộ phát hiện (không phải rule), vd:
        ``detector_exceptions: [{id: DET-DLX, except: [{name: [a], parent_name: [bash]}]}]``."""
        did = de.get("id")
        if not did or not str(did).startswith("DET-"):
            raise ValueError(f"{source}: detector_exceptions cần id dạng DET-*")
        groups = _as_list(de.get("except"))
        if not groups:
            raise ValueError(f"{source}: detector_exceptions {did} thiếu except")
        self.det_except.setdefault(did, []).extend(_compile_group(g) for g in groups)
        self.override_log.append(f"{source}: {did} <- detector except ({len(groups)})")

    def filter_detectors(self, ev: dict, indicators: list) -> list:
        out = []
        for i in indicators:
            groups = self.det_except.get(i.id)
            if groups and any(g(ev) for g in groups):
                continue
            out.append(i)
        return out

    def weights(self) -> dict:
        """Trọng số hiện hành (sau override) của mọi rule, kể cả rule bị tắt."""
        return {rid: r.weight for rid, r in self.all_rules.items()}

    def _index(self):
        self.by_type = {}
        for r in self.rules:
            for t in r.events:
                self.by_type.setdefault(t, []).append(r)

    def evaluate(self, ev: dict) -> list:
        return [r.indicator() for r in self.by_type.get(ev["type"], []) if r.matches(ev)]


PREDICATE_DOC = """
Chuỗi  (comm, pcomm, name, exe, parent_name, parent_exe, path, path2, cmdline, user, auser, unit):
    <field>: [..]            thuộc danh sách (hỗ trợ glob * ? [])
    <field>_re: "regex"      khớp biểu thức chính quy (re.search)
    <field>_prefix / _suffix / _contains: [..]
    <field>_not: [..]        không thuộc danh sách
Số     (uid, euid, gid, auid, sessionid, dport, sport, signal, ptrace_req, old_euid, new_euid,
        new_uid, flags, mode, target_pid, taints):
    <field>: [..] | <field>_not: [..] | <field>_gte: n | <field>_lte: n | <field>_ne: n
Logic  interactive | container | in_exec : true/false
Tập    lineage_tag / not_lineage_tag: [network_service, package_manager, interactive, cron, container]
       ancestor / not_ancestor: [tên tiến trình tổ tiên]
Khác   access: [read, write, trunc, create, append, unlink, rename]
       remote: [public, private, loopback, linklocal, multicast]
       flags_any: <mặt nạ số>    mode_any: [suid, sgid]    path_any_re: "regex" (path hoặc path2)
"""

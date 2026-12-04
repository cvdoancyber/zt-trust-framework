"""Phát hiện leo thang đặc quyền ở user space khi nhân không có kprobe/fentry cho commit_creds."""
from ztagent.agent import Agent
from ztagent.detectors import PrivTracker


def test_tracker_exec_suid_and_runtime_escalation():
    t = PrivTracker()
    assert t.observe({"type": "exec", "pid": 10, "ppid": 1, "uid": 1000, "euid": 1000}) is None
    # exec SUID: tiến trình cha (10) euid 1000 -> tiến trình con 11 exec với euid 0
    s = t.observe({"type": "exec", "pid": 11, "ppid": 10, "uid": 1000, "euid": 0, "comm": "pkexec"})
    assert s and s["in_exec"] is True and s["old_euid"] == 1000 and s["new_euid"] == 0
    # leo thang lúc chạy: cùng tiến trình 10, không exec, euid chuyển sang 0
    s = t.observe({"type": "open", "pid": 10, "ppid": 1, "uid": 1000, "euid": 0, "comm": "exploit"})
    assert s and s["in_exec"] is False and s["synthetic"] is True
    # không lặp lại khi đã là root
    assert t.observe({"type": "open", "pid": 10, "uid": 1000, "euid": 0}) is None
    t.forget(10)
    assert 10 not in t.state


def test_agent_fallback_raises_prv002(cfg, tmp_path):
    cfg["detectors"]["priv_fallback"] = "on"
    a = Agent(cfg, live=False, log_dir=str(tmp_path), state_dir="", start_ts=1000.0)
    a.start(1000.0)
    a.handle({"type": "exec", "ts": 1001.0, "pid": 500, "ppid": 1, "uid": 1000, "euid": 1000,
              "comm": "dirtypipe", "exe": "/tmp/dirtypipe", "cmdline": "/tmp/dirtypipe"})
    recs = a.handle({"type": "open", "ts": 1002.0, "pid": 500, "ppid": 1, "uid": 1000, "euid": 0,
                     "comm": "dirtypipe", "path": "/etc/shadow", "flags": 0})
    ids = {i.split(":")[0] for r in recs if r.get("zt", {}).get("indicators")
           for i in r["zt"]["indicators"]}
    assert "ZT-PRV-002" in ids
    assert "ZT-FIL-001" in ids


def test_agent_fallback_auto_off_without_sensor(cfg, tmp_path):
    a = Agent(cfg, live=False, log_dir=str(tmp_path), state_dir="", start_ts=1000.0)
    assert a._priv_fallback_active() is False

"""Kiểm tra các tối ưu hiệu năng giữ nguyên ngữ nghĩa so với cài đặt "ngây thơ"."""
import fnmatch
import random

from ztagent.detectors import PortScan
from ztagent.events import classify_ip
from ztagent.util import compile_globs, glob_any


def _naive_glob_any(value, patterns):
    if not value:
        return False
    for p in patterns:
        if any(c in p for c in "*?["):
            if fnmatch.fnmatchcase(value, p):
                return True
        elif value == p:
            return True
    return False


def test_compile_globs_matches_fnmatch():
    rnd = random.Random(7)
    alphabet = "ab/.-_*?[]x"
    values = ["", "a", "ab", "/etc/shadow", "/etc/sha", "x.so", "[x", "a*b", "nc", "ncat",
              "python3", "python3.12", "/tmp/.x", "/var/tmp/a b"]
    pattern_sets = [
        ["nc", "ncat", "python3*"], ["/etc/sha*", "/tmp/.*"], ["*"], ["?"], ["[ab]*"],
        ["[!a]*", "x.so"], ["a*b", "a"], [], ["exact-only"], ["*.so", "*.so.*"],
    ]
    for _ in range(200):
        pattern_sets.append(["".join(rnd.choice(alphabet) for _ in range(rnd.randint(1, 5)))
                             for _ in range(rnd.randint(1, 4))])
        values.append("".join(rnd.choice("ab/.-_x") for _ in range(rnd.randint(0, 6))))
    for pats in pattern_sets:
        try:
            m = compile_globs(pats)
        except Exception:   # mẫu [ ] không hợp lệ: fnmatch cũng có thể lỗi theo cách riêng
            continue
        for v in values:
            assert m(v) == _naive_glob_any(v, pats), (v, pats)
            assert glob_any(v, pats) == _naive_glob_any(v, pats), (v, pats)


def _naive_portscan(events, window, min_distinct):
    """Đếm số đích phân biệt trong cửa sổ cho từng sự kiện (cách tính cũ)."""
    out = []
    hist = []
    for t, a, p in events:
        hist.append((t, a, p))
        hist = [h for h in hist if t - h[0] <= window]
        out.append(len({(x, y) for _, x, y in hist}))
    return out


def test_portscan_incremental_equals_naive():
    rnd = random.Random(3)
    ps = PortScan({"window_seconds": 5, "min_distinct": 10**9, "lateral_min_hosts": 10**9})
    t = 0.0
    events = []
    for _ in range(2000):
        t += rnd.random() * 0.2
        events.append((t, f"10.0.0.{rnd.randint(1, 30)}", rnd.choice([22, 80, 443, 445, 8080])))
    expected = _naive_portscan(events, 5, 10**9)
    for (ts, a, p), exp in zip(events, expected):
        ps.process({"type": "connect", "pid": 42, "ts": ts, "daddr": a, "dport": p}, [])
        assert len(ps.hist[42][1]) == exp
        # tổng số host theo cổng ngang khớp với đếm trực tiếp trong cửa sổ
        for port, hosts in ps.hist[42][2].items():
            direct = {x for tt, x, y in events if y == port and ts - tt <= 5 and tt <= ts}
            assert set(hosts) == direct


def test_portscan_detects_scan_and_lateral():
    ps = PortScan({"window_seconds": 10, "min_distinct": 20, "lateral_min_hosts": 15})
    found = []
    for i in range(25):
        found += ps.process({"type": "connect", "pid": 7, "ts": 100 + i * 0.1,
                             "daddr": f"10.1.0.{i}", "dport": 22}, [])
    ids = [x.id for x in found]
    assert "DET-SCN" in ids and "DET-LAT" in ids


def test_classify_ip_cached_results_stable():
    for ip, want in [("127.0.0.1", "loopback"), ("10.1.2.3", "private"), ("8.8.8.8", "public"),
                     ("fe80::1", "linklocal"), ("224.0.0.1", "multicast"), ("", "unknown"),
                     ("not-an-ip", "unknown"), ("::ffff:10.0.0.1", "private")]:
        assert classify_ip(ip) == want
        assert classify_ip(ip) == want      # lần thứ hai lấy từ bộ nhớ đệm

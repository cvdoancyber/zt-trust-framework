#!/usr/bin/env python3
"""Đo thông lượng đường xử lý user space của ztagent (sự kiện/giây), không cần eBPF.

Sinh luồng sự kiện tổng hợp có cơ cấu gần với máy chủ web (đa số connect/open lành tính,
một phần exec), đẩy qua Agent.handle() và đo thời gian. Dùng để so sánh trước/sau tối ưu
và ước lượng giới hạn của tiến trình Python đơn luồng.

    python3 experiments/benchmark/pipeline_throughput.py --events 200000 [--profile]
"""
import argparse
import cProfile
import io
import json
import os
import pstats
import random
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "agent"))

from ztagent.agent import Agent          # noqa: E402
from ztagent.config import load_config   # noqa: E402

MIX = [("connect", 0.60), ("open", 0.25), ("exec", 0.10), ("unlink", 0.03), ("rename", 0.02)]


def gen(n, seed=7, t0=1_800_000_000.0):
    rnd = random.Random(seed)
    names = ["nginx", "php-fpm8.1", "python3", "curl", "systemd", "cron", "sshd"]
    paths = ["/etc/hosts", "/etc/nsswitch.conf", "/var/log/nginx/access.log",
             "/etc/ssl/certs/ca.pem", "/etc/cron.d/zt", "/tmp/x"]
    kinds, weights = zip(*MIX)
    out = []
    t = t0
    for i in range(n):
        t += 0.0005
        k = rnd.choices(kinds, weights)[0]
        pid = 1000 + rnd.randrange(400)
        name = rnd.choice(names)
        ev = {"type": k, "ts": t, "pid": pid, "ppid": 1, "uid": 33, "euid": 33, "comm": name,
              "name": name}
        if k == "connect":
            ev.update(family=2, daddr=f"10.0.{rnd.randrange(4)}.{rnd.randrange(250)}",
                      dport=rnd.choice([80, 443, 5432, 6379]))
        elif k == "open":
            ev.update(path=rnd.choice(paths), flags=0)
        elif k == "exec":
            ev.update(exe="/usr/bin/" + name, cmdline=name + " -x")
        else:
            ev.update(path=rnd.choice(paths), path2="/tmp/y")
        out.append(ev)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--events", type=int, default=200000)
    ap.add_argument("--scorer", default="", help="binary | rarity (mặc định theo YAML)")
    ap.add_argument("--no-window", action="store_true", help="tắt điểm bất thường theo cửa sổ")
    ap.add_argument("--profile", action="store_true")
    ap.add_argument("--json", default="")
    a = ap.parse_args()
    cfg = load_config(os.path.join(HERE, "..", "..", "agent", "config", "ztagent.yaml"), [])
    cfg["agent"]["rules_paths"] = [os.path.join(HERE, "..", "..", "agent", "rules")]
    cfg["baseline"]["learning_hours"] = 0
    if a.scorer:
        cfg["baseline"]["scorer"] = a.scorer
    if a.no_window:
        cfg["baseline"]["window"]["enabled"] = False
    evs = gen(a.events)
    with tempfile.TemporaryDirectory() as d:
        agent = Agent(cfg, live=False, log_dir=d, state_dir="", start_ts=evs[0]["ts"])
        agent.start(evs[0]["ts"])
        prof = cProfile.Profile() if a.profile else None
        t0 = time.perf_counter()
        if prof:
            prof.enable()
        for ev in evs:
            agent.handle(ev)
        if prof:
            prof.disable()
        dt = time.perf_counter() - t0
    rate = a.events / dt
    res = {"events": a.events, "seconds": round(dt, 3), "events_per_second": round(rate),
           "python": sys.version.split()[0], "cpu": os.cpu_count()}
    print(json.dumps(res, ensure_ascii=False))
    if prof:
        s = io.StringIO()
        pstats.Stats(prof, stream=s).sort_stats("cumulative").print_stats(18)
        print(s.getvalue())
    if a.json:
        with open(a.json, "w") as fh:
            json.dump(res, fh)


if __name__ == "__main__":
    main()

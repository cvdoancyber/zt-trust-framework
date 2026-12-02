#!/usr/bin/env python3
"""Lấy mẫu CPU (%) và bộ nhớ RSS (MiB) của một tiến trình theo chu kỳ.
    python3 collect_metrics.py --pid $(pidof -s auditd) --interval 1 --out cpu.csv --duration 120
CPU% = (utime+stime) / số tick mỗi giây / khoảng thời gian * 100 (100% = một lõi).
"""
import argparse, csv, os, time

def sample(pid):
    with open(f"/proc/{pid}/stat") as fh:
        f = fh.read().rsplit(")", 1)[1].split()
    ticks = int(f[11]) + int(f[12])            # utime + stime
    rss_pages = int(f[21])
    return ticks, rss_pages * os.sysconf("SC_PAGE_SIZE") / 2**20

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pid", type=int, required=True)
    ap.add_argument("--interval", type=float, default=1.0)
    ap.add_argument("--duration", type=float, default=60)
    ap.add_argument("--out", required=True)
    ap.add_argument("--label", default="")
    a = ap.parse_args()
    hz = os.sysconf("SC_CLK_TCK")
    prev_t, prev_ticks = time.time(), sample(a.pid)[0]
    end = prev_t + a.duration
    with open(a.out, "a", newline="") as fh:
        w = csv.writer(fh)
        if fh.tell() == 0:
            w.writerow(["label", "ts", "cpu_percent", "rss_mib"])
        while time.time() < end:
            time.sleep(a.interval)
            try:
                ticks, rss = sample(a.pid)
            except OSError:
                break
            t = time.time()
            cpu = (ticks - prev_ticks) / hz / (t - prev_t) * 100
            w.writerow([a.label, round(t, 3), round(cpu, 2), round(rss, 2)])
            prev_t, prev_ticks = t, ticks

if __name__ == "__main__":
    main()

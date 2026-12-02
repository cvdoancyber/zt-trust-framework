"""Giao diện dòng lệnh của ztagent.

    python3 -m ztagent run     -c /etc/ztagent/ztagent.yaml        # chạy thật (root + eBPF)
    python3 -m ztagent replay  -c cfg.yaml events.jsonl --out out/  # chạy trên dữ liệu ghi sẵn
    python3 -m ztagent check                                         # kiểm tra môi trường
    python3 -m ztagent status                                        # hỏi API cục bộ
    python3 -m ztagent ack --entity host                             # SOC xác nhận sự cố
    python3 -m ztagent lint-rules -r rules/                          # kiểm tra cú pháp rule
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import platform
import signal
import sys
import threading
import urllib.error
import urllib.request

from . import __version__
from .config import load_config


def _setup_logging(verbose: bool):
    logging.basicConfig(level=logging.DEBUG if verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")


def _read_token(path: str) -> str | None:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read().strip() or None
    except OSError:
        return None


def cmd_run(args):
    cfg = load_config(args.config, args.set)
    if args.rules:
        cfg["agent"]["rules_paths"] = args.rules
    if os.geteuid() != 0:
        print("ztagent run cần quyền root (nạp chương trình eBPF).", file=sys.stderr)
        return 2
    from .agent import Agent
    from .sensor_bcc import BccSensor
    agent = Agent(cfg, live=True)
    sensor = BccSensor(cfg)
    stop = threading.Event()

    def _stop(signum, frame):
        logging.getLogger("ztagent").info("nhận tín hiệu %s, đang dừng...", signum)
        stop.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    api = None
    if cfg["api"]["enabled"]:
        from .api import ApiServer
        api = ApiServer(agent, cfg["api"]["listen"], cfg["api"]["port"],
                        _read_token(cfg["api"]["token_file"]))
        api.start()
    try:
        agent.run_live(sensor, stop)
    finally:
        if api:
            api.stop()
    return 0


def cmd_replay(args):
    cfg = load_config(args.config, args.set)
    if args.rules:
        cfg["agent"]["rules_paths"] = args.rules
    cfg["output"]["stdout"] = bool(args.stdout)
    cfg["response"]["dry_run"] = True              # replay không bao giờ thực thi phản ứng
    from .agent import Agent
    from .sensor_replay import read_events
    os.makedirs(args.out, exist_ok=True)
    events = read_events(args.events)
    start_ts = float(events[0]["ts"]) if events else None
    if args.learned_baseline:
        cfg["baseline"]["learning_hours"] = 0
    agent = Agent(cfg, live=False, log_dir=args.out, state_dir=args.state,
                  start_ts=start_ts)                 # state "" = không đọc/ghi trạng thái hệ thống
    stats = agent.run_replay(events, tail_seconds=args.tail_minutes * 60.0)
    snap = agent.trust.snapshot(float(events[-1]["ts"]) if events else 0.0)
    summary = {"events": stats["events"], "alerts": stats["alerts"],
               "trust_changes": stats["trust_changes"], "by_type": stats["by_type"],
               "final_host": snap["host"], "output": os.path.join(args.out,
                                                                   cfg["output"]["alerts_file"])}
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


def cmd_check(args):
    ok = True
    print(f"ztagent {__version__}")
    rel = platform.release()
    print(f"- Nhân: {rel}")
    try:
        major, minor = (int(x) for x in rel.split(".")[:2])
        good = (major, minor) >= (5, 8)
    except ValueError:
        good = False
    print(f"  {'OK' if good else 'LỖI'}: cần >= 5.8 cho BPF ring buffer")
    ok &= good
    hdr = f"/lib/modules/{rel}/build"
    has_hdr = os.path.isdir(hdr)
    print(f"- Kernel headers ({hdr}): {'OK' if has_hdr else 'THIẾU -> apt install linux-headers-' + rel}")
    ok &= has_hdr
    print(f"- BTF (/sys/kernel/btf/vmlinux): {'có' if os.path.exists('/sys/kernel/btf/vmlinux') else 'không'}")
    try:
        from bcc import BPF  # noqa
        print("- BCC (python3-bpfcc): OK")
        from .sensor_bcc import available_tracepoints
        feats = available_tracepoints(BPF)
        miss = [k for k, v in feats.items() if not v]
        print(f"- Tracepoint khả dụng: {sum(feats.values())}/{len(feats)}"
              + (f" (thiếu: {', '.join(miss)})" if miss else ""))
    except ImportError:
        print("- BCC: THIẾU -> apt install python3-bpfcc bpfcc-tools (dùng /usr/bin/python3)")
        ok = False
    try:
        import yaml  # noqa
        print("- PyYAML: OK")
    except ImportError:
        print("- PyYAML: THIẾU -> apt install python3-yaml")
        ok = False
    print(f"- Quyền root: {'có' if os.geteuid() == 0 else 'không (cần khi chạy thật)'}")
    print(f"- nftables: {'có' if any(os.access(os.path.join(p, 'nft'), os.X_OK) for p in os.environ.get('PATH', '').split(':')) else 'không (cần cho phản ứng mạng)'}")
    print("KẾT LUẬN:", "sẵn sàng" if ok else "cần khắc phục các mục ở trên")
    return 0 if ok else 1


def _api(url: str, data: dict | None = None):
    req = urllib.request.Request(url, data=json.dumps(data).encode() if data else None,
                                 headers={"Content-Type": "application/json"},
                                 method="POST" if data else "GET")
    try:
        with urllib.request.urlopen(req, timeout=3) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def cmd_status(args):
    code, body = _api(f"{args.url}/{args.what}")
    print(json.dumps(body, ensure_ascii=False, indent=2))
    return 0 if code == 200 else 1


def cmd_ack(args):
    cfg = load_config(args.config)
    token = _read_token(cfg["api"]["token_file"])
    code, body = _api(f"{args.url}/ack", {"entity": args.entity, "id": args.id,
                                          "full": args.full, "token": token or ""})
    print(json.dumps(body, ensure_ascii=False, indent=2))
    return 0 if code == 200 else 1


def cmd_lint(args):
    from .rules import RuleEngine
    eng = RuleEngine()
    files = eng.load_paths(args.rules)
    by_tactic = {}
    for r in eng.rules:
        by_tactic[r.tactic] = by_tactic.get(r.tactic, 0) + 1
    print(f"OK: {len(eng.rules)} rule từ {len(files)} tệp")
    for k, v in sorted(by_tactic.items()):
        print(f"  {k or '(không)'}: {v}")
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="ztagent", description="Đánh giá độ tin cậy liên tục (Zero Trust) cho Linux")
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="chạy agent với cảm biến eBPF")
    r.add_argument("-c", "--config", default="/etc/ztagent/ztagent.yaml")
    r.add_argument("-r", "--rules", nargs="*")
    r.add_argument("--set", action="append", default=[], help="ghi đè khóa=giá_trị")
    r.set_defaults(func=cmd_run)

    rp = sub.add_parser("replay", help="chạy trên tệp sự kiện NDJSON")
    rp.add_argument("events")
    rp.add_argument("-c", "--config")
    rp.add_argument("-r", "--rules", nargs="*")
    rp.add_argument("--out", default="replay-out")
    rp.add_argument("--state", default="", help="thư mục trạng thái (baseline); trống = không lưu")
    rp.add_argument("--tail-minutes", type=float, default=0.0,
                    help="tiếp tục chạy đồng hồ sau sự kiện cuối để quan sát hồi phục")
    rp.add_argument("--learned-baseline", action="store_true",
                    help="bỏ pha huấn luyện baseline (dùng baseline đã nạp từ --state)")
    rp.add_argument("--set", action="append", default=[])
    rp.add_argument("--stdout", action="store_true")
    rp.set_defaults(func=cmd_replay)

    c = sub.add_parser("check", help="kiểm tra điều kiện môi trường")
    c.set_defaults(func=cmd_check)

    s = sub.add_parser("status", help="truy vấn API cục bộ")
    s.add_argument("what", nargs="?", default="trust", choices=["trust", "health"])
    s.add_argument("--url", default="http://127.0.0.1:8787")
    s.set_defaults(func=cmd_status)

    a = sub.add_parser("ack", help="SOC xác nhận sự cố, xóa rủi ro bền vững")
    a.add_argument("--entity", default="host", choices=["host", "user", "process"])
    a.add_argument("--id", default="")
    a.add_argument("--full", action="store_true", help="xóa cả rủi ro tạm thời")
    a.add_argument("-c", "--config", default="/etc/ztagent/ztagent.yaml")
    a.add_argument("--url", default="http://127.0.0.1:8787")
    a.set_defaults(func=cmd_ack)

    lr = sub.add_parser("lint-rules", help="kiểm tra tệp rule")
    lr.add_argument("-r", "--rules", nargs="+", required=True)
    lr.set_defaults(func=cmd_lint)

    args = p.parse_args(argv)
    _setup_logging(args.verbose)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())

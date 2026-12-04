"""Giao diện dòng lệnh của ztagent.

    python3 -m ztagent run     -c /etc/ztagent/ztagent.yaml        # chạy thật (root + eBPF)
    python3 -m ztagent replay  -c cfg.yaml events.jsonl --out out/  # chạy trên dữ liệu ghi sẵn
    python3 -m ztagent check [--load]                                # kiểm tra môi trường (và thử nạp eBPF)
    python3 -m ztagent selftest [--backend native] [--out r.json]    # kiểm chứng từng cảm biến trên nhân thật
    python3 -m ztagent build-bpf                                     # biên dịch sensors.bpf.o (CO-RE, cần clang)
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


def make_sensor(cfg: dict):
    """Chọn backend cảm biến: BCC nếu có (hoặc bị ép), ngược lại native (CO-RE)."""
    backend = str(cfg["sensor"].get("backend", "auto"))
    log = logging.getLogger("ztagent")
    if backend in ("auto", "bcc"):
        try:
            from .sensor_bcc import BccSensor
            return BccSensor(cfg)
        except RuntimeError as exc:
            if backend == "bcc":
                raise
            log.info("BCC không khả dụng (%s); dùng backend native", str(exc).splitlines()[0])
    from .sensor_native import NativeSensor
    return NativeSensor(cfg)


def cmd_run(args):
    cfg = load_config(args.config, args.set)
    if args.rules:
        cfg["agent"]["rules_paths"] = args.rules
    if os.geteuid() != 0:
        print("ztagent run cần quyền root (nạp chương trình eBPF).", file=sys.stderr)
        return 2
    from .agent import Agent
    agent = Agent(cfg, live=True)
    sensor = make_sensor(cfg)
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
    from . import bpfload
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
    caps = bpfload.feature_probe()
    print(f"- BTF (/sys/kernel/btf/vmlinux): {'có' if caps['btf'] else 'không'} "
          f"(backend native và fentry cần BTF)")
    print(f"- tracefs: {'đã mount' if caps['tracefs'] else 'chưa mount (native tự mount khi chạy)'}")
    print(f"- kprobe PMU: {'có' if caps['kprobe_pmu'] else 'không (commit_creds dùng fentry hoặc DET-PRV)'}")
    print(f"- BPF LSM đang bật: {'có' if caps['bpf_lsm'] else 'không'}")
    have_bcc = False
    try:
        from bcc import BPF  # noqa
        have_bcc = True
        print("- BCC (python3-bpfcc): OK")
        from .sensor_bcc import available_tracepoints
        feats = available_tracepoints(BPF)
        miss = [k for k, v in feats.items() if not v]
        print(f"  probe khả dụng: {sum(feats.values())}/{len(feats)}"
              + (f" (thiếu: {', '.join(miss)})" if miss else ""))
        hdr = f"/lib/modules/{rel}/build"
        print(f"  kernel headers ({hdr}): {'OK' if os.path.isdir(hdr) else 'THIẾU'}")
    except ImportError:
        print("- BCC: không có (dùng backend native)")
    from .sensor_native import OBJ
    have_obj = os.path.exists(OBJ)
    print(f"- Đối tượng native ({OBJ}): {'có' if have_obj else 'chưa có -> ztagent build-bpf'}")
    if not have_bcc and not (caps["btf"] and have_obj):
        ok = False
        print("  LỖI: không có backend khả dụng (cần BCC + headers, hoặc BTF + sensors.bpf.o)")
    try:
        import yaml  # noqa
        print("- PyYAML: OK")
    except ImportError:
        print("- PyYAML: THIẾU -> apt install python3-yaml")
        ok = False
    print(f"- Quyền root: {'có' if os.geteuid() == 0 else 'không (cần khi chạy thật)'}")
    print(f"- nftables: {'có' if any(os.access(os.path.join(p, 'nft'), os.X_OK) for p in os.environ.get('PATH', '').split(':')) else 'không (cần cho phản ứng mạng)'}")
    if getattr(args, "load", False) and os.geteuid() == 0 and have_obj and caps["btf"]:
        from .sensor_native import ensure_tracefs
        ensure_tracefs()
        o = bpfload.BPFObject(OBJ)
        o.create_maps()
        n_ok = 0
        for name, p in o.programs.items():
            if p.kind == "tracepoint":
                cat, _, ev = p.target.partition("/")
                if bpfload.tracepoint_id(cat, ev) is None:
                    print(f"  {name}: không có tracepoint")
                    continue
            r = o.load_and_attach(p)
            n_ok += r
            print(f"  {name}: {p.status}" + ("" if r else f" - {p.error.splitlines()[0]}"))
        print(f"- Nạp thử qua verifier: {n_ok}/{len(o.programs)} chương trình; CO-RE {o.core_stats}")
        o.close()
    print("KẾT LUẬN:", "sẵn sàng" if ok else "cần khắc phục các mục ở trên")
    return 0 if ok else 1


def cmd_build_bpf(args):
    from .sensor_native import build_object, OBJ
    if args.regen_header:
        import subprocess as sp
        gen = os.path.join(os.path.dirname(__file__), "..", "tools", "gen_vmlinux_zt.py")
        sp.run([sys.executable, gen], check=True)
    out = build_object(args.out or OBJ)
    print("đã biên dịch", out)
    return 0


def cmd_selftest(args):
    if os.geteuid() != 0:
        print("selftest cần quyền root.", file=sys.stderr)
        return 2
    cfg = load_config(args.config, args.set)
    from . import selftest
    return selftest.run(cfg, backend=args.backend, out=args.out)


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
    if eng.override_log:
        print(f"Override ({len(eng.override_log)}):")
        for line in eng.override_log:
            print(f"  {line}")
    return 0


def _rule_engine(paths):
    from .rules import RuleEngine
    eng = RuleEngine()
    eng.load_paths(paths)
    return eng


def cmd_calibrate(args):
    """Hiệu chỉnh trọng số rule (MAP noisy-OR) từ cảnh báo có nhãn."""
    from . import calib
    eng = _rule_engine(args.rules)
    prior = eng.weights()
    windows = calib.load_windows(args.windows) if args.windows else []
    views = []
    for paths, default in ((args.benign, 0), (args.malicious, 1), (args.mixed, None)):
        for v in calib.iter_alerts(paths or []):
            v["_default"] = default
            views.append(v)
    samples = calib.build_samples(views, lambda v: calib.label_for(v, windows, v["_default"]),
                                  set(prior))
    pos = sum(s.y for s in samples)
    print(f"Mẫu: {len(samples)} (độc hại {pos}, lành tính {len(samples) - pos}); "
          f"rule có thể hiệu chỉnh: {len(prior)}")
    if not samples:
        print("Không có mẫu có nhãn — kiểm tra --benign/--malicious/--windows")
        return 1
    cv = {}
    kappa = args.kappa
    if kappa == "auto":
        cv = calib.cross_validate(samples, prior, k=args.folds)
        kappa = cv["best_kappa"]
        print(f"Kiểm định chéo {args.folds}-fold, log-loss giữ lại: {cv['heldout_log_loss']} "
              f"(trọng số chuyên gia: {cv['prior_heldout_log_loss']}) -> kappa={kappa}")
    res = calib.fit_map(samples, prior, kappa=float(kappa))
    res.cv = cv
    print(f"Trên dữ liệu huấn luyện: chuyên gia {res.metrics['prior']} -> hiệu chỉnh {res.metrics['fitted']}")
    changed = sorted(((r, prior.get(r, 0.5), res.weights[r], res.support[r]) for r in res.support),
                     key=lambda x: -abs(x[2] - x[1]))
    for rid, w0, w, (np_, nn) in changed[:args.show]:
        print(f"  {rid:<12} w0={w0:.2f} -> w={w:.2f}  (độc hại {np_}, lành tính {nn})")
    text = calib.overlay_yaml(res, min_support=args.min_support,
                              note=f"Mẫu: {len(samples)}.")
    if args.out:
        calib.write_text(args.out, text)
        print(f"Đã ghi overlay: {args.out}")
    else:
        print(text)
    if args.report:
        calib.write_text(args.report, json.dumps({
            "samples": len(samples), "positives": pos, "kappa": res.kappa,
            "iterations": res.iterations, "metrics": res.metrics, "cv": res.cv,
            "weights": {r: {"prior": prior.get(r), "fitted": res.weights[r],
                            "support": res.support[r]} for r in res.support}},
            ensure_ascii=False, indent=2))
    return 0


def cmd_suggest_exceptions(args):
    """Đề xuất ngoại lệ (except_add) từ cảnh báo của giai đoạn học lành tính."""
    from . import calib
    weights = _rule_engine(args.rules).weights() if args.rules else {}
    sugg = calib.suggest_exceptions(calib.iter_alerts(args.alerts), weights,
                                    min_count=args.min_count)
    text = calib.exceptions_yaml(sugg)
    print(f"{len(sugg)} đề xuất (ngưỡng {args.min_count} lần)", file=sys.stderr)
    if args.out:
        calib.write_text(args.out, text)
        print(f"Đã ghi: {args.out}", file=sys.stderr)
    else:
        print(text)
    return 0


def cmd_verify_log(args):
    """Kiểm tra chuỗi HMAC của alerts.json (các tệp theo thứ tự cũ -> mới)."""
    from .integrity import read_key, verify
    rep = verify(args.files, read_key(args.key_file), args.prev or None)
    if args.json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
    else:
        print(f"{'HỢP LỆ' if rep['ok'] else 'KHÔNG HỢP LỆ'}: {rep['records']} bản ghi có chuỗi, "
              f"{rep['unsealed']} bản ghi không có chuỗi, {len(rep['epochs'])} epoch, "
              f"{rep['error_count']} lỗi")
        for e in rep["epochs"]:
            extra = f" (tiếp nối từ seq={e['resumed_at_seq']})" if "resumed_at_seq" in e else ""
            print(f"  epoch {e['epoch']} bắt đầu tại {e['file']}:{e['line']}{extra}")
        for e in rep["errors"][:20]:
            print(f"  LỖI {e.get('file')}:{e.get('line')} seq={e.get('seq')}: {e['error']}")
        last = rep["last"]
        print(f"  cuối chuỗi: epoch={last['epoch']} seq={last['seq']} mac={last['mac']}")
    return 0 if rep["ok"] else 1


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
    c.add_argument("--load", action="store_true", help="thử nạp mọi chương trình eBPF native")
    c.set_defaults(func=cmd_check)

    st = sub.add_parser("selftest", help="kiểm chứng từng cảm biến eBPF trên nhân thật")
    st.add_argument("-c", "--config")
    st.add_argument("--backend", default="auto", choices=["auto", "bcc", "native"])
    st.add_argument("--out", default="", help="ghi báo cáo JSON")
    st.add_argument("--set", action="append", default=[])
    st.set_defaults(func=cmd_selftest)

    bb = sub.add_parser("build-bpf", help="biên dịch sensors.bpf.o (CO-RE) bằng clang")
    bb.add_argument("--out", default="")
    bb.add_argument("--regen-header", action="store_true",
                    help="sinh lại vmlinux_zt.h từ BTF của nhân đang chạy")
    bb.set_defaults(func=cmd_build_bpf)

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

    cb = sub.add_parser("calibrate", help="hiệu chỉnh trọng số rule từ cảnh báo có nhãn (MAP)")
    cb.add_argument("-r", "--rules", nargs="+", required=True, help="tệp/thư mục rule (kể cả rules.d)")
    cb.add_argument("--benign", nargs="*", default=[], help="alerts.json của giai đoạn lành tính")
    cb.add_argument("--malicious", nargs="*", default=[], help="alerts.json của kịch bản tấn công")
    cb.add_argument("--mixed", nargs="*", default=[], help="alerts.json gán nhãn bằng --windows")
    cb.add_argument("--windows", default="", help="CSV start,end,label[,host] hoặc zt-groundtruth.jsonl")
    cb.add_argument("--kappa", default="auto", help="độ mạnh tiên nghiệm (số) hoặc auto")
    cb.add_argument("--folds", type=int, default=5)
    cb.add_argument("--min-support", type=int, default=5)
    cb.add_argument("--show", type=int, default=15)
    cb.add_argument("--out", default="", help="tệp overlay YAML (vd rules.d/50-calibrated.yaml)")
    cb.add_argument("--report", default="", help="báo cáo JSON")
    cb.set_defaults(func=cmd_calibrate)

    se = sub.add_parser("suggest-exceptions", help="đề xuất ngoại lệ từ giai đoạn học")
    se.add_argument("alerts", nargs="+")
    se.add_argument("-r", "--rules", nargs="*", default=[])
    se.add_argument("--min-count", type=int, default=20)
    se.add_argument("--out", default="")
    se.set_defaults(func=cmd_suggest_exceptions)

    vl = sub.add_parser("verify-log", help="kiểm tra chuỗi HMAC của nhật ký cảnh báo")
    vl.add_argument("files", nargs="+", help="tệp theo thứ tự cũ -> mới (alerts.json.2 alerts.json.1 alerts.json)")
    vl.add_argument("--key-file", default="/etc/ztagent/log.key")
    vl.add_argument("--prev", default="", help="MAC cuối của đoạn trước (khi kiểm tra tiếp nối)")
    vl.add_argument("--json", action="store_true")
    vl.set_defaults(func=cmd_verify_log)

    args = p.parse_args(argv)
    _setup_logging(args.verbose)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())

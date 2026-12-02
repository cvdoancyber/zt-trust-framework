#!/usr/bin/python3
"""Wazuh Active Response cho ztagent (giao thức JSON qua STDIN, Wazuh 4.2+).

Cài trên agent:
    install -o root -g wazuh -m 750 zt-response.py /var/ossec/active-response/bin/zt-response.py
Tùy chọn: /var/ossec/etc/zt-response.json  {"admin_cidrs": ["192.168.56.0/24"], "dry_run": false}

Chế độ (extra_args[0]):
    isolate : nftables chặn mọi lưu lượng trừ loopback, Wazuh manager và dải quản trị;
              lệnh "delete" (khi hết timeout) gỡ bảng nftables.
    kill    : SIGKILL cây tiến trình nêu trong cảnh báo (kiểm tra tên để tránh PID tái sử dụng).
Luồng có trạng thái: đọc thông điệp -> gửi check_keys -> chờ continue/abort -> hành động.
"""
import datetime
import json
import os
import re
import signal
import subprocess
import sys

LOG_FILE = os.environ.get("ZT_AR_LOG", "/var/ossec/logs/active-responses.log")
OSSEC_CONF = os.environ.get("ZT_AR_OSSEC", "/var/ossec/etc/ossec.conf")
EXTRA_CONF = os.environ.get("ZT_AR_CONF", "/var/ossec/etc/zt-response.json")
TABLE = "zt_wazuh_isolate"


def log(msg):
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as fh:
            ts = datetime.datetime.now().strftime("%Y/%m/%d %H:%M:%S")
            fh.write(f"{ts} zt-response: {msg}\n")
    except OSError:
        pass


def read_msg():
    line = sys.stdin.readline()
    if not line:
        return None
    try:
        return json.loads(line)
    except ValueError:
        log(f"thông điệp không phải JSON: {line[:200]!r}")
        return None


def check_keys(keys):
    msg = {"version": 1, "origin": {"name": "zt-response", "module": "active-response"},
           "command": "check_keys", "parameters": {"keys": keys}}
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()
    resp = read_msg()
    return bool(resp) and resp.get("command") == "continue"


def load_extra():
    try:
        with open(EXTRA_CONF, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def manager_addresses():
    try:
        txt = open(OSSEC_CONF, "r", encoding="utf-8", errors="replace").read()
    except OSError:
        return []
    addrs = re.findall(r"<address>\s*([^<\s]+)\s*</address>", txt)
    out = []
    for a in addrs:
        if re.match(r"^[0-9a-fA-F:.]+(/\d+)?$", a):
            out.append(a)
        else:
            try:                                    # tên miền -> IP
                import socket
                out += sorted({ai[4][0] for ai in socket.getaddrinfo(a, None)})
            except OSError:
                log(f"không phân giải được {a}")
    return out


def nft(script, dry):
    if dry:
        log("[dry-run] nft -f -\n" + script)
        return True
    r = subprocess.run(["nft", "-f", "-"], input=script, text=True, capture_output=True)
    if r.returncode != 0:
        log(f"nft lỗi: {r.stderr.strip()}")
    return r.returncode == 0


def isolate(extra):
    mgr = manager_addresses()
    if not mgr:
        log("từ chối cô lập: không xác định được địa chỉ Wazuh manager (sẽ mất kênh quản trị)")
        return
    rules_in, rules_out = [], []
    for ip in mgr:
        fam = "ip6" if ":" in ip else "ip"
        rules_in.append(f"    {fam} saddr {ip} accept")
        rules_out.append(f"    {fam} daddr {ip} accept")
    for c in extra.get("admin_cidrs", []):
        fam = "ip6" if ":" in c else "ip"
        rules_in.append(f"    {fam} saddr {c} tcp dport 22 accept")
        rules_out.append(f"    {fam} daddr {c} tcp sport 22 accept")
    script = "\n".join([
        f"table inet {TABLE} {{",
        "  chain input {", "    type filter hook input priority -20; policy drop;",
        "    iifname \"lo\" accept", *rules_in, "  }",
        "  chain output {", "    type filter hook output priority -20; policy drop;",
        "    oifname \"lo\" accept", *rules_out, "  }", "}"]) + "\n"
    if nft(script, extra.get("dry_run", False)):
        log(f"đã cô lập nút (cho phép manager {mgr}, quản trị {extra.get('admin_cidrs', [])})")


def unisolate(extra):
    if extra.get("dry_run", False):
        log(f"[dry-run] nft delete table inet {TABLE}")
        return
    subprocess.run(["nft", "delete", "table", "inet", TABLE], capture_output=True)
    log("đã gỡ cô lập nút")


def kill_tree(data, extra):
    proc = data.get("process", {}) if isinstance(data, dict) else {}
    try:
        pid = int(proc.get("pid", 0))
    except (TypeError, ValueError):
        pid = 0
    name = str(proc.get("name", ""))[:15]
    if pid <= 1:
        log("không có pid hợp lệ trong cảnh báo")
        return
    try:
        comm = open(f"/proc/{pid}/comm", encoding="utf-8").read().strip()
    except OSError:
        log(f"tiến trình {pid} không còn tồn tại")
        return
    if name and comm != name and not name.startswith(comm):
        log(f"bỏ qua: pid {pid} hiện là '{comm}', không phải '{name}' (PID đã tái sử dụng?)")
        return
    if comm in ("systemd", "init", "sshd", "wazuh-agentd", "wazuh-execd"):
        log(f"bỏ qua tiến trình được bảo vệ {comm}")
        return
    children = {}
    for d in os.listdir("/proc"):
        if d.isdigit():
            try:
                st = open(f"/proc/{d}/stat", encoding="utf-8").read()
                ppid = int(st[st.rindex(")") + 2:].split()[1])
                children.setdefault(ppid, []).append(int(d))
            except (OSError, ValueError, IndexError):
                pass
    victims, stack = [], [pid]
    while stack:
        cur = stack.pop()
        victims.append(cur)
        stack.extend(children.get(cur, []))
    for v in reversed(victims):
        if extra.get("dry_run", False):
            log(f"[dry-run] kill -9 {v}")
            continue
        try:
            os.kill(v, signal.SIGKILL)
        except OSError:
            pass
    log(f"đã dừng cây tiến trình {victims} ({comm})")


def main():
    msg = read_msg()
    if not msg:
        return 1
    command = msg.get("command")
    params = msg.get("parameters", {}) or {}
    extra_args = params.get("extra_args") or ["isolate"]
    mode = extra_args[0]
    alert = params.get("alert", {}) or {}
    data = alert.get("data", {}) or {}
    agent_id = (alert.get("agent") or {}).get("id", "000")
    extra = load_extra()
    log(f"nhận lệnh {command} chế độ {mode} (rule {alert.get('rule', {}).get('id')})")

    if command == "add":
        key = f"isolate:{agent_id}" if mode == "isolate" else \
            f"kill:{(data.get('process') or {}).get('pid', '0')}"
        if not check_keys([key]):
            log(f"hủy (abort) cho khóa {key}: hành động đang hiệu lực")
            return 0
        if mode == "isolate":
            isolate(extra)
        elif mode == "kill":
            kill_tree(data, extra)
    elif command == "delete":
        if mode == "isolate":
            unisolate(extra)
    else:
        log(f"lệnh không hợp lệ: {command}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env bash
# =====================================================================
#  Đo overhead: baseline (không giám sát) vs auditd (rule tương đương) vs ztagent (eBPF)
#  sudo ./run_overhead.sh [REPEAT=10]
#  Kết quả: results/overhead.csv, results/agent_cpu.csv  -> phân tích: analyze_overhead.py
#  Yêu cầu: gcc, auditd (apt install auditd), ztagent đã cài; nên tắt các dịch vụ gây nhiễu,
#  cố định tần số CPU (cpupower frequency-set -g performance) và chạy trên VM không chia sẻ.
# =====================================================================
set -euo pipefail
[[ $(id -u) -eq 0 ]] || { echo "cần root"; exit 1; }
D="$(cd "$(dirname "$0")" && pwd)"
OUT="${OUT:-$D/results}"; mkdir -p "$OUT"
REPEAT="${REPEAT:-10}"
N_OPEN="${N_OPEN:-500000}"; N_EXEC="${N_EXEC:-5000}"; N_CONN="${N_CONN:-50000}"
gcc -O2 -pthread -o "$D/bench" "$D/bench.c"
CSV="$OUT/overhead.csv"
[[ -f "$CSV" ]] || echo "config,rep,mode,n,seconds,ops_per_s,ns_per_op" > "$CSV"

stop_all() {
    systemctl stop ztagent 2>/dev/null || true
    auditctl -D >/dev/null 2>&1 || true
    systemctl stop auditd 2>/dev/null || service auditd stop 2>/dev/null || true
    sleep 2
}

bench_round() {   # $1 = config
    local cfg="$1"
    for rep in $(seq 1 "$REPEAT"); do
        for spec in "stat:$N_OPEN" "open:$N_OPEN" "openw:$N_OPEN" "exec:$N_EXEC" "connect:$N_CONN"; do
            m="${spec%%:*}"; n="${spec##*:}"
            line=$("$D/bench" "$m" "$n")
            echo "$cfg,$rep,$line" >> "$CSV"
            echo "  [$cfg] lượt $rep: $line"
        done
    done
}

echo "== 1. baseline (không giám sát)"; stop_all; bench_round baseline

echo "== 2. auditd"; stop_all
systemctl start auditd; sleep 2
auditctl -R "$D/auditd-zt-compare.rules" >/dev/null
APID=$(pidof -s auditd)
python3 "$D/collect_metrics.py" --pid "$APID" --label auditd --duration 100000 --out "$OUT/agent_cpu.csv" &
MPID=$!
bench_round auditd
kill "$MPID" 2>/dev/null || true
auditctl -l | wc -l | xargs echo "   số rule auditd đã nạp:"
stop_all

echo "== 3. ztagent (eBPF)"; systemctl start ztagent
for i in $(seq 1 60); do  # chờ BCC biên dịch xong
    grep -q '"status":"started"' /var/log/ztagent/alerts.json 2>/dev/null && break; sleep 1
done
sleep 5
ZPID=$(systemctl show -p MainPID --value ztagent)
python3 "$D/collect_metrics.py" --pid "$ZPID" --label ztagent --duration 100000 --out "$OUT/agent_cpu.csv" &
MPID=$!
bench_round ztagent
kill "$MPID" 2>/dev/null || true
ztagent status health | grep -E '"(dropped|submitted|events)"' || true
stop_all
echo "Xong. Phân tích: python3 $D/analyze_overhead.py --dir $OUT"

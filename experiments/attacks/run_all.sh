#!/usr/bin/env bash
# Chạy toàn bộ kịch bản theo thứ tự, mỗi kịch bản cách nhau GAP giây; lặp REPEAT lần.
#   sudo ZT_LAB=1 REPEAT=5 GAP=60 ./run_all.sh
. "$(dirname "$0")/common.sh"; require_lab
D="$(cd "$(dirname "$0")" && pwd)"
REPEAT="${REPEAT:-1}"; GAP="${GAP:-45}"
SCRIPTS=(T1003.008_shadow_read.sh T1059.004_reverse_shell.sh T1105_download_exec.sh
         T1505.003_webshell_sim.sh T1548.001_suid.sh T1053.003_cron.sh T1098.004_ssh_keys.sh
         T1620_memfd_exec.py T1055.008_ptrace.py T1046_port_scan.py T1070.002_log_clear.sh
         T1070.003_history.sh T1547.006_kmod.sh T1562.001_tamper.sh T1136.001_account.sh
         T1543.002_systemd.sh T1574.006_preload.sh)
for r in $(seq 1 "$REPEAT"); do
    echo "===== lượt $r/$REPEAT ====="
    for s in "${SCRIPTS[@]}"; do
        if [[ "$s" == *.py ]]; then python3 "$D/$s"; else bash "$D/$s"; fi
        sleep "$GAP"
    done
done
echo "Ground truth: $GT_FILE"

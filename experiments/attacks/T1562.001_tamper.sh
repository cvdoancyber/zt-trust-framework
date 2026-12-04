#!/usr/bin/env bash
# T1562.001 - gửi tín hiệu (vô hại: SIGCONT) tới tiến trình ztagent đang được bảo vệ
. "$(dirname "$0")/common.sh"; require_lab
PID="${ZTAGENT_PID:-$(systemctl show -p MainPID --value ztagent 2>/dev/null)}"   # ZTAGENT_PID: lab không có systemd
[[ -n "$PID" && "$PID" != "0" ]] || { echo "ztagent không chạy"; exit 0; }
step T1562.001 "kill -CONT $PID (tiến trình bảo mật được bảo vệ)"
t0=$(now)
kill -CONT "$PID"
gt T1562.001 tamper "$t0" "$(now)"

#!/usr/bin/env bash
# T1543.002 - tạo unit systemd duy trì truy cập rồi xóa (không enable)
. "$(dirname "$0")/common.sh"; require_lab
step T1543.002 "ghi /etc/systemd/system/zt-test.service"
t0=$(now)
printf '[Service]\nExecStart=/bin/true\n' > /etc/systemd/system/zt-test.service
gt T1543.002 systemd "$t0" "$(now)"
sleep 1; rm -f /etc/systemd/system/zt-test.service

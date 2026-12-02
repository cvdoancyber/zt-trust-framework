#!/usr/bin/env bash
# T1053.003 - tạo tác vụ cron duy trì truy cập rồi xóa
. "$(dirname "$0")/common.sh"; require_lab
step T1053.003 "ghi /etc/cron.d/zt-test"
t0=$(now)
echo '* * * * * root /bin/true # zt-test' > /etc/cron.d/zt-test
gt T1053.003 cron "$t0" "$(now)"
sleep 1; rm -f /etc/cron.d/zt-test

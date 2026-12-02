#!/usr/bin/env bash
# T1070.002 - làm rỗng rồi xóa một tệp nhật ký thử nghiệm trong /var/log
. "$(dirname "$0")/common.sh"; require_lab
logger -t zt-test "tạo dữ liệu"; cp /etc/hostname /var/log/zt-test.log
step T1070.002 "truncate + rm /var/log/zt-test.log"
t0=$(now)
: > /var/log/zt-test.log
rm -f /var/log/zt-test.log
gt T1070.002 log_clear "$t0" "$(now)"

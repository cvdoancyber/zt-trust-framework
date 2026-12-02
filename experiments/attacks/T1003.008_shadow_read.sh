#!/usr/bin/env bash
# T1003.008 - đọc /etc/shadow bằng tiến trình không thuộc danh sách tin cậy (python3)
. "$(dirname "$0")/common.sh"; require_lab
step T1003.008 "đọc /etc/shadow bằng python3"
t0=$(now)
python3 -c "open('/etc/shadow').read()" >/dev/null
gt T1003.008 shadow_read "$t0" "$(now)"

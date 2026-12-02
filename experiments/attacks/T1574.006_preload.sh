#!/usr/bin/env bash
# T1574.006 - tạo tệp /etc/ld.so.preload RỖNG rồi xóa ngay (không nạp thư viện nào)
. "$(dirname "$0")/common.sh"; require_lab
if [[ -e /etc/ld.so.preload ]]; then echo "bỏ qua: /etc/ld.so.preload đã tồn tại"; exit 0; fi
step T1574.006 "touch /etc/ld.so.preload"
t0=$(now)
: > /etc/ld.so.preload
gt T1574.006 preload "$t0" "$(now)"
rm -f /etc/ld.so.preload

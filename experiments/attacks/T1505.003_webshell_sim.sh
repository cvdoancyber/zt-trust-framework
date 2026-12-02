#!/usr/bin/env bash
# T1505.003 - mô phỏng web shell: tiến trình mang tên "nginx" (symlink tới bash) chạy lệnh
# trinh sát dưới tài khoản www-data -> rule ZT-EXE-001/002 và bộ phát hiện DET-DSC.
. "$(dirname "$0")/common.sh"; require_lab
ln -sf /bin/bash "$LAB_DIR/nginx"
id www-data >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin www-data
step T1505.003 "nginx(giả) -> sh -c 'id; uname -a; cat /etc/passwd; hostname; ps aux'"
t0=$(now)
runuser -u www-data -- "$LAB_DIR/nginx" -c 'sh -c "id; uname -a; cat /etc/passwd; hostname; ps aux" >/dev/null'
gt T1505.003 webshell "$t0" "$(now)"

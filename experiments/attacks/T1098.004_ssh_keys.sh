#!/usr/bin/env bash
# T1098.004 - thêm khóa vào authorized_keys của tài khoản thử nghiệm ztlab
. "$(dirname "$0")/common.sh"; require_lab
if ! id ztlab >/dev/null 2>&1; then
    useradd -m -s /bin/bash ztlab
    echo "chờ 15 s để ztagent cập nhật danh sách thư mục home..."; sleep 15
fi
H=$(getent passwd ztlab | cut -d: -f6)
mkdir -p "$H/.ssh"
step T1098.004 "ghi $H/.ssh/authorized_keys"
t0=$(now)
echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIZtLabTestKeyOnlyForLabUseDoNotTrust zt-test" >> "$H/.ssh/authorized_keys"
gt T1098.004 ssh_keys "$t0" "$(now)"
sed -i '/zt-test$/d' "$H/.ssh/authorized_keys"

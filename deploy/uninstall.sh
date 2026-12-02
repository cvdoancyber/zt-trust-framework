#!/usr/bin/env bash
# Gỡ ztagent. Dùng: sudo ./deploy/uninstall.sh [--purge]   (--purge: xóa cả cấu hình, log, baseline)
set -euo pipefail
[[ $(id -u) -eq 0 ]] || { echo "cần chạy bằng root"; exit 1; }
systemctl disable --now ztagent 2>/dev/null || true
rm -f /etc/systemd/system/ztagent.service /usr/local/bin/ztagent /usr/local/sbin/zt-pam-check
systemctl daemon-reload
nft delete table inet zt 2>/dev/null || true
nft delete table inet zt_isolate 2>/dev/null || true
rm -rf /opt/ztagent
if [[ "${1:-}" == "--purge" ]]; then
    rm -rf /etc/ztagent /var/log/ztagent /var/lib/ztagent
fi
if grep -q "zt-pam-check" /etc/pam.d/* 2>/dev/null; then
    echo "CHÚ Ý: còn dòng pam_exec zt-pam-check trong /etc/pam.d/ - hãy xóa thủ công:"
    grep -l "zt-pam-check" /etc/pam.d/*
fi
echo "Đã gỡ ztagent."

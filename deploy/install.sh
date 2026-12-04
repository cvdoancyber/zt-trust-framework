#!/usr/bin/env bash
# =====================================================================
#  Cài đặt ztagent trên Ubuntu 22.04 / 24.04 (hoặc Debian 12)
#  Dùng:  sudo ./deploy/install.sh [--no-start] [--wazuh] [--siem-ip <IP>] [--admin-cidr <CIDR>]
#                                   [--backend native|bcc]
#    --backend      native (mặc định): nạp sensors.bpf.o (CO-RE) dựng sẵn — chỉ cần python3,
#                   PyYAML và nhân có BTF (/sys/kernel/btf/vmlinux); bcc: biên dịch lúc chạy
#                   bằng BCC (cần python3-bpfcc + linux-headers, phù hợp nhân không có BTF)
#    --wazuh        thêm cấu hình localfile + script active response cho Wazuh agent có sẵn
#    --siem-ip      IP Wazuh manager/Elastic (được giữ khi cô lập nút)
#    --admin-cidr   dải IP quản trị được SSH khi nút bị cô lập
# =====================================================================
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PREFIX=/opt/ztagent
ETC=/etc/ztagent
START=1
WAZUH=0
SIEM_IP=""
ADMIN_CIDR=""
BACKEND="native"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --no-start) START=0 ;;
        --wazuh) WAZUH=1 ;;
        --siem-ip) SIEM_IP="$2"; shift ;;
        --admin-cidr) ADMIN_CIDR="$2"; shift ;;
        --backend) BACKEND="$2"; shift ;;
        *) echo "Tham số không hợp lệ: $1"; exit 2 ;;
    esac
    shift
done

log() { echo -e "\e[1;34m[ztagent]\e[0m $*"; }
die() { echo -e "\e[1;31m[LỖI]\e[0m $*" >&2; exit 1; }

[[ $(id -u) -eq 0 ]] || die "cần chạy bằng root (sudo)"
KREL="$(uname -r)"
KMAJ="${KREL%%.*}"; KREST="${KREL#*.}"; KMIN="${KREST%%.*}"
if (( KMAJ < 5 || (KMAJ == 5 && KMIN < 8) )); then
    die "nhân $KREL < 5.8: không hỗ trợ BPF ring buffer"
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
case "$BACKEND" in
    native)
        [[ -r /sys/kernel/btf/vmlinux ]] || die "nhân không có BTF (/sys/kernel/btf/vmlinux): dùng --backend bcc"
        log "1/6 Cài gói phụ thuộc (PyYAML, nftables) — backend native CO-RE"
        apt-get install -y -qq python3 python3-yaml nftables curl util-linux >/dev/null ;;
    bcc)
        log "1/6 Cài gói phụ thuộc (BCC, kernel headers, PyYAML, nftables)"
        apt-get install -y -qq python3 python3-yaml python3-bpfcc bpfcc-tools "linux-headers-${KREL}" \
            nftables curl util-linux >/dev/null ;;
    *) die "--backend phải là native hoặc bcc" ;;
esac

log "2/6 Sao chép agent vào ${PREFIX}"
mkdir -p "${PREFIX}" "${ETC}/rules.d" /var/log/ztagent /var/lib/ztagent
rm -rf "${PREFIX}/ztagent"
cp -r "${SRC}/agent/ztagent" "${PREFIX}/"
cp "${SRC}/README.md" "${PREFIX}/" 2>/dev/null || true
find "${PREFIX}" -name '__pycache__' -prune -exec rm -rf {} +
chown -R root:root "${PREFIX}"
chmod 750 /var/log/ztagent /var/lib/ztagent

log "3/6 Cấu hình trong ${ETC}"
if [[ ! -f "${ETC}/ztagent.yaml" ]]; then
    install -m 0640 "${SRC}/agent/config/ztagent.yaml" "${ETC}/ztagent.yaml"
else
    log "   giữ nguyên ${ETC}/ztagent.yaml đã có (bản mới: ${ETC}/ztagent.yaml.new)"
    install -m 0640 "${SRC}/agent/config/ztagent.yaml" "${ETC}/ztagent.yaml.new"
fi
install -m 0640 "${SRC}/agent/rules/default.yaml" "${ETC}/rules.d/default.yaml"
if [[ ! -s "${ETC}/api_token" ]]; then
    head -c 32 /dev/urandom | base64 | tr -d '\n=+/' > "${ETC}/api_token"
    chmod 600 "${ETC}/api_token"
fi
if [[ -n "${SIEM_IP}" ]]; then
    sed -i "s|^  siem_addresses: \[\]|  siem_addresses: [${SIEM_IP}]|" "${ETC}/ztagent.yaml"
fi
if [[ -n "${ADMIN_CIDR}" ]]; then
    sed -i "s|^  admin_cidrs: \[\]|  admin_cidrs: [${ADMIN_CIDR}]|" "${ETC}/ztagent.yaml"
fi

sed -i "s|^  backend: auto|  backend: ${BACKEND}|" "${ETC}/ztagent.yaml"
if [[ ! -s "${ETC}/log.key" ]]; then          # khóa HMAC cho chuỗi toàn vẹn alerts.json
    head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "${ETC}/log.key"; echo >> "${ETC}/log.key"
    chmod 600 "${ETC}/log.key"
    log "   đã sinh ${ETC}/log.key — sao chép sang máy SIEM để chạy 'ztagent verify-log'"
fi

log "4/6 Kiểm tra môi trường"
PYTHONPATH="${PREFIX}" /usr/bin/python3 -m ztagent check || log "   (xem các mục cần khắc phục ở trên)"
PYTHONPATH="${PREFIX}" /usr/bin/python3 -m ztagent lint-rules -r "${ETC}/rules.d"

log "5/6 Dịch vụ systemd và công cụ PEP"
install -m 0644 "${SRC}/deploy/systemd/ztagent.service" /etc/systemd/system/ztagent.service
install -m 0755 "${SRC}/deploy/pam/zt-pam-check" /usr/local/sbin/zt-pam-check
cat > /usr/local/bin/ztagent <<'EOF'
#!/bin/sh
PYTHONPATH=/opt/ztagent exec /usr/bin/python3 -m ztagent "$@"
EOF
chmod 755 /usr/local/bin/ztagent
systemctl daemon-reload

if [[ ${WAZUH} -eq 1 ]]; then
    log "   tích hợp Wazuh agent"
    [[ -d /var/ossec ]] || die "chưa cài Wazuh agent (/var/ossec không tồn tại)"
    install -o root -g wazuh -m 750 "${SRC}/siem/wazuh/active-response/zt-response.py" \
        /var/ossec/active-response/bin/zt-response.py
    if ! grep -q "/var/log/ztagent/alerts.json" /var/ossec/etc/ossec.conf; then
        cp /var/ossec/etc/ossec.conf "/var/ossec/etc/ossec.conf.bak.$(date +%s)"
        python3 - <<'PYEOF'
p = "/var/ossec/etc/ossec.conf"
s = open(p, encoding="utf-8").read()
block = """
  <!-- ztagent -->
  <localfile>
    <log_format>json</log_format>
    <location>/var/log/ztagent/alerts.json</location>
  </localfile>
"""
i = s.rfind("</ossec_config>")
s = s[:i] + block + s[i:]
open(p, "w", encoding="utf-8").write(s)
PYEOF
    fi
    if [[ -n "${ADMIN_CIDR}" ]]; then
        echo "{\"admin_cidrs\": [\"${ADMIN_CIDR}\"], \"dry_run\": false}" > /var/ossec/etc/zt-response.json
        chown root:wazuh /var/ossec/etc/zt-response.json; chmod 640 /var/ossec/etc/zt-response.json
    fi
    systemctl restart wazuh-agent || true
fi

log "6/6 Khởi động"
if [[ ${START} -eq 1 ]]; then
    systemctl enable --now ztagent
    sleep 3
    systemctl --no-pager --lines=5 status ztagent || true
    log "Theo dõi: journalctl -u ztagent -f   |   tail -f /var/log/ztagent/alerts.json"
    log "Trạng thái tin cậy: ztagent status"
else
    systemctl enable ztagent
    log "đã cài, chưa khởi động (systemctl start ztagent)"
fi
log "Hoàn tất. Mặc định response.mode=monitor, dry_run=true (không tự động chặn)."

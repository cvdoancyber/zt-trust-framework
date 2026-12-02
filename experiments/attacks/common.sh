#!/usr/bin/env bash
# Thư viện chung cho kịch bản mô phỏng tấn công (CHỈ DÙNG TRONG LAB CÁCH LY).
# Mỗi kịch bản ghi "ground truth" (kỹ thuật MITRE + thời điểm) để đánh giá TPR/MTTD.
set -uo pipefail
GT_FILE="${GT_FILE:-/var/log/zt-groundtruth.jsonl}"
LAB_DIR="${LAB_DIR:-/opt/zt-lab}"
ATTACKER_IP="${ATTACKER_IP:-127.0.0.1}"     # IP máy "kẻ tấn công" (VM thứ hai) nếu có

require_lab() {
    if [[ "${ZT_LAB:-0}" != "1" ]]; then
        echo "Từ chối chạy: đặt ZT_LAB=1 để xác nhận đây là máy lab cách ly." >&2
        exit 2
    fi
    [[ $(id -u) -eq 0 ]] || { echo "cần chạy bằng root" >&2; exit 2; }
    mkdir -p "$LAB_DIR"
}

now() { date +%s.%N; }

gt() {   # gt <technique> <scenario> <start> <end>
    printf '{"technique":"%s","scenario":"%s","start":%s,"end":%s,"host":"%s"}\n' \
        "$1" "$2" "$3" "$4" "$(hostname)" >> "$GT_FILE"
}

step() { echo -e "\e[1;33m[$1]\e[0m $2"; }

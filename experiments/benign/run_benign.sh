#!/usr/bin/env bash
# Tải công việc HỢP LỆ để đo tỷ lệ báo động nhầm (FPR) - chạy DURATION phút.
#   sudo ZT_LAB=1 DURATION=120 ./run_benign.sh
# Ghi khoảng thời gian benign vào ground truth (technique = "benign").
set -uo pipefail
[[ "${ZT_LAB:-0}" == "1" ]] || { echo "đặt ZT_LAB=1"; exit 2; }
[[ $(id -u) -eq 0 ]] || { echo "cần root"; exit 2; }
GT_FILE="${GT_FILE:-/var/log/zt-groundtruth.jsonl}"
DURATION="${DURATION:-60}"
WORK=/tmp/zt-benign; mkdir -p "$WORK"
t0=$(date +%s.%N); end=$(( $(date +%s) + DURATION * 60 ))
i=0
while (( $(date +%s) < end )); do
    i=$((i+1))
    ls -la /etc >/dev/null; cat /etc/os-release >/dev/null; df -h >/dev/null; uptime >/dev/null
    ps aux >/dev/null; free -m >/dev/null; journalctl -n 20 --no-pager >/dev/null 2>&1
    systemctl status ssh --no-pager >/dev/null 2>&1
    grep -r "PermitRootLogin" /etc/ssh/sshd_config >/dev/null 2>&1
    curl -s -o /dev/null --max-time 5 https://www.debian.org/ || true
    printf 'int main(void){return 0;}\n' > "$WORK/a.c"; (cc -O2 -o "$WORK/a" "$WORK/a.c" && "$WORK/a") 2>/dev/null
    tar czf "$WORK/etc.tgz" /etc/hostname /etc/hosts 2>/dev/null
    python3 -c "import json,urllib.parse; json.dumps({'k': 1})"
    if command -v ab >/dev/null && systemctl is-active --quiet nginx; then
        ab -q -n 200 -c 5 http://127.0.0.1/ >/dev/null 2>&1
    fi
    if (( i % 10 == 0 )); then
        apt-get update -qq >/dev/null 2>&1
        apt-get install -y -qq --reinstall htop >/dev/null 2>&1
        logrotate -f /etc/logrotate.conf >/dev/null 2>&1
        crontab -l >/dev/null 2>&1
    fi
    sleep 20
done
printf '{"technique":"benign","scenario":"benign","start":%s,"end":%s,"host":"%s"}\n' \
    "$t0" "$(date +%s.%N)" "$(hostname)" >> "$GT_FILE"
rm -rf "$WORK"
echo "benign: $i vòng"

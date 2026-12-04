#!/usr/bin/env bash
# Quy trình hiệu chỉnh trọng số + gợi ý ngoại lệ trên MÁY LAB (không chạy trên máy sản xuất).
#
#   sudo ZT_LAB=1 BENIGN_MIN=60 REPEAT=3 ./run_calibration.sh
#
# Yêu cầu: ztagent đang chạy (systemd) và ghi cảnh báo vào $ALERTS.
# Kết quả trong $OUT:
#   learn-alerts.json        cảnh báo trong giai đoạn học (lành tính)
#   eval-alerts.json         cảnh báo trong giai đoạn đánh giá (lành tính + tấn công)
#   60-exceptions.yaml       đề xuất ngoại lệ (XEM XÉT trước khi chép vào rules.d/)
#   50-calibrated.yaml       đề xuất trọng số (MAP, kappa chọn bằng kiểm định chéo)
#   calibration-report.json  số mẫu, log-loss/Brier trước-sau, bảng kiểm định chéo
set -euo pipefail
[[ "${ZT_LAB:-0}" == "1" ]] || { echo "đặt ZT_LAB=1 (chỉ chạy trong lab cô lập)"; exit 2; }
[[ $(id -u) -eq 0 ]] || { echo "cần root"; exit 2; }

D="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$D/../.." && pwd)"
ALERTS="${ALERTS:-/var/log/ztagent/alerts.json}"
GT_FILE="${GT_FILE:-/var/log/zt-groundtruth.jsonl}"
RULES="${RULES:-/etc/ztagent/rules.d}"
OUT="${OUT:-$D/results/lab-$(date +%Y%m%d-%H%M)}"
BENIGN_MIN="${BENIGN_MIN:-60}"
REPEAT="${REPEAT:-3}"
ZTAGENT="${ZTAGENT:-python3 -m ztagent}"
export GT_FILE
mkdir -p "$OUT"
touch "$ALERTS"

lines() { wc -l < "$ALERTS"; }
slice() { tail -n +"$(( $1 + 1 ))" "$ALERTS" | head -n "$(( $2 - $1 ))"; }

echo "[1/4] Giai đoạn học lành tính: ${BENIGN_MIN} phút"
a=$(lines)
DURATION="$BENIGN_MIN" bash "$ROOT/experiments/benign/run_benign.sh"
b=$(lines)
slice "$a" "$b" > "$OUT/learn-alerts.json"

echo "[2/4] Giai đoạn đánh giá: lành tính nền + ${REPEAT} lượt kịch bản tấn công"
c=$(lines)
DURATION=$(( BENIGN_MIN / 2 )) bash "$ROOT/experiments/benign/run_benign.sh" &
BG=$!
REPEAT="$REPEAT" GAP="${GAP:-30}" bash "$ROOT/experiments/attacks/run_all.sh"
wait "$BG" || true
sleep 5
d=$(lines)
slice "$c" "$d" > "$OUT/eval-alerts.json"

cd "$ROOT/agent"
echo "[3/4] Đề xuất ngoại lệ từ giai đoạn học"
$ZTAGENT suggest-exceptions "$OUT/learn-alerts.json" -r "$RULES" --min-count "${MIN_COUNT:-20}" \
    --out "$OUT/60-exceptions.yaml"

echo "[4/4] Hiệu chỉnh trọng số (nhãn theo ground truth $GT_FILE)"
$ZTAGENT calibrate -r "$RULES" --mixed "$OUT/eval-alerts.json" --windows "$GT_FILE" \
    --kappa "${KAPPA:-auto}" --out "$OUT/50-calibrated.yaml" --report "$OUT/calibration-report.json"

cat <<EOF

Xong. Xem xét $OUT/60-exceptions.yaml và $OUT/50-calibrated.yaml, sau đó (nếu đồng ý):
    sudo cp $OUT/60-exceptions.yaml $OUT/50-calibrated.yaml $RULES/
    sudo ztagent lint-rules -r $RULES && sudo systemctl restart ztagent
Lưu ý: trọng số hiệu chỉnh chỉ đáng tin khi số mẫu đủ lớn (xem calibration-report.json);
nên tách tập dữ liệu đánh giá cuối cùng khỏi tập dùng để hiệu chỉnh.
EOF

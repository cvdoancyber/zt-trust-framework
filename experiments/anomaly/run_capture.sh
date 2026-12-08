#!/usr/bin/env bash
# Ghi sự kiện thô: pha học lành tính + pha đánh giá (lành tính nền + tấn công lab).
# Chỉ chạy trong lab cô lập:  sudo ZT_LAB=1 LEARN_MIN=120 EVAL_BENIGN_MIN=30 REPEAT=3 ./run_capture.sh
# Kết quả trong $OUT: events.jsonl, groundtruth.jsonl, phases.txt -> evaluate_anomaly.py
set -u
[[ "${ZT_LAB:-0}" == "1" ]] || { echo "đặt ZT_LAB=1 (chỉ chạy trong lab cô lập)"; exit 2; }
R="$(cd "$(dirname "$0")/../.." && pwd)"; L="${OUT:-/tmp/ztml}"
mkdir -p "$L"; rm -f "$L/events.jsonl" "$L/groundtruth.jsonl" "$L/phases.txt" "$L/DONE"
export GT_FILE=$L/groundtruth.jsonl ZT_LAB=1
python3 $R/experiments/anomaly/capture_events.py --out $L/events.jsonl > $L/capture.out 2>&1 &
CP=$!; echo $CP > $L/capture.pid; sleep 12
echo "learn_start $(date +%s.%N)" > $L/phases.txt
DURATION=${LEARN_MIN:-12} bash $R/experiments/benign/run_benign.sh > $L/benign1.out 2>&1
echo "eval_start $(date +%s.%N)" >> $L/phases.txt
DURATION=${EVAL_BENIGN_MIN:-6} bash $R/experiments/benign/run_benign.sh > $L/benign2.out 2>&1 &
BG=$!
sleep 30
REPEAT=${REPEAT:-2} GAP=${GAP:-8} bash $R/experiments/attacks/run_all.sh > $L/attacks.out 2>&1
wait $BG
sleep 10
echo "eval_end $(date +%s.%N)" >> $L/phases.txt
kill -TERM $CP; wait $CP 2>/dev/null
echo done > $L/DONE

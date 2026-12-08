# Kết quả đo trên VM dựng (build VM), ngày 2026-12-04

> **Phạm vi:** các số liệu trong thư mục này được đo trên **máy ảo dùng để phát triển mã**,
> KHÔNG phải trên lab của luận văn. Chúng chứng minh rằng mã chạy được trên nhân thật và cho thấy
> độ lớn của các đại lượng. Kết quả thực nghiệm chính thức (chương 5) phải do học viên đo lại
> trên lab của mình bằng cùng các script (`sudo make selftest`, `experiments/attacks/run_all.sh`,
> `experiments/benchmark/run_overhead.sh`, `experiments/calibration/run_calibration.sh`).

## Môi trường

| Thành phần | Giá trị |
|---|---|
| Ảo hóa | Firecracker microVM, 2 vCPU (Intel Xeon @ 2.30 GHz, dùng chung), 8 GB RAM |
| Nhân | Linux 6.18.44 (có BTF, BPF LSM bật, lockdown=integrity, không có kprobe PMU, không có module) |
| Phần mềm | Python 3.13.18, clang 18.1.3; ztagent backend **native** (CO-RE, `sensors.bpf.o`) |
| Cấu hình | `agent/config/ztagent.yaml` mặc định, `response.mode=monitor`, `output.integrity.enabled=true` |

Hạn chế của môi trường này (đã ghi nhận trung thực):

* Chương trình `fentry`/`lsm` bị từ chối với `EPERM` **trước** verifier (log rỗng), nhân không có
  kprobe PMU và không có tracepoint `module_load` → **không kiểm chứng được ở đây**: tầng A giám sát
  tệp (`fentry/security_file_open` + `bpf_d_path`), probe `commit_creds`, sự kiện nạp module. Agent
  tự lùi về tầng B (tracepoint syscall + so khớp tên trong nhân + phân giải `/proc`) và `PrivTracker`
  ở user space. Kịch bản T1547.006 (nạp module) không tạo được bước nào.
* vCPU dùng chung → đo vi mô (micro-benchmark) có nhiễu đáng kể (xem mục overhead).

## 1. Selftest cảm biến (`selftest.json`)

`python3 -m ztagent selftest --backend native` — 27/32 chương trình eBPF qua verifier và gắn được
(CO-RE: 178 relocation áp dụng, 0 bị "poison"); **15/16 probe PASS** (exec 1,5 ms; thao tác tệp
9–11 ms; connect 16,8 ms; mở tệp bằng đường dẫn tương đối PASS; `IORING_OP_OPENAT` qua io_uring
PASS). Chỉ `iouring-open-path` FAIL — cần fentry, đúng như dự kiến trên nhân này.

## 2. Phát hiện trên kịch bản tấn công (`detection/`, `lab-run/`)

`lab-run/`: agent native chạy liên tục; 2 phút tải lành tính (giai đoạn học), sau đó 3 phút tải
lành tính nền song song với 2 lượt toàn bộ kịch bản `experiments/attacks` (ZT_LAB=1, GAP=4 s).
Đánh giá bằng `experiments/analysis/evaluate_detection.py --window 30`.

| Chỉ số | Giá trị |
|---|---|
| Bước tấn công / phát hiện | 32 / 32 (16 kỹ thuật × 2 lượt; T1547.006 không chạy được) |
| MTTD trung vị / p95 | 0,4 ms / 11 ms (từ lúc thao tác tới bản ghi cảnh báo) |
| Cảnh báo ≥ medium trong cửa sổ lành tính "sạch" | 7 trong 121 s (đã loại phần chồng lấn với tấn công) |
| CPU của agent | 0,15 % (giai đoạn học), 0,25 % (giai đoạn tấn công) của một lõi |

Lưu ý: với GAP = 4 s, rủi ro tích lũy làm nút ở mức ISOLATE suốt giai đoạn tấn công (chế độ
monitor, không hành động) — cột "mức nút sau bước" vì vậy không phân biệt được giữa các kỹ thuật.
Tải lành tính là vòng lặp tổng hợp lặp lại vài giây một lần, nên tần suất cảnh báo/giờ suy ra từ
2 phút không đại diện cho máy thật.

## 3. Gợi ý ngoại lệ — giảm báo động nhầm (`exceptions/`)

7 cảnh báo lành tính đến từ việc biên dịch rồi chạy `/tmp/zt-benign/a` (ZT-EXE-004, DET-DLX).
`ztagent suggest-exceptions` (ngưỡng 5 lần) đề xuất 1 `except_add` cho rule và 1
`detector_exceptions` cho bộ phát hiện. Chạy lại đúng tải đó với overlay: **7 → 0** cảnh báo trong
cửa sổ 121 s. Đây là đo *trong mẫu* (cùng tải để học và để đo) — chỉ minh họa cơ chế.

## 4. Hiệu chỉnh trọng số (`calibration/`)

`ztagent calibrate --mixed lab-run/alerts.json --windows lab-run/groundtruth.jsonl`: 92 mẫu
(75 độc hại, 17 lành tính); kiểm định chéo 3-fold chọn κ = 2; log-loss trên tập giữ lại
0,830 (trọng số chuyên gia) → 0,545. **Không dùng overlay này cho triển khai**: số mẫu quá nhỏ,
các lượt tấn công lặp lại nên mẫu tương quan mạnh, và mọi cảnh báo trong cửa sổ tấn công đều bị gán
nhãn độc hại (có nhiễu nhãn). Kiểm chứng tính đúng của bộ ước lượng xem
`experiments/calibration/results/synthetic_recovery.*` (dữ liệu MÔ PHỎNG).

## 5. Khử trùng lặp trong nhân (`dedup_effect.json`)

Loạt 20 000 lần `open` cùng một tệp được giám sát + 2 000 lần `connect` cùng một đích trong ~0,15 s:

| | Bản ghi gửi lên ring buffer | Bị loại trong nhân | Bị rơi (ring buffer đầy) |
|---|---|---|---|
| Dedup bật (mặc định) | 3 | 21 998 | 0 |
| Dedup tắt | 18 512 | 0 | **3 489** (≈ 16 %) |

## 6. Overhead (`overhead/`)

`bench.c`, 7 lần lặp mỗi cấu hình, nghỉ 2 s giữa các lần; trung vị ns/thao tác [IQR]:

| Thao tác | Baseline | ztagent | Chênh lệch |
|---|---|---|---|
| `open` tệp không giám sát | 578 [496–610] | 668 [647–788] | +15,7 % |
| `open` tệp được giám sát (/etc/passwd) | 485 [479–538] | 696 [639–852] | +43,4 % |
| `fork+execve(/bin/true)` | 975 µs [935–985] | 1 097 µs [1 090–1 152] | +12,5 % |
| `stat` (đối chứng, không theo dõi) | 270 [259–284] | 297 [281–372] | +10,2 % |
| `connect` cục bộ | — | — | không tin cậy (TIME_WAIT làm baseline dao động 16–54 µs) |

Đối chứng `stat` (không có probe) vẫn lệch +10 % → sàn nhiễu của VM khoảng 10 %. Phần chênh thực
của tracepoint syscall vào khoảng 100–200 ns mỗi lời gọi `open`. CPU của agent trong lúc đo:
4,2 % của một lõi.

## 7. Toàn vẹn nhật ký (`integrity/`)

`ztagent verify-log` trên `lab-run/alerts.json`: 170 bản ghi, 1 epoch, 0 lỗi
(`verify_original.txt`, chạy trên bản gốc ngay sau khi đo). Bản sửa thử (đổi `risk`/`severity`
của bản ghi 2, xóa bản ghi 60): phát hiện cả MAC sai và đứt chuỗi (`verify_tampered.txt`). Khóa
HMAC của lần chạy thử là khóa dùng một lần, không đưa vào kho mã.

Bản `lab-run/alerts.json` trong kho đã được ẩn danh hóa sau khi đo: tên tài khoản và tên tiến trình
của máy dựng trong `zt.lineage` và `process.command_line` được thay bằng `ztlab` (94 bản ghi). Vì
nội dung đổi nên MAC của các bản ghi này không còn khớp; kết quả `verify-log` ở trên là của bản gốc.
Các kết quả khác dùng tệp này không đổi: chạy lại `ztagent calibrate` (3-fold) trên bản ẩn danh cho
đúng báo cáo trong `calibration/`.

## 8. Bộ nhớ (`lab-run/memory.json`)

Đỉnh bộ nhớ lúc nạp ~134 MB (phân tích BTF vmlinux ~1,3·10⁵ kiểu); sau khi thêm `release_btf()`
bộ nhớ thường trú của agent đầy đủ là ~50 MB.

## 9. Thông lượng user space (`../../benchmark/results/`)

`experiments/benchmark/pipeline_throughput.py` (100 000 sự kiện tổng hợp, 1 lõi):
22 049 → ~54 000 sự kiện/s sau tối ưu (glob biên dịch, PortScan tăng dần, cache `classify_ip`).

## 10. Điểm bất thường học máy (`anomaly/`)

Ngày 2026-12-08, VM dựng như trên. `experiments/anomaly/run_capture.sh`: ghi 4 028 sự kiện thô
(`events.jsonl.gz`); pha học 730 s tải lành tính tổng hợp, pha đánh giá 381 s gồm tải lành tính
nền và 2 lượt kịch bản tấn công (30 bước, 15 kỹ thuật; T1547.006 và T1562.001 không chạy được trên
VM). Nhãn theo cây tiến trình: script trong `experiments/attacks` và mọi hậu duệ (330 tiến trình)
là "tấn công", còn lại là "lành tính". Đánh giá ngoại tuyến bằng replay
(`evaluate_anomaly.py`, cửa sổ 20 s, tối thiểu 30 cửa sổ học):

| Cấu hình | Bước phát hiện (có rule) | Bước phát hiện chỉ nhờ bất thường (tắt rule) | Cảnh báo bất thường lành tính / giờ | AUC |
|---|---|---|---|---|
| A — điểm nhị phân (bản trước) | 30/30 | 13/30 | 28,4 | sự kiện 0,51 |
| B — Good–Turing | 30/30 | 10/30 | 18,9 | sự kiện 0,52 |
| C — Good–Turing + rừng cô lập | 30/30 | 19/30 | 37,8 | cửa sổ 0,94 |

Rừng cô lập học trên 128 cửa sổ chương trình và 35 cửa sổ người dùng. Đọc kết quả:

* Ở cấp cửa sổ, mô hình tách rõ hành vi tấn công khỏi hành vi lành tính (AUC 0,94) và nâng số
  bước phát hiện được khi không có rule từ 13 lên 19/30.
* Ở cấp sự kiện, cả hai cách chấm điểm gần như không tách được (AUC ≈ 0,5): phần lớn sự kiện của
  kịch bản tấn công là lệnh thông dụng đã gặp trong pha học. Good–Turing giảm cảnh báo lành tính
  khoảng một phần ba (28,4 → 18,9/giờ) nhưng phát hiện ít bước hơn (13 → 10), vì nó cố ý hạ điểm
  của hành vi mới trong ngữ cảnh "mở" như shell.
* Thời gian lành tính chỉ 0,106 giờ (4 cảnh báo bất thường ở cấu hình C), tải lành tính là vòng
  lặp tổng hợp: tần suất trên giờ không đại diện cho máy thật. Cần pha học nhiều giờ trên lab.
* Thông lượng user space cùng ngày, cùng máy (100 000 sự kiện tổng hợp): nhị phân 37 102 → Good–
  Turing 32 132 → Good–Turing + rừng cô lập 30 702 sự kiện/s (−17 %). Mức thấp hơn số 54 000
  ở mục 9 chủ yếu do chuỗi HMAC bật mặc định từ sau lần đo đó.

Tái lập: `gunzip -k anomaly/events.jsonl.gz` rồi
`python3 experiments/anomaly/evaluate_anomaly.py --events anomaly/events.jsonl --gt anomaly/groundtruth.jsonl --phases anomaly/phases.txt --out /tmp/out`.
Đường dẫn thư mục home của máy dựng trong `events.jsonl.gz` được ẩn danh hóa thành `/home/ztlab`;
chạy lại lệnh trên cho đúng `anomaly_eval.json`.

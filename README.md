# zt-trust-framework — Đánh giá độ tin cậy liên tục cho Linux (eBPF + SIEM, Zero Trust)

Framework biến telemetry nhân Linux (eBPF) thành **Trust Score liên tục** cho từng tiến trình, tài khoản, container và toàn nút; gửi kết quả lên SIEM (Wazuh hoặc Elastic Security) và kích hoạt phản ứng khi điểm tin cậy tụt dưới ngưỡng chính sách Zero Trust.

```
 Linux (người dùng, tiến trình, container, ứng dụng)
        │ system call, sự kiện nhân
        ▼
 ┌────────────────────────────┐  backend native: sensors.bpf.o (CO-RE) + bộ nạp Python thuần
 │ Cảm biến eBPF              │  (ELF, BTF, relocation CO-RE, ring buffer mmap) — không cần BCC
 │ agent/ztagent/bpf/         │  backend BCC: biên dịch lúc chạy (nhân không có BTF)
 │ sensors.bpf.c              │  16 loại sự kiện; tầng A: fentry security_file_open + bpf_d_path
 └─────────────┬──────────────┘  tầng B: tracepoint syscall + so khớp tên + phân giải /proc;
               │                 io_uring_submit_req; LPM trie; khử trùng lặp LRU trong nhân
               ▼
 ┌────────────────────────────┐  chuẩn hóa, cây tiến trình, nhãn ngữ cảnh (dịch vụ mạng, trình
 │ Thu thập & chuẩn hóa       │  quản lý gói, phiên tương tác, cron), container/K8s từ cgroup v2
 └─────────────┬──────────────┘
               ▼
 ┌────────────────────────────┐  64 rule MITRE ATT&CK (+ overlay rules.d) + 4 bộ phát hiện chuỗi
 │ Module Trust Score         │  + điểm bất thường học máy (Good–Turing, rừng cô lập theo cửa sổ);
 │                            │  r = min(1, c·noisyOR(w)) + c·η·a; R suy giảm mũ;
 └─────────────┬──────────────┘  T = 100·P·e^(−βR); ALLOW ≥80 > MONITOR ≥60 > RESTRICT ≥40 > ISOLATE
               ▼
 ┌────────────────────────────┐  /var/log/ztagent/alerts.json (NDJSON, ECS, chuỗi HMAC zt.chain)
 │ SIEM (Wazuh / Elastic)     │  → Wazuh agent / Filebeat; rule 110000–110302, dashboard, AR
 └─────────────┬──────────────┘
               ▼
 ┌────────────────────────────┐  PEP cục bộ: API /authz (PAM sudo/ssh), nftables (egress theo uid,
 │ Cơ chế chính sách ZT       │  cô lập nút, cô lập container trong netns), cgroup.freeze, kill
 └────────────────────────────┘  cây tiến trình; PEP qua Wazuh Active Response
```

## Cấu trúc thư mục

| Thư mục | Nội dung |
| --- | --- |
| `agent/ztagent/` | Agent Python. Cảm biến: `bpf/sensors.bpf.c` (dùng chung cho hai backend), `bpf/zt_native.h`, `bpf/vmlinux_zt.h`, `bpf/sensors.bpf.o` (dựng sẵn), `bpfload.py` (bộ nạp native), `btf.py` (phân tích BTF + CO-RE), `sensor_native.py`, `sensor_bcc.py`, `sensor_common.py`, `selftest.py`. Đánh giá: `proctree.py`, `container.py`, `rules.py`, `detectors.py`, `baseline.py`, `anomaly.py` (điểm bất thường học máy), `trust.py`, `posture.py`, `calib.py`. Đầu ra/PEP: `output.py`, `integrity.py`, `api.py`, `response.py` |
| `agent/config/ztagent.yaml` | Cấu hình đầy đủ|
| `agent/rules/default.yaml` | 64 rule ánh xạ MITRE ATT&CK; overlay `rules.d/*.yaml` (overrides, detector_exceptions) |
| `agent/tests/` | 103 ca kiểm thử (mô hình toán, rule, đầu-cuối, API, BTF/CO-RE trên nhân thật, container, chuỗi HMAC, hiệu chỉnh, điểm bất thường học máy, tương đương tối ưu) |
| `agent/tools/gen_vmlinux_zt.py` | Sinh `vmlinux_zt.h` tối giản cho biên dịch CO-RE |
| `siem/wazuh/`, `siem/elastic/` | Rule, cấu hình manager/agent, Active Response; Filebeat, ingest pipeline, rule Elastic |
| `deploy/` | `install.sh` (`--backend native\|bcc`), unit systemd, PAM (`zt-pam-check`), `k8s/` (Dockerfile + DaemonSet) |
| `experiments/attacks/`, `benign/` | 17 kịch bản ATT&CK an toàn cho lab (ZT_LAB=1) + ground truth; tải hợp lệ |
| `experiments/benchmark/` | `bench.c` + so sánh overhead; `pipeline_throughput.py`; `dedup_effect.py` |
| `experiments/anomaly/` | `capture_events.py` (ghi luồng sự kiện thô), `evaluate_anomaly.py` (so sánh điểm nhị phân / Good–Turing / rừng cô lập) |
| `experiments/calibration/` | `run_calibration.sh` (quy trình lab), `synthetic_recovery.py` (kiểm chứng bộ ước lượng, MÔ PHỎNG) |
| `experiments/analysis/`, `simulation/` | TPR, MTTD, FP/giờ, độ trễ SIEM; mô phỏng và phân tích độ nhạy |
| `experiments/results/build-vm/` | Kết quả đo trên VM dựng (không phải lab luận văn) — xem README trong thư mục |
| `docs/` | `TRIEN_KHAI.md` (hướng dẫn triển khai), bản Word của tài liệu hệ thống hóa |

## Chạy thử nhanh (không cần root, không cần eBPF)

```bash
cd agent
python3 -m pytest -q tests                                   # kiểm thử (một số ca cần root sẽ tự bỏ qua)
python3 -m ztagent.sim --scenario all --out /tmp/sim         # sinh dữ liệu MÔ PHỎNG
python3 -m ztagent replay /tmp/sim/webshell.jsonl -c config/ztagent.yaml -r rules \
        --out /tmp/out --set baseline.learning_hours=1 --tail-minutes 30
less /tmp/out/alerts.json                                    # bản ghi gửi SIEM
```

## Triển khai thật (Ubuntu 22.04/24.04, Debian 12; nhân ≥ 5.8 có BTF)

```bash
sudo ./deploy/install.sh --wazuh --siem-ip 192.168.56.10 --admin-cidr 192.168.56.0/24
sudo ztagent check --load     # môi trường + nạp thử từng chương trình eBPF (CO-RE)
sudo ztagent selftest         # kiểm chứng từng cảm biến trên nhân thật (PASS/FAIL, độ trễ)
sudo ztagent status           # Trust Score hiện tại
tail -f /var/log/ztagent/alerts.json
sudo ztagent verify-log /var/log/ztagent/alerts.json.1 /var/log/ztagent/alerts.json
```

Kubernetes: `deploy/k8s/` (ảnh không cần BCC/clang/headers). Hiệu chỉnh cho môi trường cụ thể:
`ztagent suggest-exceptions` (giai đoạn học) và `ztagent calibrate` (MAP noisy-OR) sinh overlay cho
`rules.d/`. Chi tiết: [`docs/TRIEN_KHAI.md`](docs/TRIEN_KHAI.md).

## Mô hình Trust Score (tóm tắt)

| Ký hiệu | Ý nghĩa | Mặc định |
| --- | --- | --- |
| w_i | trọng số chỉ báo (rule/bộ phát hiện), hiệu chỉnh được bằng `ztagent calibrate` | 0.05–1.0 |
| B = 1 − Π(1 − w_i) | kết hợp noisy-OR các chỉ báo của một sự kiện | |
| c | hệ số ngữ cảnh (dịch vụ mạng ×1.5, trình quản lý gói ×0.3, quản trị viên ×0.5…) | [0.1, 2] |
| a, η, A_max | điểm bất thường ∈ [0, 1] (Good–Turing cấp sự kiện; rừng cô lập + bao bền vững theo cửa sổ 60 s), trọng số, trần rủi ro bất thường | η = 0.1, A_max = 0.3 |
| h | chu kỳ bán rã rủi ro tạm thời (tiến trình / người dùng / nút / container) | 15 / 60 / 60 / 30 phút |
| ω | hệ số lan truyền tới người dùng / nút / container (nút ×0.5 từ phiên tương tác hoặc container khi w < w_crit) | 1 / 1 / 0.8 |
| ρ | tỷ lệ rủi ro bền vững của chỉ báo nghiêm trọng (chỉ xóa khi SOC xác nhận) | 0.5 |
| β | độ dốc ánh xạ T = 100·P·e^(−βR) | 0.6 |
| θ | ngưỡng ALLOW / MONITOR / RESTRICT | 80 / 60 / 40 |
| δ, τ | trễ (hysteresis) khi hồi phục: vượt thêm δ điểm và duy trì τ giây | 5 / 120 s |

## Lưu ý quan trọng

- Số liệu trong `experiments/simulation/` và `experiments/calibration/results/` là **mô phỏng**.
  Số liệu trong `experiments/results/build-vm/` được đo trên **VM dựng** (Firecracker, nhân 6.18,
  2 vCPU) — chứng minh mã chạy trên nhân thật, nhưng **không** thay cho số liệu lab của luận văn.
- Trên VM dựng, chương trình fentry/LSM bị từ chối (EPERM) và nhân không có kprobe PMU, nên tầng A
  giám sát tệp và probe `commit_creds` **chưa được kiểm chứng**; agent tự lùi về tầng B và
  `PrivTracker`. Hãy chạy `sudo ztagent selftest` trên lab để biết tầng nào hoạt động.
- Kịch bản tấn công chỉ chạy khi đặt `ZT_LAB=1`; chỉ dùng trên máy ảo cách ly.
- Mặc định `response.mode=monitor`, `dry_run=true`: agent không tự chặn cho tới khi bạn bật.

## Giấy phép

Mã nguồn: MIT (xem `LICENSE`); phần eBPF (`sensors.bpf.c`): GPL-2.0 (yêu cầu của nhân Linux).

# zt-trust-framework — Đánh giá độ tin cậy liên tục cho Linux (eBPF + SIEM, Zero Trust)

Mã nguồn đi kèm luận văn thạc sĩ *«Разработка фреймворка непрерывной оценки доверия для
операционных систем семейства Linux на основе телеметрии eBPF и аналитики SIEM-систем в рамках
архитектуры Zero Trust»* (học viên Чу Ван Доан, người hướng dẫn: доц., к.т.н. Канжелев Ю. А.).

Framework biến telemetry nhân Linux (eBPF) thành **Trust Score liên tục** cho từng tiến trình,
tài khoản và toàn nút; gửi kết quả lên SIEM (Wazuh hoặc Elastic Security) và kích hoạt phản ứng
khi điểm tin cậy tụt dưới ngưỡng chính sách Zero Trust.

```
 Linux (người dùng, tiến trình, ứng dụng)
        │ system call, sự kiện nhân
        ▼
 ┌──────────────────────────┐  LPM trie lọc đường dẫn, ring buffer
 │ Cảm biến eBPF (BCC)      │  exec/exit, open/unlink/rename/chmod(SUID), connect/bind,
 │ agent/ztagent/bpf/*.bpf.c│  commit_creds, module_load, ptrace, memfd, bpf(), kill, io_uring
 └────────────┬─────────────┘
              ▼
 ┌──────────────────────────┐  chuẩn hóa, cây tiến trình, nhãn ngữ cảnh (dịch vụ mạng,
 │ Thu thập & chuẩn hóa     │  trình quản lý gói, phiên tương tác, container), khóa tương quan
 └────────────┬─────────────┘
              ▼
 ┌──────────────────────────┐  62 rule MITRE ATT&CK + 4 bộ phát hiện chuỗi + baseline hành vi
 │ Module Trust Score       │  r = min(1, c·noisyOR(w)) + c·η·a ; R suy giảm mũ ; T = 100·P·e^(−βR)
 └────────────┬─────────────┘  ALLOW ≥80 > MONITOR ≥60 > RESTRICT ≥40 > ISOLATE (có trễ)
              ▼
 ┌──────────────────────────┐  /var/log/ztagent/alerts.json (NDJSON, ECS) → Wazuh agent / Filebeat
 │ SIEM (Wazuh / Elastic)   │  rule 110000–110302, tương quan đa nút, dashboard, Active Response
 └────────────┬─────────────┘
              ▼
 ┌──────────────────────────┐  PEP cục bộ: API /authz (PAM sudo/ssh), nftables (chặn egress
 │ Cơ chế chính sách ZT     │  theo uid, cô lập nút), kill cây tiến trình; PEP qua Wazuh AR
 └──────────────────────────┘
```

## Cấu trúc thư mục

| Thư mục | Nội dung |
| --- | --- |
| `agent/ztagent/` | Agent Python: `bpf/sensors.bpf.c` (eBPF), `sensor_bcc.py`, `proctree.py`, `rules.py`, `detectors.py`, `baseline.py`, `trust.py`, `posture.py`, `output.py`, `api.py`, `response.py`, `agent.py`, `sim.py` |
| `agent/config/ztagent.yaml` | Cấu hình đầy đủ, chú thích tiếng Việt |
| `agent/rules/default.yaml` | 62 rule ánh xạ MITRE ATT&CK v20 |
| `agent/tests/` | 36 kiểm thử (mô hình toán, rule, đầu-cuối, API, giải mã ring buffer, biên dịch eBPF với BCC giả lập) |
| `siem/wazuh/` | Rule Wazuh, đoạn cấu hình manager/agent, script Active Response, mẫu kiểm thử |
| `siem/elastic/` | Filebeat, ingest pipeline, rule phát hiện Elastic Security |
| `deploy/` | `install.sh`, `uninstall.sh`, unit systemd, PEP cho PAM (`zt-pam-check`) |
| `experiments/attacks/` | 17 kịch bản mô phỏng kỹ thuật ATT&CK an toàn cho lab + ground truth |
| `experiments/benign/` | Tải công việc hợp lệ để đo báo động nhầm |
| `experiments/benchmark/` | `bench.c`, so sánh overhead baseline / auditd / ztagent |
| `experiments/analysis/` | Tính TPR, MTTD, FP/giờ, độ trễ SIEM; vẽ Trust Score theo thời gian |
| `experiments/simulation/` | Mô phỏng hành vi mô hình và phân tích độ nhạy tham số |
| `docs/TRIEN_KHAI.md` | Hướng dẫn triển khai lab từng bước |

## Chạy thử nhanh (không cần root, không cần eBPF)

```bash
cd agent
python3 -m pytest -q tests                                   # 36 kiểm thử
python3 -m ztagent.sim --scenario all --out /tmp/sim         # sinh dữ liệu MÔ PHỎNG
python3 -m ztagent replay /tmp/sim/webshell.jsonl -c config/ztagent.yaml -r rules \
        --out /tmp/out --set baseline.learning_hours=1 --tail-minutes 30
less /tmp/out/alerts.json                                    # bản ghi gửi SIEM
python3 ../experiments/simulation/run_simulation.py --out /tmp/simres   # summary/trajectories/sensitivity (.csv) + hình
```

## Triển khai thật (Ubuntu 22.04/24.04, nhân ≥ 5.8)

```bash
sudo ./deploy/install.sh --wazuh --siem-ip 192.168.56.10 --admin-cidr 192.168.56.0/24
sudo ztagent check            # kiểm tra môi trường
sudo ztagent status           # Trust Score hiện tại
tail -f /var/log/ztagent/alerts.json
```

Chi tiết: [`docs/TRIEN_KHAI.md`](docs/TRIEN_KHAI.md) (cài Wazuh server, agent, rule, Active
Response, PAM, kịch bản kiểm thử, xử lý sự cố).

## Mô hình Trust Score (tóm tắt)

| Ký hiệu | Ý nghĩa | Mặc định |
| --- | --- | --- |
| w_i | trọng số chỉ báo (rule/bộ phát hiện) | 0.05–1.0 |
| B = 1 − Π(1 − w_i) | kết hợp noisy-OR các chỉ báo của một sự kiện | |
| c | hệ số ngữ cảnh (dịch vụ mạng ×1.5, trình quản lý gói ×0.3, quản trị viên ×0.5…) | [0.1, 2] |
| a, η, A_max | điểm mới lạ (baseline), trọng số, trần rủi ro bất thường | η = 0.1, A_max = 0.3 |
| h | chu kỳ bán rã rủi ro tạm thời (tiến trình / người dùng / nút) | 15 / 60 / 60 phút |
| ρ | tỷ lệ rủi ro bền vững của chỉ báo nghiêm trọng (chỉ xóa khi SOC xác nhận) | 0.5 |
| β | độ dốc ánh xạ T = 100·P·e^(−βR) | 0.6 |
| θ | ngưỡng ALLOW / MONITOR / RESTRICT | 80 / 60 / 40 |
| δ, τ | trễ (hysteresis) khi hồi phục: vượt thêm δ điểm và duy trì τ giây | 5 / 120 s |

## Lưu ý quan trọng

- Phần Python được kiểm thử tự động bằng dữ liệu replay. Phần eBPF cần chạy trên Linux thật với
  quyền root; hãy chạy `ztagent check` trước.
- Các số liệu trong `experiments/simulation/` là **mô phỏng** để minh họa hành vi mô hình. Số liệu
  hiệu năng và tỷ lệ phát hiện của luận văn phải được **đo trong lab** bằng `experiments/`.
- Kịch bản tấn công chỉ chạy khi đặt `ZT_LAB=1`; chỉ dùng trên máy ảo cách ly.
- Mặc định `response.mode=monitor`, `dry_run=true`: agent không tự chặn cho tới khi bạn bật.

## Giấy phép

Mã nguồn: MIT (xem `LICENSE`); phần eBPF (`sensors.bpf.c`): GPL-2.0 (yêu cầu của nhân Linux).

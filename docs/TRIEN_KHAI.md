# Hướng dẫn triển khai lab và chạy thực nghiệm

> Bản Word đầy đủ của tài liệu hệ thống hóa (lý thuyết, mô hình toán học với công thức dạng phương trình Word, kiến trúc, hiện thực, thực nghiệm, hướng dẫn): [`He_thong_hoa_luan_van_ZeroTrust_eBPF_SIEM.docx`](He_thong_hoa_luan_van_ZeroTrust_eBPF_SIEM.docx). Mở bằng Microsoft Word và chọn cập nhật trường để làm mới mục lục.

Tài liệu này dẫn từ con số 0 đến khi thấy cảnh báo Zero Trust trên Wazuh và có số liệu cho
Chương 5. Thời gian ước tính: 3–4 giờ cho lần đầu.

## 0. Mô hình lab

| Máy | Vai trò | Hệ điều hành | Cấu hình tối thiểu | IP (host-only) |
| --- | --- | --- | --- | --- |
| `wazuh-server` | Wazuh manager + indexer + dashboard (SIEM) | Ubuntu 24.04 | 4 vCPU, 8 GB RAM, 50 GB | 192.168.56.10 |
| `web01` | Nút được bảo vệ: nginx + php-fpm, Wazuh agent, ztagent | Ubuntu 22.04 hoặc 24.04 (nhân GA) | 2 vCPU, 4 GB RAM | 192.168.56.20 |
| `attacker` (tùy chọn) | Máy "kẻ tấn công" cho reverse shell, quét cổng | Kali/Ubuntu | 1 vCPU, 2 GB | 192.168.56.30 |

Mạng: một card NAT (cài gói) + một card host-only `192.168.56.0/24`. Bật đồng bộ giờ (NTP)
trên mọi máy: `timedatectl set-ntp true` — cần cho phép đo độ trễ.

## 1. Cài Wazuh server (máy wazuh-server)

```bash
curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh && sudo bash ./wazuh-install.sh -a
sudo tar -O -xvf wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt   # mật khẩu admin
sudo ufw allow 1514/tcp; sudo ufw allow 1515/tcp; sudo ufw allow 443/tcp          # nếu bật ufw
```

Mở `https://192.168.56.10` và đăng nhập `admin`. Khuyến nghị tắt kho gói Wazuh sau khi cài để
tránh nâng cấp ngoài ý muốn (xem tài liệu quickstart của Wazuh). Wazuh 5.x (đang thử nghiệm)
đổi định dạng Active Response và cổng 1517; hướng dẫn này dùng nhánh ổn định 4.x.

## 2. Chuẩn bị nút web01

```bash
sudo apt-get update && sudo apt-get install -y nginx php-fpm git curl gcc auditd apache2-utils
sudo systemctl disable --now auditd        # auditd chỉ dùng làm đối chứng ở bước đo hiệu năng
uname -r                                   # cần >= 5.8
cat /sys/kernel/security/lockdown          # nếu là [confidentiality] thì eBPF không đọc được bộ nhớ nhân
```

### 2.1. Cài Wazuh agent

```bash
sudo apt-get install -y gnupg apt-transport-https
curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | sudo gpg --no-default-keyring \
    --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import && sudo chmod 644 /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
    | sudo tee -a /etc/apt/sources.list.d/wazuh.list
sudo apt-get update
sudo WAZUH_MANAGER="192.168.56.10" apt-get install -y wazuh-agent
sudo systemctl daemon-reload && sudo systemctl enable --now wazuh-agent
```

Kiểm tra trên dashboard: *Agents* → `web01` ở trạng thái *Active*.

### 2.2. Cài ztagent

```bash
git clone https://github.com/cvdoancyber/zt-trust-framework.git
cd zt-trust-framework
sudo ./deploy/install.sh --wazuh --siem-ip 192.168.56.10 --admin-cidr 192.168.56.0/24
sudo ztagent check --load            # môi trường + nạp thử từng chương trình eBPF
sudo ztagent selftest                # kiểm chứng từng cảm biến (cần dừng agent trước: systemctl stop ztagent)
sudo journalctl -u ztagent -f        # chờ dòng "chương trình eBPF đã gắn"
sudo tail -f /var/log/ztagent/alerts.json
```

`install.sh` làm 6 việc: cài phụ thuộc theo backend — **native** (mặc định: `python3-yaml
nftables`, yêu cầu `/sys/kernel/btf/vmlinux`) hoặc **bcc** (`--backend bcc`: thêm `python3-bpfcc
bpfcc-tools linux-headers-$(uname -r)` cho nhân không có BTF); chép agent (kèm `sensors.bpf.o` dựng
sẵn) vào `/opt/ztagent`; tạo `/etc/ztagent/ztagent.yaml`, `rules.d/`, token API và khóa HMAC
`/etc/ztagent/log.key`; cài unit systemd và PEP `/usr/local/sbin/zt-pam-check`; với `--wazuh` thêm
`<localfile>` đọc `/var/log/ztagent/alerts.json` và script Active Response; khởi động dịch vụ.

**Đọc kết quả `selftest`.** Mỗi probe in PASS/FAIL và độ trễ từ thao tác tới khi sự kiện tới user
space. Dòng `file_tier` cho biết tầng giám sát tệp: `fentry` (tầng A — đường dẫn tuyệt đối từ
`bpf_d_path`, bao phủ cả io_uring và đường dẫn tương đối) hoặc `syscall` (tầng B — tracepoint,
so khớp tên trong nhân, phân giải đường dẫn tương đối qua `/proc`). Nếu `fentry__*` báo
`Operation not permitted`, nhân/môi trường không cho phép BPF trampoline (ví dụ một số VM hoặc
lockdown); agent vẫn chạy ở tầng B. Ghi lại kết quả này vào chương 5 (điều kiện thực nghiệm).

**Biên dịch lại đối tượng eBPF** (khi sửa `sensors.bpf.c`): `sudo apt install clang llvm` rồi
`make bpf` (tương đương `python3 -m ztagent build-bpf`); `--regen-header` sinh lại
`vmlinux_zt.h` từ BTF của nhân đang chạy.

**Giai đoạn học baseline.** Mặc định 24 giờ (`baseline.learning_hours`). Với lab, có thể đặt
2–4 giờ rồi để máy chạy tải hợp lệ (bước 6) trước khi chạy kịch bản tấn công.

## 3. Nạp rule ztagent vào Wazuh manager

```bash
# trên wazuh-server, chép tệp từ thư mục siem/wazuh của gói mã
sudo cp ztagent_rules.xml /var/ossec/etc/rules/ztagent_rules.xml
sudo chown wazuh:wazuh /var/ossec/etc/rules/ztagent_rules.xml && sudo chmod 660 /var/ossec/etc/rules/ztagent_rules.xml
sudo /var/ossec/bin/wazuh-logtest      # dán một dòng trong samples/ztagent-samples.json
sudo systemctl restart wazuh-manager
```

Kết quả `wazuh-logtest` mong đợi: `decoder: 'json'`, rule thuộc dải `1100xx`, ví dụ `110106`
cho web shell hoặc `110025` khi Trust Score của nút xuống ISOLATE.

### 3.1. (Tùy chọn) Lưu trường số dạng float để vẽ biểu đồ

Bộ giải mã JSON của Wazuh lưu giá trị thành chuỗi. Để vẽ Trust Score theo thời gian, chèn nội dung
`siem/wazuh/template-zt-fields.json` vào `mappings.properties.data.properties` của
`/etc/filebeat/wazuh-template.json`, rồi:

```bash
sudo systemctl stop filebeat
sudo filebeat setup --index-management -E output.logstash.enabled=false
sudo systemctl start filebeat
```

Chỉ các index tạo sau thời điểm này (index của ngày hôm sau) mới mang kiểu float.

## 4. Bật Active Response

1. Trên manager: chèn `siem/wazuh/ossec-manager-snippet.xml` vào `/var/ossec/etc/ossec.conf`
   (trong `<ossec_config>`), rồi `systemctl restart wazuh-manager`.
2. Trên agent: `install.sh --wazuh` đã chép `zt-response.py` vào
   `/var/ossec/active-response/bin/` (root:wazuh, 750). Có thể chạy thử khô trước:
   `echo '{"dry_run": true, "admin_cidrs": ["192.168.56.0/24"]}' | sudo tee /var/ossec/etc/zt-response.json`.
3. Theo dõi: `sudo tail -f /var/ossec/logs/active-responses.log`.
4. Gỡ cô lập thủ công nếu cần: `sudo nft delete table inet zt_wazuh_isolate` (hoặc chờ timeout 3600 s).

Ánh xạ: rule `110025` (nút ISOLATE) → `zt-isolate` (cô lập mạng, giữ kênh tới manager và SSH từ
dải quản trị); rule `110102/110103/110104` (khai thác nhân, reverse shell, fileless) → `zt-kill`.

## 5. (Tùy chọn) PEP cục bộ qua PAM cho sudo

Giữ sẵn một phiên root khác trước khi sửa PAM. Thêm vào **đầu** `/etc/pam.d/sudo`:

```
auth requisite pam_exec.so quiet /usr/local/sbin/zt-pam-check
```

Mặc định cho phép khi Trust Score hiệu dụng `min(T_nút, T_người_dùng) >= 60` và fail-open khi agent
không chạy; đổi trong `/etc/ztagent/pam.conf` (`MIN_TRUST`, `FAIL_CLOSED`). SOC khôi phục bằng
`sudo ztagent ack --entity user --id <uid>` hoặc `--entity host`.

## 6. Chạy kịch bản và thu số liệu (Chương 5)

### 6.1. Tải hợp lệ (đo báo động nhầm)

```bash
sudo ZT_LAB=1 DURATION=120 ./experiments/benign/run_benign.sh
```

### 6.2. Kịch bản tấn công (MITRE ATT&CK)

```bash
sudo ZT_LAB=1 REPEAT=5 GAP=60 ./experiments/attacks/run_all.sh
# với máy attacker: trên attacker chạy  nc -lvnp 4444 ; trên web01 thêm ATTACKER_IP=192.168.56.30
```

Mỗi kịch bản ghi ground truth vào `/var/log/zt-groundtruth.jsonl`. Giữa hai lượt, xóa rủi ro bền
vững để các lượt độc lập: `sudo ztagent ack --entity host --full`.

### 6.3. Đánh giá

```bash
sudo cp /var/ossec/logs/alerts/alerts.json /tmp/wazuh-alerts.json   # trên manager, rồi chép sang
python3 experiments/analysis/evaluate_detection.py --gt /var/log/zt-groundtruth.jsonl \
    --alerts /var/log/ztagent/alerts.json --wazuh-alerts /tmp/wazuh-alerts.json --out results/detection
python3 experiments/analysis/plot_trust_timeline.py --alerts /var/log/ztagent/alerts.json \
    --gt /var/log/zt-groundtruth.jsonl --out results/trust_timeline.png
```

### 6.4. Đo overhead (so với auditd)

```bash
sudo REPEAT=10 ./experiments/benchmark/run_overhead.sh
python3 experiments/benchmark/analyze_overhead.py --dir experiments/benchmark/results
```

Điều kiện đo: VM không chia sẻ CPU, cố định governor `performance`, tắt dịch vụ không liên quan,
lặp ≥ 10 lần, báo cáo trung bình ± khoảng tin cậy 95% và p-value Welch.

### 6.5. Dashboard Wazuh

- *Threat Hunting / Discover*: lọc `rule.groups:ztagent`; thêm cột `data.zt.rule.name`,
  `data.zt.risk`, `data.zt.trust.host`, `data.zt.decision`.
- *MITRE ATT&CK*: các rule `110102–110114` mang thẻ kỹ thuật, hiện trên ma trận.
- Biểu đồ đường Trust Score: rule `110010` (heartbeat), trục Y = trung bình `data.zt.trust.host`
  (cần bước 3.1), chia theo `agent.name`.

### 6.6. Giai đoạn học: gợi ý ngoại lệ và hiệu chỉnh trọng số

Sau giai đoạn chạy tải hợp lệ (bước 6.1), dùng chính nhật ký cảnh báo để giảm báo động nhầm:

```bash
# (a) ngoại lệ cho cảnh báo lặp lại trong giai đoạn học (rule ZT-* và bộ phát hiện DET-*)
sudo ztagent suggest-exceptions /var/log/ztagent/alerts.json -r /etc/ztagent/rules.d \
     --min-count 20 --out /tmp/60-exceptions.yaml
# (b) hiệu chỉnh trọng số theo nhãn ground truth (tách dữ liệu hiệu chỉnh khỏi dữ liệu đánh giá cuối)
sudo ztagent calibrate -r /etc/ztagent/rules.d --mixed /var/log/ztagent/alerts.json \
     --windows /var/log/zt-groundtruth.jsonl --kappa auto --out /tmp/50-calibrated.yaml \
     --report /tmp/calibration-report.json
# xem xét từng mục rồi mới áp dụng
sudo cp /tmp/60-exceptions.yaml /tmp/50-calibrated.yaml /etc/ztagent/rules.d/
sudo ztagent lint-rules -r /etc/ztagent/rules.d && sudo systemctl restart ztagent
```

Toàn bộ quy trình (học → tấn công → đề xuất) được gói trong
`sudo ZT_LAB=1 ./experiments/calibration/run_calibration.sh`. Tệp overlay chỉ chứa phần ghi đè
(`overrides`, `except_add`, `detector_exceptions`), không sửa `default.yaml`. Trọng số hiệu chỉnh chỉ
đáng tin khi số mẫu đủ lớn: xem `calibration-report.json` (log-loss trên tập giữ lại của kiểm định
chéo so với trọng số chuyên gia).

### 6.7. Kiểm tra toàn vẹn nhật ký

Mỗi bản ghi trong `alerts.json` mang `zt.chain` (epoch, seq, prev, mac = HMAC-SHA256). Sao chép
`/etc/ztagent/log.key` sang máy SIEM (kênh an toàn) và kiểm tra định kỳ:

```bash
ztagent verify-log alerts.json.2 alerts.json.1 alerts.json --key-file log.key
```

Kết quả liệt kê các epoch (mỗi lần agent khởi động lại mà mất trạng thái chuỗi) và mọi lỗi: MAC sai
(sửa nội dung), đứt `seq`/`prev` (xóa, chèn, đổi thứ tự). Cắt bỏ phần đuôi không tự lộ ra trong một
tệp — đối chiếu `seq` của heartbeat cuối cùng đã tới SIEM.

### 6.8. Container và Kubernetes

Trên nút chạy Docker/containerd/CRI-O/podman, agent tự nhận diện container từ cgroup v2 (thực thể
`container` trong Trust Score, trường ECS `container.*`, `orchestrator.*`). Với `response.mode:
local`, mức ISOLATE của container kích hoạt `container_action`: `network` (bảng nft chặn mọi lưu
lượng trừ loopback bên trong network namespace của container; với hostNetwork thì chặn theo
`socket cgroupv2`), `freeze` (`cgroup.freeze=1`, giữ nguyên trạng thái cho điều tra) hoặc `both`.

Triển khai trên cụm Kubernetes:

```bash
docker build -f deploy/k8s/Dockerfile -t <registry>/ztagent:0.3.0 . && docker push <registry>/ztagent:0.3.0
head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > log.key
kubectl apply -f deploy/k8s/ztagent-daemonset.yaml        # sửa image trước khi apply
kubectl -n ztagent create secret generic ztagent-log-key --from-file=log.key=./log.key
kubectl -n ztagent logs ds/ztagent | grep "chương trình eBPF đã gắn"
```

DaemonSet dùng `hostPID` (PID của nút để tự lọc sự kiện), `hostNetwork` (nft của nút), gắn
`/sys/kernel/btf`, `/sys/kernel/tracing`, cgroup2 của nút tại `/host/sys/fs/cgroup`, thư mục
`/var/log/pods`, `/var/log/containers` (tên pod/namespace/container) và ghi cảnh báo ra
`/var/log/ztagent` của nút cho Wazuh agent đọc. Các manifest mới được kiểm tra cú pháp; cần chạy thử
trên cụm lab trước khi dùng.

### 6.9. Điểm bất thường học máy

Mặc định `baseline.scorer: rarity` và `baseline.window.enabled: true`:

* **Cấp sự kiện (Good–Turing):** mỗi cặp hành vi (cha > con, tiến trình > nhóm cổng, tiến trình >
  tệp được giám sát) được chấm theo độ bất ngờ của việc ngữ cảnh sinh ra hành vi mới. Dịch vụ vốn
  chỉ làm vài việc quen thuộc mà đột nhiên chạy `/bin/sh` cho điểm gần 1; shell tương tác vốn hay
  chạy lệnh mới cho điểm thấp.
* **Cấp cửa sổ (rừng cô lập):** mỗi chương trình (tên|uid) và mỗi người dùng được gom thành cửa
  sổ 60 s gồm 13 đặc trưng; mô hình học trên các cửa sổ của pha học (`learning_hours`, tối thiểu
  `min_train_windows` cửa sổ) và lưu ở `state_dir/anomaly_model.json`. Nhật ký agent ghi
  `anomaly_model_trained` khi huấn luyện xong.

Cảnh báo do bất thường có `zt.reason = ANOMALY`; cảnh báo cửa sổ có thêm `zt.anomaly_window`
(điểm, ngưỡng, hai đặc trưng lệch nhiều nhất), cảnh báo cặp hành vi có `zt.anomaly_pairs`. Riêng
điểm bất thường không thể hạ Trust Score dưới khoảng 83,5 (trần `anomaly_cap`), nên mô hình học máy
chỉ khuếch đại bằng chứng chứ không tự cô lập máy. Muốn quay về cách cũ: `scorer: binary`,
`window.enabled: false`.

Đánh giá trên lab bằng dữ liệu thật:

```bash
sudo python3 experiments/anomaly/capture_events.py --out /tmp/events.jsonl &   # ghi sự kiện thô
DURATION=120 bash experiments/benign/run_benign.sh                           # pha học
sudo ZT_LAB=1 REPEAT=3 bash experiments/attacks/run_all.sh                   # pha đánh giá
python3 experiments/anomaly/evaluate_anomaly.py --events /tmp/events.jsonl \
    --gt /var/log/zt-groundtruth.jsonl --phases phases.txt --out results/anomaly
```

`phases.txt` gồm hai dòng `learn_start <epoch>` và `eval_start <epoch>` (thời điểm bắt đầu pha
đánh giá); `experiments/anomaly/` có script mẫu.

## 7. Xử lý sự cố

| Triệu chứng | Nguyên nhân thường gặp | Cách xử lý |
| --- | --- | --- |
| `nhân không có BTF` | Nhân biên dịch không có `CONFIG_DEBUG_INFO_BTF` | Dùng `--backend bcc` (cần headers) hoặc nhân của bản phân phối (Ubuntu ≥ 20.10, Debian 11+ có BTF) |
| `fentry__*: Operation not permitted` | Môi trường chặn BPF trampoline (một số VM, lockdown, seccomp của container) | Bình thường: agent dùng tầng B (`file_tier: syscall`) và `PrivTracker`; ghi nhận trong báo cáo |
| `không gắn được tracepoint` / thiếu tracefs | `/sys/kernel/tracing` chưa được mount | `mount -t tracefs nodev /sys/kernel/tracing` (agent tự thử mount khi chạy bằng root) |
| `Failed to compile BPF module` kèm `struct bpf_timer` / `bpf_wq` (backend bcc) | Bản BCC cũ hơn header nhân | Chuyển sang backend native, hoặc cài BCC mới từ mã nguồn upstream |
| `verify-log` báo MAC sai trên mọi bản ghi | Dùng sai khóa | Kiểm tra `/etc/ztagent/log.key` trên nút và bản sao trên SIEM |
| `ztagent check` báo thiếu headers | Chưa cài `linux-headers-$(uname -r)` | `apt install linux-headers-$(uname -r)`; khởi động lại nếu vừa nâng nhân |
| Probe bị báo "không khả dụng" | Tracepoint không tồn tại trên nhân đó | Bình thường với `open`, `rename`, `chmod` trên arm64; các probe khác vẫn chạy |
| `dropped` tăng trong heartbeat | Ring buffer đầy khi tải cao | Tăng `sensor.ringbuf_pages` (512, 1024); xem lại các tiền tố `/home/` quá rộng |
| Wazuh không nhận bản ghi | `<localfile>` sai đường dẫn, quyền đọc | `grep ztagent /var/ossec/logs/ossec.log`; kiểm tra `/var/log/ztagent/alerts.json` có dữ liệu |
| Rule không khớp | Sai tên trường | `wazuh-logtest` với dòng mẫu; trường lồng nhau dùng dấu chấm (`zt.rule.id`) |
| Active Response không chạy | AR bị tắt trên agent, thiếu quyền script | `active-responses.log`; `ls -l /var/ossec/active-response/bin/zt-response.py` (root:wazuh 750) |
| Quá nhiều MONITOR khi mới cài | Đang học baseline hoặc thiếu ngoại lệ cho ứng dụng | Đợi hết `learning_hours`; chạy `ztagent suggest-exceptions` (mục 6.6) và đặt overlay vào `/etc/ztagent/rules.d/` |
| Bị khóa sudo do PAM | Trust Score < `MIN_TRUST` | Từ phiên root khác: `ztagent ack --entity user --id <uid>` hoặc bỏ dòng pam_exec |

# Hướng dẫn triển khai lab và chạy thực nghiệm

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
git clone <kho-mã-của-bạn> zt-trust-framework   # hoặc giải nén gói zip
cd zt-trust-framework
sudo ./deploy/install.sh --wazuh --siem-ip 192.168.56.10 --admin-cidr 192.168.56.0/24
sudo ztagent check
sudo journalctl -u ztagent -f        # chờ dòng "đã nạp chương trình eBPF"
sudo tail -f /var/log/ztagent/alerts.json
```

`install.sh` làm 6 việc: cài `python3-bpfcc bpfcc-tools linux-headers-$(uname -r) python3-yaml
nftables`; chép agent vào `/opt/ztagent`; tạo `/etc/ztagent/ztagent.yaml`, `rules.d/`, token API;
cài unit systemd và PEP `/usr/local/sbin/zt-pam-check`; với `--wazuh` thêm `<localfile>` đọc
`/var/log/ztagent/alerts.json` và script Active Response; khởi động dịch vụ.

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

## 7. Xử lý sự cố

| Triệu chứng | Nguyên nhân thường gặp | Cách xử lý |
| --- | --- | --- |
| `Failed to compile BPF module` kèm `struct bpf_timer` / `bpf_wq` | Bản BCC cũ hơn header nhân (gói 0.18 trên 22.04, 0.29 với nhân HWE mới) | Dùng nhân GA của bản phân phối, hoặc cài BCC mới từ mã nguồn upstream |
| `ztagent check` báo thiếu headers | Chưa cài `linux-headers-$(uname -r)` | `apt install linux-headers-$(uname -r)`; khởi động lại nếu vừa nâng nhân |
| Probe bị báo "không khả dụng" | Tracepoint không tồn tại trên nhân đó | Bình thường với `open`, `rename`, `chmod` trên arm64; các probe khác vẫn chạy |
| `dropped` tăng trong heartbeat | Ring buffer đầy khi tải cao | Tăng `sensor.ringbuf_pages` (512, 1024); xem lại các tiền tố `/home/` quá rộng |
| Wazuh không nhận bản ghi | `<localfile>` sai đường dẫn, quyền đọc | `grep ztagent /var/ossec/logs/ossec.log`; kiểm tra `/var/log/ztagent/alerts.json` có dữ liệu |
| Rule không khớp | Sai tên trường | `wazuh-logtest` với dòng mẫu; trường lồng nhau dùng dấu chấm (`zt.rule.id`) |
| Active Response không chạy | AR bị tắt trên agent, thiếu quyền script | `active-responses.log`; `ls -l /var/ossec/active-response/bin/zt-response.py` (root:wazuh 750) |
| Quá nhiều MONITOR khi mới cài | Đang học baseline hoặc thiếu ngoại lệ cho ứng dụng | Đợi hết `learning_hours`; thêm `except` vào rule tương ứng trong `/etc/ztagent/rules.d/` |
| Bị khóa sudo do PAM | Trust Score < `MIN_TRUST` | Từ phiên root khác: `ztagent ack --entity user --id <uid>` hoặc bỏ dòng pam_exec |

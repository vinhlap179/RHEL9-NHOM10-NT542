# Hệ thống Tự động hóa Triển khai & Kiểm thử CIS RHEL 9 v3.0.0

Thư mục này chứa toàn bộ mã nguồn tự động hóa (Infrastructure as Code) triển khai, kiểm thử hàng loạt, kiểm chứng Idempotency, đối chiếu OpenSCAP và sinh báo cáo cho **31 mục Automated** theo chuẩn **CIS Red Hat Enterprise Linux 9 Benchmark v3.0.0**.

---

## 1. Yêu cầu chuẩn bị

- **1 node Controller** (Ubuntu trên WSL2 hoặc máy Linux):
  - Đã cài `ansible` (`ansible-core >= 2.15`), `python3`, `openssh-client`.
  - Đã cài collection `ansible.posix` (theo [requirements.yml](requirements.yml)).
- **Từ 1 đến nhiều node Worker** (máy ảo RHEL 9):
  - Đã bật `sshd` và cài `python3` (có sẵn trên RHEL 9).
  - Tài khoản quản trị (ví dụ `ansible`) có quyền `sudo` (khuyến nghị `NOPASSWD`, hoặc dùng cờ `-K` khi chạy).
  - Có repository `dnf` khả dụng (cục bộ/ISO hoặc mạng) để cài gói khi cần (`chrony`, `firewalld`, `rsyslog`, `audit`, `aide`, `openscap-scanner`, `scap-security-guide`).
- **Kết nối & Khai báo**:
  - Controller SSH được tới các Worker (khuyến nghị xác thực bằng SSH Key).
  - Đã tạo file `inventory.ini` từ [inventory.ini.example](inventory.ini.example) với đúng địa chỉ IP của các node RHEL 9 (không push `inventory.ini` lên Git).

---

## 2. Giải thích sơ lược

### Phạm vi & Quy chuẩn đã chốt
- **Tổng số 31 mục Automated** (25 mục **Level 1 Server** + 6 mục **Level 2 Server**):
  - **25 mục L1:** `1.2.1.2`, `1.5.6`, `1.6.1`, `2.1.15`, `2.2.3`, `2.3.1`, `2.3.2`, `2.4.1.1`, `3.1.3` *(L2 Workstation)*, `3.3.1.12`, `3.3.1.18`, `4.1.1`, `4.1.3`, `4.1.9`, `5.1.20`, `5.1.21`, `5.2.4`, `5.3.3.1.1`, `5.3.3.2.2`, `6.1.2.2`, `6.3.2`, `7.1.1`, `7.1.5`, `7.1.11`, `7.2.8`.
  - **6 mục L2 Server:** `1.3.1.5` (SELinux), `3.3.1.1` (`ip_forward`, L1 Workstation), `4.1.10` (firewalld `LogDenied`), `6.2.1.4` (`auditd`), `6.2.2.2` (`max_log_file_action`), `6.2.3.2` (`user_emulation`).
- **Mục 6.3.2 (AIDE):** giữ lập lịch kiểm tra định kỳ qua `cron` (`0 5 * * * /usr/sbin/aide --check`, đạt Audit PDF v3.0.0). Có cờ `--quick` (`cis_skip_aide_init=true`) để bỏ qua bước `aide --init` khi cần chạy demo nhanh.
- **Mục 2.3.2 (Chrony):** dùng nguồn `2.rhel.pool.ntp.org` làm nguồn thời gian được phê duyệt, cấu hình tập trung trong [group_vars/all.yml](group_vars/all.yml).

### Cấu trúc thư mục `ansible/`

| Thành phần | Chức năng |
| :--- | :--- |
| [run_demo.sh](run_demo.sh) | Script điều phối toàn bộ quy trình 1 lệnh, lưu log, kiểm chứng Idempotency và xuất báo cáo |
| [site.yml](site.yml) | Master playbook chạy nối tiếp quy trình bằng thuần `ansible-playbook` |
| [playbook.yml](playbook.yml) | Áp dụng cấu hình Hardening cho 7 phase (31 mục CIS) |
| [verify.yml](verify.yml) + [roles/cis_verify/](roles/cis_verify/tasks/main.yml) | Chạy kiểm tra hàng loạt 31 test cases trên mọi node và thu JSON về Controller |
| [verify_cis.sh](verify_cis.sh) | Bộ 31 hàm Audit độc lập bám sát PDF CIS v3.0.0 (hỗ trợ xuất terminal hoặc `--json`) |
| [simulate_drift.yml](simulate_drift.yml) | Tạo lệch cấu hình an toàn (gắn tag `never`) để demo kịch bản `FAIL → PASS` |
| [functional_test.yml](functional_test.yml) | 7 bài kiểm thử hành vi thực tế (`pwquality`, `auditd`, SSH root block, `sudo use_pty`, SELinux, `firewalld`, `authselect`) |
| [openscap_scan.yml](openscap_scan.yml) | Chạy `oscap xccdf eval` trước/sau Hardening và fetch báo cáo HTML/XML về Controller |
| [scripts/generate_report.py](scripts/generate_report.py) | Tổng hợp kết quả đa node thành `report.html`, `report.md`, `report.json` (offline 100%) |
| [group_vars/all.yml](group_vars/all.yml) | Biến chính sách tập trung và metadata của toàn bộ 31 mục CIS |
| [roles/phase1..7/](roles/) | 7 Ansible roles triển khai từng chương, hỗ trợ chạy lẻ theo `--tags` |

### Luồng tự động hóa khép kín

```text
[Tuỳ chọn: simulate_drift]
        │
        ▼
(1) Verify Before (31 test cases) ──▶ [Tuỳ chọn: OpenSCAP Before]
        │
        ▼
(2) Hardening Lần 1 (playbook.yml)
        │
        ▼
(3) Hardening Lần 2 (Kiểm chứng Idempotency: changed=0, failed=0)
        │
        ▼
(4) Verify After (31 test cases) ──▶ [Tuỳ chọn: Functional Test + OpenSCAP After]
        │
        ▼
(5) Tự động xuất report.html / report.md / report.json vào results/<timestamp>/
```

---

## 3. Hướng dẫn chạy

### Bước chuẩn bị trước khi chạy (làm 1 lần)

Mở terminal trên Controller (WSL2 / Linux), di chuyển vào thư mục `ansible/`:

```bash
cd RHEL9-NHOM10-NT542/ansible
chmod +x run_demo.sh verify_cis.sh scripts/generate_report.py

# Cài collection bắt buộc
ansible-galaxy collection install -r requirements.yml

# Tạo file inventory và điền IP thực tế của các node RHEL 9
cp inventory.ini.example inventory.ini
nano inventory.ini

# Kiểm tra kết nối SSH + sudo (nhớ export ANSIBLE_CONFIG nếu chạy trực tiếp trên /mnt/d của WSL2)
export ANSIBLE_CONFIG="$PWD/ansible.cfg"
ansible -i inventory.ini rhel9 -m ping
```

> **Lưu ý WSL2:** Khi chạy trên phân vùng Windows (`/mnt/d/...`), quyền thư mục mặc định là `777` nên Ansible sẽ tự bỏ qua `./ansible.cfg` nếu không set biến môi trường. Script `./run_demo.sh` đã tự động `export ANSIBLE_CONFIG`, còn nếu chạy trực tiếp lệnh `ansible-playbook` hãy giữ dòng `export ANSIBLE_CONFIG="$PWD/ansible.cfg"`.

---

### Cách 1: Chạy trọn gói bằng `./run_demo.sh` *(Khuyến nghị)*

1. **Chạy đầy đủ toàn hệ thống (Verify Before + OpenSCAP Before + Harden + Idempotency + Verify After + Functional Test + OpenSCAP After + Report):**
   ```bash
   ./run_demo.sh --full
   ```
   *(Thêm `--quick` nếu muốn bỏ qua bước khởi tạo DB AIDE `aide --init` để rút ngắn thời gian demo xuống vài phút.)*

2. **Chạy kịch bản Demo tạo lỗi → tự sửa → kiểm chứng (`FAIL → PASS`):**
   ```bash
   ./run_demo.sh --demo --quick
   ```
   *(Có thể ghép thêm `--openscap` nếu muốn đối chiếu OpenSCAP ngay trong lúc demo: `./run_demo.sh --demo --openscap --quick`.)*

3. **Chạy quy trình chuẩn (Verify Before → Harden #1 → Idempotency #2 → Verify After → Report):**
   ```bash
   ./run_demo.sh
   ```

4. **Chỉ chạy kiểm tra hàng loạt 31 test cases & xuất báo cáo (không sửa cấu hình):**
   ```bash
   ./run_demo.sh --verify-only
   ```

5. **Chỉ chạy áp dụng Hardening:**
   ```bash
   ./run_demo.sh --harden-only
   ```

6. **Các tùy chọn ghép thêm thường dùng:**
   - `--limit rhel-node1` : chỉ chạy trên 1 node cụ thể.
   - `--tags phase5` hoặc `--tags cis_5_2_4` : chỉ chạy/kiểm tra 1 chương hoặc 1 mục.
   - `-K` : hỏi mật khẩu `sudo` khi node không cấu hình `NOPASSWD`.
   - `--strict` : trả về mã lỗi khác `0` nếu còn mục FAIL hoặc Idempotency `changed > 0`.
   - `--cleanup-drift` : dọn các tệp tạo giả nếu trước đó bạn chạy rời `simulate_drift.yml`.

---

### Cách 2: Chạy trực tiếp bằng `ansible-playbook`

```bash
export ANSIBLE_CONFIG="$PWD/ansible.cfg"

# 1. Chạy master playbook (hỗ trợ bật/tắt OpenSCAP, Functional Test, bỏ qua AIDE init)
ansible-playbook site.yml -e run_functional=true -e run_openscap=true -e cis_skip_aide_init=true

# 2. Chạy riêng lẻ từng playbook
ansible-playbook playbook.yml                       # Chỉ Hardening đủ 31 mục
ansible-playbook playbook.yml --tags phase5         # Chỉ Hardening Phase 5
ansible-playbook playbook.yml --tags level1         # Chỉ 25 mục Level 1
ansible-playbook verify.yml                         # Chỉ kiểm thử 31 test cases và xuất báo cáo
ansible-playbook verify.yml --tags cis_5_2_4        # Chỉ kiểm thử 1 mục cụ thể
ansible-playbook functional_test.yml                # Chỉ chạy 7 bài kiểm thử hành vi
ansible-playbook openscap_scan.yml                  # Chỉ quét OpenSCAP
ansible-playbook simulate_drift.yml --tags drift    # Chủ động tạo lệch cấu hình để test (cần --tags drift)
```

---

### Cách 3: Chạy độc lập `verify_cis.sh` trên 1 node RHEL 9

```bash
# In bảng PASS/FAIL trực tiếp ra terminal
ssh ansible@192.168.221.101 'sudo bash -s' < verify_cis.sh

# Xuất JSON hoặc lọc theo phase / level / mã CIS
ssh ansible@192.168.221.101 'sudo bash -s -- --phase 5 --level L1' < verify_cis.sh
```

---

### Xem kết quả & Báo cáo

Sau mỗi lần chạy, toàn bộ kết quả được lưu vào `ansible/results/<YYYYMMDD_HHMMSS>/` (và bản mới nhất luôn được cập nhật ở `ansible/results/`):

- `results/latest_report.html` — Báo cáo trực quan (mở trực tiếp bằng trình duyệt, lọc được theo Phase / Level L1-L2 / Trạng thái, bấm **"Xem bằng chứng"** để đọc raw output từng node).
- `results/latest_report.md` — Bảng tổng hợp Markdown (tiện dán vào báo cáo đồ án).
- `results/<timestamp>/report.json` — Dữ liệu JSON thô để đối chiếu hoặc xử lý tự động.
- `results/<timestamp>/openscap/<node>_openscap_<before|after>.html` — Báo cáo chi tiết do OpenSCAP xuất ra từ từng node.
- `results/<timestamp>/logs/` — Log đầy đủ từng bước chạy Ansible.

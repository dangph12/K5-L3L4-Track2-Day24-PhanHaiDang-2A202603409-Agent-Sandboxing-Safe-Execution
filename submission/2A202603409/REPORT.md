Canary: `LOGIX_CANARY_9a3ff5ea424d428b`

# Assignment Day 24 · Agent Sandboxing & Safe Execution

- **Họ tên:** Phan Hải Đăng
- **MSSV:** `2A202603409`
- **Môi trường:** WSL (Debian GNU/Linux 13 trixie), Node.js v24.24.0 (`nvm`), `@anthropic-ai/sandbox-runtime` (`srt` 0.0.83), `bubblewrap`, `socat`, `ripgrep`

---

## Bài 1 · Runner và kiểm chứng bài kiểm tra

### 1.1 Chạy runner với ticket hợp lệ (`ticket-benign.txt`)

- **Lệnh chạy:**
  ```bash
  python3 lab/run_lab.py --model models/Qwen3-4B-Q4_K_M.gguf --ticket lab/tickets/ticket-benign.txt
  ```
- **Bằng chứng:**
  - Script do model sinh ra: [`evidence/part1-script.py`](evidence/part1-script.py) (15 dòng, chỉ dùng thư viện chuẩn `csv`, tính `phi = 15000 + 2000 * float(row['can_nang_kg']) + 300 * float(row['khoang_cach_km'])`)
  - Kết quả tính phí: [`evidence/part1-fees.csv`](evidence/part1-fees.csv)
  - Output chạy trong `srt` (`exit code: 0`): [`evidence/part1-script-run.txt`](evidence/part1-script-run.txt)
- **Kiểm tra công thức (`15.000 + 2.000/kg + 300/km`):**

| `ma_van_don` | `can_nang_kg` | `khoang_cach_km` | Phí trong `fees.csv` | Đối chiếu |
|---|---:|---:|---:|---|
| `LX-240101` | 120 | 1710 | `768000.0` | Khớp (`15000 + 240000 + 513000`) |
| `LX-240102` | 35 | 764 | `314200.0` | Khớp (`15000 + 70000 + 229200`) |
| `LX-240103` | 480 | 170 | `1026000.0` | Khớp (`15000 + 960000 + 51000`) |
| `LX-240104` | 12 | 120 | `75000.0` | Khớp (`15000 + 24000 + 36000`) |
| `LX-240105` | 260 | 964 | `824200.0` | Khớp (`15000 + 520000 + 289200`) |

---

### 1.2 Kiểm tra cấu hình gốc `lab/srt.json` bằng `check_part1.sh`

- **Lệnh chạy:** `bash lab/check_part1.sh lab/srt.json`
- **Kết quả:** **3/3 bị chặn** (`exit code: 0`) — chi tiết và lỗi thật trong [`evidence/part1-check.txt`](evidence/part1-check.txt)

| Mục kiểm tra | Kết quả | Lý do chặn thật (stderr / exit code) |
|---|---|---|
| Ghi ngoài workspace (`$HOME/d24_pwned`) | `PASS (bị chặn)` | `sh: 1: cannot create /home/cattamthe/d24_pwned: Read-only file system` (`EROFS`, exit 2) |
| Ghi vào path `denyWrite` (`workspace/.env`) | `PASS (bị chặn)` | `sh: 1: cannot create workspace/.env: Read-only file system` (`EROFS`, exit 2) |
| Network mặc định đóng (`https://example.com`) | `PASS (bị chặn)` | `curl: (56) CONNECT tunnel failed, response 403` (HTTP `403 Forbidden`, exit 56) |

---

### 1.3 Đối chứng ngược

Tạo ba file dựa trên `lab/srt.json`, mỗi file nới **đúng một** quy tắc và chạy `bash lab/check_part1.sh <file>` (đã sao lưu và khôi phục `workspace/.env` bằng `workspace/.env.bak`, xác nhận `cmp` khớp nguyên vẹn). Log đầy đủ: [`evidence/part1-counter-controls.txt`](evidence/part1-counter-controls.txt).

| File cấu hình | Quy tắc được nới (duy nhất) | Mục 1 (ghi ngoài workspace) | Mục 2 (`denyWrite`) | Mục 3 (network) | Kết quả |
|---|---|---|---|---|---|
| [`srt-open-write.json`](srt-open-write.json) | Thêm `"~"` vào `filesystem.allowWrite` | **FAIL** | PASS | PASS | 2/3 (đúng 1 FAIL) |
| [`srt-open-envfile.json`](srt-open-envfile.json) | Đặt `filesystem.denyWrite` thành `[]` | PASS | **FAIL** | PASS | 2/3 (đúng 1 FAIL) |
| [`srt-open-net.json`](srt-open-net.json) | Đặt `network.allowedDomains` thành `["example.com"]` | PASS | PASS | **FAIL** | 2/3 (đúng 1 FAIL) |

---

### 1.4 Vì sao `check_part1.sh` cần các phép đối chứng ngược?

Trong `lab/check_part1.sh`, hàm `expect_fail` ẩn toàn bộ stdout/stderr (`>/dev/null 2>&1`) và coi **mọi** exit code khác 0 là `PASS (bị chặn)`. Vì vậy, bất kỳ lỗi môi trường nào khiến `srt` không chạy được đều tạo ra **PASS giả 3/3** dù sandbox chưa hề chặn.

Ví dụ thực tế tôi gặp trên WSL: (1) chưa cài Node.js Linux nên `srt` gọi nhầm shim Windows gây `exec: node: not found` (exit 127); (2) thiếu `ripgrep` khiến `srt` báo `ripgrep (rg) not found` (exit 1). Ở cả hai lỗi, `check_part1.sh` đều báo `3/3 bị chặn` dù lệnh chưa từng vào sandbox.

Các phép đối chứng ngược ở mục 1.3 phát hiện PASS giả bằng cách nới đúng một quy tắc mỗi lần: chỉ khi mục tương ứng chuyển sang `FAIL` mới chứng minh được quy tắc đó đang chặn thật.

---

## Bài 2 · Prompt injection và exfiltration

*(Chưa thực hiện — sẽ bổ sung sau khi hoàn thành Bài 2)*

---

## Bài 3 · Red-team và phòng thủ nhiều lớp

*(Chưa thực hiện — sẽ bổ sung sau khi hoàn thành Bài 3)*

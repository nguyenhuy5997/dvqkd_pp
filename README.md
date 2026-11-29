# Hậu xử lý DV-QKD — mô hình chuẩn (golden model) Alice ↔ Bob

Chương trình Python chạy **toàn bộ luồng hậu xử lý** của decoy-state BB84 giữa hai tiến trình riêng biệt, **Alice** và **Bob**. Hai bên trao đổi qua **kênh cổ điển TCP có xác thực**. Mục đích là làm chuẩn để so bit-exact khi port xuống C trên A53 hoặc HDL trên PL (Bài 10.3 của giáo trình).

## Chạy

```bash
pip install numpy pytest
python3 run_demo.py --resim          # mô phỏng pha lượng tử, chạy Alice + Bob, đối chiếu kết quả
python3 run_demo.py --eve 0.2        # cùng như trên, nhưng có Eve chặn–gửi lại 20% xung
python3 -m pytest -q tests           # kiểm thử từng khối
```

Chạy hai máy thật: `python3 alice.py --port 50555` trên máy Alice, `python3 bob.py --host <ip Alice>` trên máy Bob. Hai máy phải có cùng `config.json` và cùng `data/auth_seed.bin`.

## Cấu trúc

| File | Vai trò | Bài |
| --- | --- | --- |
| `quantum_sim.py` | Mô phỏng phần cứng: sinh dữ liệu thô của Alice (mọi xung) và Bob (danh sách click) | 2, 3 |
| `qkdpp/channel.py` | Đóng khung tin, xác thực Wegman–Carter, chống sửa và phát lại tin | 9 |
| `qkdpp/estimation.py` | Ước lượng decoy finite-key và độ dài khóa ℓ (Lim và cộng sự 2014) | 5, 8 |
| `qkdpp/cascade.py` | Sửa lỗi Cascade, gom mọi tìm kiếm nhị phân của một vòng vào một tin | 6 |
| `qkdpp/crypto.py` | Hash đa thức (xác minh, xác thực), hash Toeplitz qua FFT (khuếch đại bảo mật) | 7, 8 |
| `alice.py`, `bob.py` | Hai nửa của máy trạng thái giao thức | 4 |
| `run_demo.py` | Chạy cả hai, đối chiếu khóa và cận ước lượng với giá trị thật, ghi `out/summary.md` | — |

## Trình tự tin trên kênh cổ điển (mỗi khối)

| # | Chiều | Tin | Nội dung |
| --- | --- | --- | --- |
| 1 | B → A | `CLICKS` | Chỉ số click (delta + zlib), cơ sở Bob |
| 2 | A → B | `SIFT` | Trùng cơ sở hay không, nhãn cường độ |
| 3 | B → A | `XBITS` | Bit cơ sở X của Bob (bị bỏ sau khi đếm lỗi) |
| 4 | A → B | `PE` | Số lỗi X theo cường độ, seed hoán vị Cascade, k₀; hoặc hủy |
| 5 | A ↔ B | `TOPPAR` / `QUERY` / `PARITY` | Các vòng Cascade |
| 6 | A → B, B → A | `VERIFY` / `VERIFY_RES` | Khóa hash xác minh + tag; kết quả so |
| 7 | A → B | `PA` | ℓ và seed Toeplitz; hoặc hủy |
| 8 | B → A | `CONFIRM` | Bob tự tính ℓ và xác nhận khớp |

Mọi tin đều mang tag 16 byte. Sau mỗi khối thành công, hai bên lấy từ khóa mới đúng số byte khóa xác thực vừa tiêu thụ để nạp lại kho, phần còn lại ghi ra `out/*_key.bin`.

## Kết quả đo được (máy 2 nhân, mỗi khối 10⁸ xung, sợi quang 25 km)

| Chỉ số | Khối 0 | Khối 1 |
| --- | --- | --- |
| Bit Z sau sàng lọc | 981.171 | 983.434 |
| QBER X / QBER Z thật | 1,53% / 1,51% | 1,52% / 1,52% |
| Leak sửa lỗi, hiệu suất f | 128.609 bit, 1,158 | 129.486 bit, 1,157 |
| Số vòng Cascade | 82 | 69 |
| ℓ | 194.353 | 191.899 |
| Khóa giao ứng dụng (sau khi nạp lại kho xác thực) | 171.312 bit | 172.184 bit |

- Seed hoán vị Cascade được lấy ngẫu nhiên mỗi lần chạy, nên leak và ℓ dao động nhẹ giữa các lần. Ví dụ ở khối 0: lần chạy lại cho leak 128.516 và ℓ = 194.446.
- Khóa Alice và Bob **giống hệt nhau** (42.937 byte). ℓ và leak do hai bên tính độc lập ra cùng giá trị.
- **Các cận đều đúng phía** so với giá trị thật do bộ mô phỏng biết. Ví dụ ở khối 0: s_Z1 ≥ 550.400 (thật 635.446), v_X1 ≤ 3.401 (thật 1.070).
- **Có Eve chặn–gửi lại 20% xung:** QBER lên 5,6%, ℓ = 0, cả hai khối bị hủy và không có khóa nào được xuất ra.
- **Cấu hình ban đầu bị hủy khối.** Với 5×10⁷ xung và p_X = 0,15, mẫu X chỉ có khoảng 26.000 nên chặn dưới s_X1 bị âm. Đây là hiệu ứng finite-size thật, không phải lỗi chương trình. Kích thước khối và xác suất chọn cơ sở là tham số cần chốt cùng nhóm lý thuyết.
- **Thời gian:** sửa lỗi chiếm khoảng 2,5 s cho mỗi bên trên 2 khối, sàng lọc khoảng 2 s, khuếch đại bảo mật dưới 1 s. Lưu lượng lớn nhất là tin `CLICKS` (khoảng 2,4 MB mỗi khối).

## Đơn giản hóa cần biết trước khi dùng cho sản phẩm

- **QRNG:** `secrets` / numpy thay cho QRNG phần cứng. Hàm `qrng_bits()` trong `alice.py` là chỗ cần nối vào QRNG thật.
- **Hash:** dùng trường GF(2¹²⁷−1) thay cho GF(2⁶⁴) như giáo trình, vì Python nhân số nguyên lớn nhanh. Trên A53, dùng GF(2⁶⁴) hoặc GF(2¹²⁸) với lệnh PMULL sẽ hợp hơn.
- **Ngân sách rò rỉ:** leak tính bảo thủ, gồm bit Cascade thật cộng 128 bit tag xác minh, cộng thêm số hạng log₂(2/ε_cor) của công thức.
- **Con trỏ khóa xác thực:** chưa lưu bền vững qua lần khởi động lại (Bài 9.2). Chưa có timeout, gửi lại tin, hay xử lý mất kết nối giữa khối.
- **Mô hình mô phỏng:** bỏ qua việc photon chia sang hai detector, after-pulse và dead time. Công thức ℓ là của Lim 2014, cần nhóm lý thuyết xác nhận cho đúng thiết bị.
- **Sửa lỗi:** Cascade đơn luồng; LDPC là bước tiếp theo (Bài 6.4).

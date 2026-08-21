Thành viên 1: NGuyễn Xuân Duy Anh - 24100329

Thành viên 2: Đặng Tuấn Anh - 24104164

Thành viên 3: Dương Công Hiếu - 24100502

1. Khảo sát môi trường mạng

Đầu cuối khảo sát là một Linux workspace, sử dụng giao diện eth0 và địa chỉ IPv4 10.0.2.152. Lệnh sudo tshark -c 100 được dùng để bắt 100 gói. Log không cung cấp địa chỉ MAC, gateway, DNS hoặc cấu hình hệ điều hành chi tiết.

2. Khảo sát dịch vụ

Dịch vụ quan sát được là HTTPS trên TCP/443. Máy giao tiếp với bốn địa chỉ: 4.190.51.35 (88 gói), 13.89.179.15 (5 gói), 20.60.139.69 (5 gói) và 20.205.243.168 (2 gói). Không thể xác định tên miền hoặc nội dung ứng dụng vì dữ liệu được mã hóa.

3. Capture và phân tích bằng TShark

Capture kéo dài 0,713 giây, gồm 33.920 byte. Có 63 gói TLS 1.2 và 37 gói TCP; 55 gói đi ra và 45 gói đi vào. Luồng chính là 10.0.2.152 ↔ 4.190.51.35. Một số cảnh báo như “previous segment not captured” xuất hiện do quá trình bắt gói bắt đầu giữa phiên, chưa đủ để kết luận có lỗi mạng.

4. Kết luận

Môi trường mạng hoạt động và trao đổi HTTPS bình thường trong thời điểm khảo sát. TLS bảo vệ nội dung ứng dụng. Để phân tích đầy đủ DNS, bắt tay TCP và TLS, cần bắt gói lâu hơn và lưu trực tiếp thành tệp PCAPNG.


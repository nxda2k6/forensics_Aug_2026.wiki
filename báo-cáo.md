
1. Mục tiêu, phạm vi và nguồn dữ liệu

1.1. Mục tiêu

Mô tả môi trường capture tại một đầu cuối Linux.

Thống kê 100 gói đầu tiên theo giao thức, hướng truyền, dung lượng và đối tác liên lạc.

Phân tích đặc điểm TCP/TLS và các cảnh báo do capture bắt đầu giữa phiên.

Đưa ra kết luận đúng với phạm vi dữ liệu, không suy diễn nội dung đã mã hóa.

1.2. Nguồn và giới hạn

Nguồn duy nhất cho phần cập nhật là đầu ra văn bản của lệnh sudo tshark -c 100 trong workspace /workspaces/forensics_Aug_2026. Log có 100 gói, bắt trên eth0, nhưng không kèm tệp PCAP, cấu hình IP đầy đủ, địa chỉ MAC, gateway, DNS, bảng định tuyến hoặc danh sách cổng lắng nghe. Vì vậy báo cáo chỉ khẳng định những gì xuất hiện trực tiếp trong log.

1.3. Môi trường ghi nhận

Nền tảng. Thông số cập nhật: Linux workspace; chạy tshark bằng sudo; Mức chắc chắn: Trực tiếp từ prompt/log

Giao diện. Thông số cập nhật: eth0; Mức chắc chắn: Trực tiếp từ log

Địa chỉ đầu cuối. Thông số cập nhật: 10.0.2.152; Mức chắc chắn: Suy ra từ tất cả luồng hai chiều

Số gói. Thông số cập nhật: 100; Mức chắc chắn: Trực tiếp từ -c 100

Khoảng thời gian. Thông số cập nhật: 0,713065579 giây; Mức chắc chắn: Timestamp gói 1 đến 100

Kiểu lưu lượng. Thông số cập nhật: TCP/443 và TLS 1.2; Mức chắc chắn: Cột Protocol/Info

2. Thống kê tổng quan capture

Tổng số gói. Giá trị: 100; Diễn giải: Giới hạn bởi tshark -c 100

Thời lượng. Giá trị: 0,713065579 s; Diễn giải: Mẫu rất ngắn, lưu lượng tức thời

Tổng byte theo cột Length. Giá trị: 33.920 byte; Diễn giải: Khoảng 33,1 KiB

Tốc độ trung bình quan sát. Giá trị: ~47.569 byte/s; Diễn giải: Khoảng 380,6 kbit/s

Kích thước gói trung bình. Giá trị: 339,2 byte; Diễn giải: Bị ảnh hưởng bởi ACK 66 byte và TLS lớn

Gói vào. Giá trị: 45 gói / 17.276 byte; Diễn giải: Từ máy chủ về 10.0.2.152

Gói ra. Giá trị: 55 gói / 16.644 byte; Diễn giải: Từ 10.0.2.152 ra máy chủ

2.1. Phân bố giao thức

TLSv1.2. Số gói: 63; Tỷ lệ gói: 63%; Dung lượng: 24.298 byte; Tỷ lệ byte: 71,63%

TCP. Số gói: 37; Tỷ lệ gói: 37%; Dung lượng: 9.622 byte; Tỷ lệ byte: 28,37%

Tổng. Số gói: 100; Tỷ lệ gói: 100%; Dung lượng: 33.920 byte; Tỷ lệ byte: 100%

TLS 1.2 chiếm đa số cả về số gói và dung lượng. Các gói TCP còn lại chủ yếu là ACK, đóng phiên và các segment phục vụ tái lắp ghép PDU. Không có DNS, ICMP, ARP, UDP, QUIC hoặc gói bắt tay TLS được hiển thị trong mẫu 100 gói này.

3. Các phiên và đầu cuối liên lạc

4.190.51.35. Số gói: 88; Cổng/phiên quan sát: 443 ↔ 35810; Đặc điểm: Luồng chính; nhiều TLS Application Data và ACK

13.89.179.15. Số gói: 5; Cổng/phiên quan sát: 443 ↔ 55258; Đặc điểm: Phiên đang kết thúc; có gói trước đó không được capture

20.60.139.69. Số gói: 5; Cổng/phiên quan sát: 443 ↔ 42406; Đặc điểm: Trao đổi TLS 1.2 hai chiều

20.205.243.168. Số gói: 2; Cổng/phiên quan sát: 443 ↔ 37370; Đặc điểm: Một TLS Application Data vào và ACK ra

3.1. Luồng chính 4.190.51.35 ↔ 10.0.2.152

Luồng này chiếm 88% số gói. Log bắt đầu bằng ACK và ngay sau đó là TLS Application Data, chứng tỏ kết nối đã được thiết lập trước thời điểm capture. Hai chiều liên tục trao đổi bản ghi TLS 1.2; vì payload được mã hóa, không thể xác định chính xác ứng dụng hoặc nội dung chỉ từ log này.

ACK liên tục. Frame tiêu biểu: 1-3, 9-14, 36-39...; Ý nghĩa: Điều khiển luồng TCP của phiên có sẵn

TLS Application Data. Frame tiêu biểu: 4-8, 17-23, 29-35...; Ý nghĩa: Payload ứng dụng đã mã hóa

PDU tái lắp ghép. Frame tiêu biểu: 60-61, 92-93; Ý nghĩa: Bản ghi TLS trải qua nhiều TCP segment

Không có SYN/Client Hello. Frame tiêu biểu: Toàn bộ mẫu; Ý nghĩa: Không đủ dữ liệu đo RTT bắt tay hay SNI

3.2. Các luồng phụ

Phiên với 13.89.179.15 có cảnh báo ACKed unseen segment và Previous segment not captured, sau đó đóng bằng FIN/ACK. Đây phù hợp với capture bắt đầu giữa phiên, không nhất thiết là mất gói trên mạng. Hai luồng còn lại chỉ xuất hiện ngắn trong cửa sổ 0,713 giây.


Nhóm sinh viên | Học phần Mạng máy tính

BÁO CÁO PHÂN TÍCH LƯU LƯỢNG MẠNG - CẬP NHẬT

4. Phân tích kỹ thuật và cảnh báo

4.1. Ý nghĩa các cảnh báo TShark

46. Cảnh báo: TCP ACKed unseen segment; Giải thích hợp lý: ACK xác nhận dữ liệu nằm trước thời điểm/cửa sổ capture

56. Cảnh báo: TCP Previous segment not captured; Giải thích hợp lý: Segment trước không có trong mẫu; thường do bắt giữa phiên

60. Cảnh báo: TCP segment of a reassembled PDU; Giải thích hợp lý: Một PDU TLS được ghép từ nhiều segment TCP

92. Cảnh báo: TCP segment of a reassembled PDU; Giải thích hợp lý: PDU chiều máy chủ → client có segment 4.350 byte trong capture offload

Các frame 60 và 92 lớn hơn MTU Ethernet thông thường có thể do cơ chế offload/aggregation của hệ điều hành hoặc môi trường ảo hóa trước khi TShark nhìn thấy gói. Không nên kết luận đây là Ethernet frame nguyên bản trên dây nếu chưa có capture tại điểm độc lập.

4.2. Điều có thể và không thể kết luận

Đầu cuối 10.0.2.152 giao tiếp HTTPS với bốn IP công cộng.. Không thể kết luận từ log hiện có: Tên miền/SNI, URL và nội dung ứng dụng.

TLS 1.2 chiếm 63% số gói trong mẫu.. Không thể kết luận từ log hiện có: Chứng thư, bộ mã, quá trình Client Hello/Server Hello.

Lưu lượng hai chiều gần cân bằng về byte.. Không thể kết luận từ log hiện có: Chất lượng mạng dài hạn, tỷ lệ mất gói hoặc RTT bắt tay.

Capture bắt đầu giữa các kết nối hoạt động.. Không thể kết luận từ log hiện có: Danh sách dịch vụ lắng nghe trên máy hoặc toàn mạng.

5. Đánh giá và khuyến nghị

Mẫu cho thấy hoạt động HTTPS/TLS dày đặc trong một khoảng thời gian rất ngắn; payload được mã hóa.

Không có bằng chứng trực tiếp về DNS, ping hoặc bắt tay TCP/TLS trong 100 gói này.

Các cảnh báo unseen/not captured chủ yếu phản ánh phạm vi capture, chưa đủ để kết luận sự cố mạng.

Tỷ lệ byte vào/ra lần lượt khoảng 50,93% và 49,07%, tương đối cân bằng trong cửa sổ quan sát.

5.1. Capture bổ sung được đề xuất

Lưu PCAP đầy đủ 60 giây. Lệnh / bộ lọc đề xuất: sudo tshark -i eth0 -a duration:60 -w capture_eth0.pcapng

Bắt DNS + TCP handshake + TLS handshake. Lệnh / bộ lọc đề xuất: sudo tshark -i eth0 -f 'tcp port 443 or udp port 53' -w https_dns.pcapng

Hiện Client Hello/SNI. Lệnh / bộ lọc đề xuất: tls.handshake.type == 1

Thống kê hội thoại IP. Lệnh / bộ lọc đề xuất: tshark -r capture_eth0.pcapng -q -z conv,ip

Thống kê phân cấp giao thức. Lệnh / bộ lọc đề xuất: tshark -r capture_eth0.pcapng -q -z io,phs

6. Kết luận

Bộ thông số cập nhật mô tả một capture 100 gói trên eth0 của đầu cuối Linux 10.0.2.152. Trong 0,713 giây, TShark ghi nhận 33.920 byte, gồm 63 gói TLS 1.2 và 37 gói TCP, trao đổi với bốn IP từ xa qua HTTPS. Luồng 4.190.51.35 chiếm 88 gói. Capture bắt đầu giữa các phiên nên không có DNS, SYN hay TLS handshake; vì vậy báo cáo không suy diễn tên miền, ứng dụng hoặc chất lượng mạng dài hạn. Muốn phân tích sâu hơn, cần lưu PCAP dài hơn và chủ động tạo lưu lượng kiểm thử từ trước khi bắt gói.
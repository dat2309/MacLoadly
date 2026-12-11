# Bảo mật MacLoadly

## Phiên Apple và khóa ký

MacLoadly xác minh chữ ký gói ứng dụng trước khi xử lý phiên Apple. Phiên Apple, dữ liệu chờ 2FA, chứng chỉ, khóa riêng, định danh anisette và dữ liệu ghép đôi được giữ trong bộ nhớ của tiến trình MacLoadly. Đăng xuất giải phóng dữ liệu phiên. Sau khi thoát app, cần đăng nhập và nhập lại file .p12 nếu dùng chứng chỉ Xcode. MacLoadly phiên bản này không đọc hoặc ghi kho phiên cũ trong Keychain hay trên đĩa.

Mật khẩu và mã xác thực được dùng trong quá trình đăng nhập. App xóa các trường này khi đóng cửa sổ xác thực.

Bộ ký mở khóa trong bộ nhớ và kiểm tra chứng chỉ, team, thời hạn, UDID và Bundle ID với provisioning profile trước khi dùng. App giữ account và team gốc của một mục khi gia hạn. Khi nhập chứng chỉ Xcode, app đối chiếu với danh sách chứng chỉ của team tại Apple. Thao tác thu hồi thủ công yêu cầu xác nhận và đối chiếu lại tài khoản, team, serial và fingerprint.

## Kết nối mạng

Luồng đăng nhập và provisioning chỉ gọi các API Apple và anisette đã định tuyến. Các kết nối dùng TLS với chứng chỉ của macOS và các CA Apple cần thiết được đóng gói. App chặn chuyển hướng HTTP và ghi tên miền, phương thức cùng đường dẫn API trong audit log.

Anisette tại `mac-ani.jkcoxson.com` nhận định danh máy và dữ liệu provisioning anisette. Email, mật khẩu, mã xác thực và token dành cho Apple đi qua các API Apple. App áp dụng thời hạn và khoảng chờ gửi lại mã SMS trong luồng 2FA. Phiên đăng nhập, cấp chứng chỉ và gia hạn với tài khoản Apple thật cần được kiểm tra khi chạy trên thiết bị đích.

## Thiết bị

Bonjour chỉ dẫn tới địa chỉ mạng nội bộ và cổng Lockdown. MacLoadly đối chiếu UDID và ghép đôi trước khi cài. Các phiên Lockdown TLS kiểm tra chứng chỉ thiết bị từ bản ghi ghép đôi. CoreDevice tùy chọn dùng công cụ đi kèm Xcode và nhận đường dẫn IPA đã ký cùng định danh thiết bị để cài.

MacLoadly cài đè trong luồng gia hạn và chỉ dọn file IPA tạm của lần cài. Khi thiết bị báo lỗi xác minh, app xin profile mới trước khi thử lại. Việc giữ dữ liệu app trên iPhone còn phụ thuộc iOS, team và quyền của provisioning profile. Bộ giải nén kiểm tra đường dẫn và symbolic link trong IPA.

## Phạm vi

Bản phát hành cục bộ dùng chữ ký ad hoc. Khả năng ký và đóng gói có thể được kiểm tra với chứng chỉ và IPA mẫu. Việc iOS chấp nhận và mở một app còn phụ thuộc chứng chỉ Apple, profile, thiết bị và phiên bản iOS thực tế.

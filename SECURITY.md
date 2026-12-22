# Bảo mật MacLoadly

## Phiên Apple và khóa ký

MacLoadly xác minh chữ ký trước khi xử lý phiên Apple. File `session-v2.enc` được mã hóa bằng AES-256-GCM với khóa ngẫu nhiên trong `session.key`. Cả hai nằm trong thư mục dữ liệu MacLoadly, được ghi nguyên tử với quyền `0600`. Ai đọc được cả hai file có thể giải mã phiên, kể cả phần mềm chạy với quyền của cùng tài khoản macOS.

Mật khẩu Apple, mã 2FA và trạng thái chờ xác thực không được ghi vào file. MacLoadly dùng phiên mới nếu trước đó bạn đã tạo kho có mật khẩu. File kho cũ được giữ lại. Đăng xuất xóa phiên Apple và giữ các khóa ký trong Keychain, kể cả khóa nhập từ .p12.

MacLoadly lưu mỗi tài khoản trong một mục Keychain cục bộ loại generic password của dịch vụ `vn.ntd.NTDLoadly.signing.v2`. Mục này chứa các cặp chứng chỉ DER và khóa riêng PEM, thông tin đối chiếu và yêu cầu cấp chứng chỉ đang chờ. App tạo `SecIdentity` trong bộ nhớ. Các khóa này có thể xuất được. Khi bạn xác nhận xin mới, app lưu khóa và đọc lại trước khi gửi yêu cầu. Nếu mất kết nối, lần ký sau sẽ tìm chứng chỉ khớp với khóa đang chờ.

Khi đọc danh tính ký hoặc đăng xuất, MacLoadly chuyển các bản ghi ký từ `session-v2.enc` vào Keychain. App chỉ bỏ bản ghi trong phiên sau khi đọc lại dữ liệu vừa lưu thành công. Nếu chuyển thất bại, app dừng thao tác để giữ bản gốc. Kho Keychain cũ `vn.ntd.NTDLoadly.secrets.v1` chỉ được đọc khi bạn chọn khôi phục. App chỉ lấy danh tính ký của tài khoản đang chọn và giữ nguyên kho cũ, kể cả khi xóa khóa ở kho mới.

File sao lưu .p12 được bảo vệ bằng mật khẩu do người dùng đặt và tạo với quyền `0600`. Người có file và mật khẩu có thể dùng khóa ký. Xóa bản sao của MacLoadly và thu hồi chứng chỉ tại Apple là hai thao tác độc lập, mỗi thao tác cần xác nhận riêng.

Bộ ký mở khóa trong bộ nhớ và kiểm tra chứng chỉ, team, thời hạn, UDID và Bundle ID với provisioning profile trước khi dùng. App giữ account và team gốc của một mục khi gia hạn. Khi nhập chứng chỉ Xcode, app đối chiếu với danh sách chứng chỉ của team tại Apple. Thao tác thu hồi thủ công yêu cầu xác nhận và đối chiếu lại tài khoản, team, serial và fingerprint.

## Kết nối mạng

Luồng đăng nhập và provisioning chỉ gọi các API Apple và anisette đã định tuyến. Các kết nối dùng TLS với chứng chỉ của macOS và các CA Apple cần thiết được đóng gói. App chặn chuyển hướng HTTP và ghi tên miền, phương thức cùng đường dẫn API trong audit log. Với yêu cầu đăng nhập GrandSlam, app ghi thêm mã trạng thái HTTP, không ghi header hay nội dung yêu cầu và phản hồi. Với bước lấy số tin cậy và gửi SMS, nhật ký còn ghi thời điểm, số lượt gửi mà URLSession quan sát được và mã phản hồi HTTP.

MacLoadly chỉ cho phép anisette tại `ani.stikstore.app`, `mac-ani.jkcoxson.com` và `new.ani.sidestore.io`. Mỗi máy chủ nhận định danh máy và dữ liệu provisioning riêng, được lưu tách biệt trong kho mã hóa. Dữ liệu từ phiên bản cũ chỉ dùng lại cho jkcoxson. Nút **Kiểm tra** chỉ gửi GET đến `/v3/client_info`, không đọc kho phiên.

Chế độ tự động có thể liên hệ cả ba máy chủ. Chọn thủ công để giới hạn kết nối anisette ở một máy chủ. App dừng khi xác minh TLS hoặc kiểm tra chính sách mạng thất bại. Email, mật khẩu, mã xác thực và token dành cho Apple đi qua các API Apple. App giữ nguyên máy chủ trong luồng 2FA và áp dụng thời hạn cùng khoảng chờ gửi lại mã SMS. Phiên đăng nhập, cấp chứng chỉ và gia hạn với tài khoản Apple thật cần được kiểm tra khi chạy trên thiết bị đích.

## Thiết bị

Bonjour chỉ dẫn tới địa chỉ mạng nội bộ và cổng Lockdown. MacLoadly đối chiếu UDID và ghép đôi trước khi cài. Các phiên Lockdown TLS kiểm tra chứng chỉ thiết bị từ bản ghi ghép đôi. CoreDevice tùy chọn dùng công cụ đi kèm Xcode và nhận đường dẫn IPA đã ký cùng định danh thiết bị để cài.

MacLoadly cài đè trong luồng gia hạn và chỉ dọn file IPA tạm của lần cài. Khi thiết bị báo lỗi xác minh, app xin profile mới trước khi thử lại. Việc giữ dữ liệu app trên iPhone còn phụ thuộc iOS, team và quyền của provisioning profile. Bộ giải nén kiểm tra đường dẫn và symbolic link trong IPA.

## Phạm vi

Bản phát hành cục bộ dùng chữ ký ad hoc. Khả năng ký và đóng gói có thể được kiểm tra với chứng chỉ và IPA mẫu. Việc iOS chấp nhận và mở một app còn phụ thuộc chứng chỉ Apple, profile, thiết bị và phiên bản iOS thực tế.

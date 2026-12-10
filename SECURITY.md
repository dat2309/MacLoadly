# Phạm vi bảo vệ của MacLoadly 0.2

Rà soát ngày 10/12/2026, trước khi sử dụng tài khoản Apple thật. Không phải chứng nhận an toàn, kiểm toán độc lập hay pentest toàn bộ dependencies.

## Thay đổi đã triển khai

1. Token phiên Apple, dữ liệu chờ 2FA, certificate chứa khóa riêng, P12 và định danh anisette nằm trong **macOS Keychain**, không đồng bộ iCloud. Chỉ app Swift gọi Security framework; không có CLI helper có thể dùng để đọc vault thật.
2. App và Python trao đổi dữ liệu qua pipe. Không đặt mật khẩu/token trong argv, cấu hình hay log. Giao diện chỉ nhận email/trạng thái và không nhận vault. Đóng màn hình đăng nhập xóa các biến password/code trong giao diện; điều này không đồng nghĩa bảo đảm xóa mọi bản sao khỏi bộ nhớ.
3. Khóa riêng giải mã trong bộ nhớ, truyền một lần tới zsign qua anonymous pipe dưới dạng PEM. Certificate tương ứng được zsign đọc từ provisioning profile. Không có file P12/private key rõ trong luồng mới. Đã kiểm thử ký thật một IPA tổng hợp bằng chứng chỉ giả; kết quả này không chứng minh cài được lên iOS.
4. Python chạy `-I -B`, môi trường con được tạo từ danh sách tối thiểu, không kế thừa `PYTHONPATH`, proxy, netrc hoặc lựa chọn CA/provider từ shell. Tắt Python logging và core dump; lỗi server/engine thô không được lưu/hiển thị.
5. Kiểm tra chữ ký/resources của app trước khi đọc Keychain. Kiểm tra SHA-256 và danh sách 26 file Python/CA của EmLoad trước khi dùng engine. Không tự chấp nhận engine thay đổi.
6. Thời gian chờ 2FA tối đa 10 phút; mã phải gồm 6 chữ số và email phải khớp phiên đang chờ. Không tự động thử lại mật khẩu. Engine chưa hỗ trợ gửi mã SMS.
7. Phát hiện file phiên/khóa từ bản cũ thì chặn đăng nhập/ký tự động cho tới khi chuyển đổi. Chuyển đổi hai bước: lưu Keychain, đọc lại và đối chiếu trong một yêu cầu mới, sau đó mới gỡ file cũ. Không bảo đảm loại bỏ bản sao trong Time Machine, APFS snapshot, bộ nhớ/swap hoặc phần mềm backup.

## Kết nối khi sử dụng

| Đích | Dữ liệu/mục đích | Giới hạn |
|---|---|---|
| `gsa.apple.com` | SRP, giá trị xác thực từ mật khẩu, 2FA, token phiên và provisioning máy | Chỉ 5 API đã liệt kê trong code, HTTPS/443 |
| `developerservices2.apple.com` | Token developer, CSR công khai, đăng ký thiết bị/App ID, certificate và profile | Chỉ API cần cho provisioning; không cho gọi API xóa App ID tùy ý |
| `mac-ani.jkcoxson.com` | Định danh máy ngẫu nhiên, `adi_pb`, `spim`, `ptm`, `tk` của giao thức provisioning, lấy anisette headers | HTTPS/WSS, đúng route và cấu trúc dữ liệu; không gửi email/mật khẩu/mã 2FA/token tài khoản trong luồng được rà soát |
| iPhone qua usbmuxd | IPA đã ký, thao tác cài và thông tin thiết bị | USB hoặc mạng nội bộ đã ghép đôi |

`ptm`/`tk` là dữ liệu của giao thức provisioning; không nên gọi toàn bộ dữ liệu gửi sang anisette là “không có token”. Chúng khác token đăng nhập tài khoản Apple. Dịch vụ cũng nhìn thấy IP của Mac và thời điểm kết nối.

Các lời gọi HTTP của engine đi qua kiểm tra exact host/path/method, TLS bắt buộc, tắt redirects/proxy. Không dùng fallback tự động sang dịch vụ anisette khác. Gửi header tài khoản Apple hay trường ngoài schema đến anisette bị chặn. Nhật ký chỉ ghi host, method, path cố định hoặc sự kiện `blocked`.

GitHub/PyPI vẫn được dùng **khi setup/build**, có thể theo CDN/redirect của nhà cung cấp trong bước này. Policy runtime không áp dụng cho pip/git hay mọi chương trình trên Mac.

## Bằng chứng đã có

- 27 kiểm thử tự động đạt, gồm policy mạng, migration không mất dữ liệu, engine thật với token giả, không ghi bí mật giả ra file và ký IPA tổng hợp bằng zsign 1.1.3.
- Security framework ghi/đọc/cập nhật thành công trong keychain tạm riêng; keychain test được xóa sau khi kiểm tra.
- Probe HTTPS không có tài khoản tới `/v3/client_info` trả HTTP 200; audit chỉ ghi host/method/path. Không gửi Apple ID, password, 2FA hoặc session thật.
- Build app và kiểm tra `codesign --verify --deep --strict`/Info.plist thành công.
- Smoke test bản app đã ký đi qua Swift → Python isolated → engine được gia cố thành công với vault giả rỗng; không đọc/ghi Keychain tài khoản.

## Giới hạn còn lại

- Chưa đăng nhập Apple thật, chưa kiểm tra toàn bộ lưu lượng đăng nhập/provisioning trên thiết bị thực, chưa xác minh SMS/Wi-Fi/gia hạn thật. Không thể suy ra tài khoản chính “an toàn tuyệt đối” từ các kiểm thử trên.
- Allowlist là lớp bảo vệ các call site đã rà soát, **không phải firewall của hệ điều hành**. Python dependencies/native libraries, Python interpreter, công cụ zsign và máy Mac vẫn thuộc chuỗi tin cậy. Manifest không kiểm toán/harden toàn bộ hơn 100 Python packages và không ngăn mọi hành vi của code độc hại cùng tiến trình.
- `.venv`/engine vẫn nằm trong workspace có quyền ghi của tài khoản macOS. Chữ ký ad hoc và manifest phát hiện thay đổi nhất định; không tạo danh tính nhà phát triển đáng tin cậy như Developer ID/notarization và không chống hoàn toàn việc kẻ có quyền trên Mac thay cả app.
- Keychain giảm nguy cơ đọc token bằng cách mở file; không bảo vệ tuyệt đối trước malware chạy với quyền người dùng, root, debugger/keylogger hoặc việc người dùng cấp quyền Keychain cho phần mềm giả mạo.
- Bí mật tồn tại trong bộ nhớ app/Python/zsign trong lúc dùng. Không cam kết zeroization hoàn toàn hay bảo vệ mọi trường hợp swap/crash dump của hệ điều hành.
- Đăng xuất xóa phiên cục bộ khỏi vault; không bảo đảm Apple thu hồi token từ xa. Khóa ký còn được giữ trong Keychain để không làm hỏng các app đã ký.
- Keychain không truy cập được thì dừng; gia hạn nền có thể cần mở khóa/cấp quyền lại sau rebuild. Không nên chọn cấp quyền cho một app lạ chỉ vì tên giống MacLoadly.

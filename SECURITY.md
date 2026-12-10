# Phạm vi bảo vệ của MacLoadly 0.3

Rà soát ngày 10/12/2026, trước khi sử dụng tài khoản Apple thật. Không phải chứng nhận an toàn, kiểm toán độc lập hay pentest toàn bộ dependencies.

## Thay đổi đã triển khai

1. Token phiên Apple, dữ liệu chờ 2FA, certificate chứa khóa riêng, P12 và định danh anisette nằm trong **macOS Keychain**, không đồng bộ iCloud. Chỉ app Swift gọi Security framework; không có CLI helper có thể dùng để đọc vault thật.
2. App và Python trao đổi dữ liệu qua pipe. Không đặt mật khẩu/token trong argv, cấu hình hay log. Giao diện chỉ nhận email/trạng thái và không nhận vault. Đóng màn hình đăng nhập xóa các biến password/code trong giao diện; điều này không đồng nghĩa bảo đảm xóa mọi bản sao khỏi bộ nhớ.
3. Khóa riêng giải mã trong bộ nhớ, truyền một lần tới zsign qua anonymous pipe dưới dạng PEM. Certificate tương ứng được zsign đọc từ provisioning profile. Không có file P12/private key rõ trong luồng mới. Đã kiểm thử ký thật một IPA tổng hợp bằng chứng chỉ giả; kết quả này không chứng minh cài được lên iOS.
4. Python chạy `-I -B`, môi trường con được tạo từ danh sách tối thiểu, không kế thừa `PYTHONPATH`, proxy, netrc hoặc lựa chọn CA/provider từ shell. Tắt Python logging và core dump; lỗi server/engine thô không được lưu/hiển thị.
5. Kiểm tra chữ ký/resources của app trước khi đọc Keychain. Kiểm tra SHA-256 và danh sách 26 file Python/CA của EmLoad trước khi dùng engine. Không tự chấp nhận engine thay đổi.
6. Thời gian chờ 2FA tối đa 10 phút; mã phải gồm 6 chữ số và email phải khớp phiên đang chờ. Không tự động thử lại mật khẩu. Bản 0.5 hỗ trợ luồng yêu cầu/xác nhận SMS bằng số tin cậy Apple trả về; chưa kiểm chứng gửi mã thật. Không tự chọn ID số giả định hoặc tự gửi lại.
7. Phát hiện file phiên/khóa từ bản cũ thì chặn đăng nhập/ký tự động cho tới khi chuyển đổi. Chuyển đổi hai bước: lưu Keychain, đọc lại và đối chiếu trong một yêu cầu mới, sau đó mới gỡ file cũ. Không bảo đảm loại bỏ bản sao trong Time Machine, APFS snapshot, bộ nhớ/swap hoặc phần mềm backup.

## Kết nối khi sử dụng

| Đích | Dữ liệu/mục đích | Giới hạn |
|---|---|---|
| `gsa.apple.com` | SRP, giá trị xác thực từ mật khẩu, 2FA, token phiên và provisioning máy | Chỉ 5 API đã liệt kê trong code, HTTPS/443 |
| `developerservices2.apple.com` | Token developer, CSR công khai, đăng ký thiết bị/App ID, certificate và profile | Chỉ API cần cho provisioning; không cho gọi API xóa App ID tùy ý |
| `mac-ani.jkcoxson.com` | Định danh máy ngẫu nhiên, `adi_pb`, `spim`, `ptm`, `tk` của giao thức provisioning, lấy anisette headers | HTTPS/WSS, đúng route và cấu trúc dữ liệu; không gửi email/mật khẩu/mã 2FA/token tài khoản trong luồng được rà soát |
| iPhone qua usbmuxd hoặc TCP nội bộ | IPA đã ký, thao tác cài và thông tin thiết bị | USB hoặc địa chỉ Bonjour nội bộ, kiểm tra ghép đôi và UDID trước khi dùng |

`ptm`/`tk` là dữ liệu của giao thức provisioning; không nên gọi toàn bộ dữ liệu gửi sang anisette là “không có token”. Chúng khác token đăng nhập tài khoản Apple. Dịch vụ cũng nhìn thấy IP của Mac và thời điểm kết nối.

Các lời gọi HTTP của engine đi qua kiểm tra exact host/path/method, TLS bắt buộc, tắt redirects/proxy. Không dùng fallback tự động sang dịch vụ anisette khác. Gửi header tài khoản Apple hay trường ngoài schema đến anisette bị chặn. Nhật ký chỉ ghi host, method, path cố định hoặc sự kiện `blocked`.

Bản 0.3.1 thêm Bonjour native để dò iPhone với quyền Local Network của MacLoadly. Địa chỉ từ Bonjour chỉ được dùng khi là IP nội bộ unicast và cổng lockdown 62078; không quét dải IP. Pair record thiết bị được lấy từ ghép đôi Mac hiện có và giữ trong Keychain. Dò thiết bị không tạo ghép đôi mới; thiết bị chưa xác thực không được tự gia hạn. Thư viện lockdown có thể cần file PEM tạm để thiết lập TLS thiết bị; giới hạn không tạo file khóa rõ ở phần ký IPA không đồng nghĩa mọi thư viện TLS đều xử lý khóa hoàn toàn trong bộ nhớ.

Bản 0.4 có nhánh CoreDevice tùy chọn trên máy có Xcode. Chỉ gọi công cụ Apple hiện có để lấy JSON thiết bị, kết nối/preflight và cài app đã ký. Không truyền vault, mật khẩu hay token Apple cho `devicectl`; file JSON tạm được xóa sau yêu cầu. Nhánh này không chịu HTTP allowlist Python và dùng dịch vụ ghép đôi/transport do Apple quản lý. Không sao chép công cụ Xcode vào DMG và không thay đổi ghép đôi. Trước khi cài phải khớp UDID, paired và capability installapp; không tự gỡ app khi lỗi. Giải nén IPA chặn đường dẫn/symlink ra ngoài thư mục tạm.

GitHub/PyPI vẫn được dùng **khi setup/build**, có thể theo CDN/redirect của nhà cung cấp trong bước này. Policy runtime không áp dụng cho pip/git hay mọi chương trình trên Mac.

## Bằng chứng đã có

- 55 kiểm thử tự động đạt, gồm policy mạng, migration không mất dữ liệu, engine thật với token giả, ký IPA tổng hợp bằng zsign 1.1.3, Wi-Fi và CoreDevice.
- Security framework ghi/đọc/cập nhật thành công trong keychain tạm riêng; keychain test được xóa sau khi kiểm tra.
- Probe HTTPS không có tài khoản tới `/v3/client_info` trả HTTP 200; audit chỉ ghi host/method/path. Không gửi Apple ID, password, 2FA hoặc session thật.
- Build app và kiểm tra `codesign --verify --deep --strict`/Info.plist thành công.
- Smoke test bản app đã ký đi qua Swift → Python isolated → engine được gia cố thành công với vault giả rỗng; không đọc/ghi Keychain tài khoản.

## Giới hạn còn lại

- Chưa đăng nhập Apple thật, chưa kiểm tra toàn bộ lưu lượng đăng nhập/provisioning trên thiết bị thực, chưa xác minh SMS/Wi-Fi/gia hạn thật. Không thể suy ra tài khoản chính “an toàn tuyệt đối” từ các kiểm thử trên.
- Allowlist là lớp bảo vệ các call site đã rà soát, **không phải firewall của hệ điều hành**. Python dependencies/native libraries, Python interpreter, công cụ zsign và máy Mac vẫn thuộc chuỗi tin cậy. Manifest không kiểm toán/harden toàn bộ hơn 100 Python packages và không ngăn mọi hành vi của code độc hại cùng tiến trình.
- Bản 0.3 nhúng interpreter, engine, packages và thư viện native trong app; không sử dụng `.venv`/engine bên ngoài khi chạy. Không đóng gói Keychain, token hoặc IPA cá nhân. Chữ ký ad hoc và manifest phát hiện thay đổi nhất định; không tạo danh tính nhà phát triển đáng tin cậy như Developer ID/notarization và không chống hoàn toàn việc kẻ có quyền trên Mac thay cả app.
- Keychain giảm nguy cơ đọc token bằng cách mở file; không bảo vệ tuyệt đối trước malware chạy với quyền người dùng, root, debugger/keylogger hoặc việc người dùng cấp quyền Keychain cho phần mềm giả mạo.
- Bí mật tồn tại trong bộ nhớ app/Python/zsign trong lúc dùng. Không cam kết zeroization hoàn toàn hay bảo vệ mọi trường hợp swap/crash dump của hệ điều hành.
- Đăng xuất xóa phiên cục bộ khỏi vault; không bảo đảm Apple thu hồi token từ xa. Khóa ký còn được giữ trong Keychain để không làm hỏng các app đã ký.
- Keychain không truy cập được thì dừng; gia hạn nền có thể cần mở khóa/cấp quyền lại sau rebuild. Không nên chọn cấp quyền cho một app lạ chỉ vì tên giống MacLoadly.

Bản 0.5 bổ sung GET `/auth`, PUT `/auth/verify/phone`, POST `/auth/verify/phone/securitycode` trên `gsa.apple.com` vào allowlist. Không bổ sung dịch vụ bên thứ ba. Chỉ số đã được Apple trả về mới có thể được chọn; UI chỉ nhận ID và hai số cuối. Cooldown được lưu cả khi yêu cầu gửi thất bại; expiry dựa trên thời điểm tạo phiên, không được kéo dài bởi gửi lại. Sau khi xác nhận mã thành công, retry bước lấy token không gửi lại OTP đã được xác nhận. Chưa dùng tài khoản thật để kiểm chứng toàn bộ luồng.

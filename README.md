# NTDLoadly

Ứng dụng macOS cá nhân để cài IPA và tự ký lại app iPhone/iPad qua USB hoặc Wi-Fi.
Giao diện, thư viện IPA và bộ lập lịch được viết riêng bằng SwiftUI/Python.
Phần Apple ID, provisioning, ký và cài đặt sử dụng engine [EmLoad](https://github.com/EmCommunity/EmLoad)
ở commit `5c30bc5132d8c4ffc91b903a6faa763d15a9a3df`, cùng [zsign](https://github.com/zhlynn/zsign).
Đây là phiên bản đầu, chưa xác minh cài/gia hạn trên thiết bị thực với tài khoản Apple.

## Mở bản đã build trên Mac này

```sh
open dist/NTDLoadly.app
```

1. Kết nối iPhone bằng cáp, mở khóa và chọn **Trust This Computer**.
2. Bật **Developer Mode** trên iPhone nếu iOS yêu cầu.
3. Trong Finder → iPhone → General, bật **Show this iPhone when on Wi-Fi** và Apply.
4. Trong NTDLoadly, đăng nhập Apple và nhập mã xác thực khi được yêu cầu.
5. Chọn đúng thiết bị, bấm **Thêm IPA…**, chờ ký/cài hoàn tất.
6. Bật **Mở NTDLoadly khi đăng nhập Mac**. Cho phép trong Login Items nếu macOS yêu cầu.
7. Giữ **Tự gia hạn mỗi 24 giờ** bật. Đóng cửa sổ vẫn chạy ở menu bar; **Thoát NTDLoadly** sẽ dừng việc kiểm tra cho đến khi mở lại.

App Mac được ký ad hoc trên chính máy này, không sử dụng provisioning profile iOS 7 ngày.
Không cần app đồng hành trên iPhone. Bản build hiện dùng Python tại `.venv` trong thư mục dự án:
giữ nguyên vị trí thư mục `NTDLoadly`; nếu di chuyển dự án, chạy build lại.
Không phải gói phân phối độc lập/notarized cho các Mac khác.

## Cơ chế tự gia hạn

- Khi app Mac khởi động, khi Mac thức dậy và mỗi 5 phút, kiểm tra thư viện.
- Mỗi app có thiết bị đích, tài khoản/team ký, định danh, IPA nguồn, thời hạn thật và lần thành công gần nhất.
- Đến 24 giờ sau lần thành công trước, chỉ ký lại nếu đúng iPhone đang kết nối. App còn dưới 24 giờ hoặc chưa xác định hạn được ưu tiên kiểm tra sớm.
- Không kết nối thì chờ vòng tiếp theo; không đánh dấu thành công. Cùng Wi-Fi cần thiết bị đã ghép đôi, có thể truy cập qua usbmuxd và mạng không chặn giao tiếp giữa các máy.
- Lỗi ký/cài áp dụng thời gian chờ tăng dần, từ 5 phút đến tối đa 320 phút; **Gia hạn** thủ công bỏ qua thời gian chờ.
- Sau khi cài lại, chỉ ghi nhận gia hạn thành công nếu profile mới còn hiệu lực và có hạn lớn hơn profile cũ. Apple trả lại hạn cũ thì hiển thị lỗi và thử lại sau.
- Cài đè giữ nguyên bundle ID và team đã dùng. Không gỡ app trước khi cài lại. Việc giữ dữ liệu còn phụ thuộc app và các entitlement mà tài khoản Apple cho phép.
- App được thêm bằng NTDLoadly mới được tự quản lý; không tự nhập app từ Sideloadly/AltStore. Cần IPA nguồn để ký lại.
- Nút thùng rác chỉ ngừng quản lý, không gỡ app trên iPhone.

Mac phải thức, app phải chạy và có kết nối Internet đến Apple khi ký. Nếu Mac tắt nhiều ngày đến khi app iPhone hết hạn, mở NTDLoadly và kết nối iPhone để thử ký/cài lại.
Giới hạn tài khoản Apple miễn phí và các entitlement vẫn do Apple quyết định; NTDLoadly không bỏ qua chúng.
Phiên bản đầu loại bỏ app extensions khi ký; IPA mã hóa FairPlay không được hỗ trợ.

## Dữ liệu và đăng nhập

Dữ liệu lúc sử dụng nằm trong `~/Library/Application Support/NTDLoadly/`:

- `library.json`: danh sách app, lịch thành công, lần chờ và lỗi gần nhất; ghi nguyên tử.
- `IPAs/`: bản IPA nguồn riêng, không phụ thuộc file Downloads ban đầu.
- `Engine/EmLoad/`: phiên Apple, khóa ký, certificate, profile và trạng thái anisette.

Mật khẩu/mã xác thực đi từ giao diện sang tiến trình Python bằng stdin, không qua argv hay file cấu hình.
Mật khẩu không được lưu. Engine lưu token phiên và khóa ký trong thư mục dữ liệu được tạo với quyền riêng của tài khoản macOS (`umask 077`); hiện chưa tích hợp Keychain cho dữ liệu engine.
Không xuất token hoặc phản hồi đăng nhập thô ra giao diện/log.
Đăng nhập lần đầu cần tải thư viện anisette từ nguồn mà EmLoad cấu hình; thông tin Apple được engine gửi đến dịch vụ Apple.
Không gửi mật khẩu qua chat; nhập trực tiếp trong app.

## Build từ mã nguồn

Yêu cầu macOS 13+, Xcode/Swift và Python 3.12; đã build trên Apple silicon.

```sh
bash scripts/setup.sh
bash scripts/build.sh
open dist/NTDLoadly.app
```

`setup.sh` tải engine ở commit cố định, cài dependencies vào `.venv`, tải zsign vào `.runtime`.
`requirements.lock` ghi lại phiên bản Python packages đã kiểm tra trên Mac này.
Không xóa `.engine` hoặc `.venv` sau khi build. zsign được chép vào app.
`build.sh` không cài vào `/Applications` và không tự bật Login Items.

## Kiểm thử

```sh
.venv/bin/python -m unittest discover -s tests -v
codesign --verify --deep --strict dist/NTDLoadly.app
```

11 kiểm thử bao gồm lịch 24 giờ, gần hết hạn, thiết bị đích, backoff, công tắc tự động,
không báo thành công khi profile không kéo dài, bảo toàn lần thành công khi cài lỗi và không ghi đè thư viện hỏng.
Diagnostics thực tế đã xác nhận Python/dependencies, dịch vụ usbmuxd và zsign 1.1.3 hoạt động.
Tại thời điểm kiểm tra chưa có iPhone kết nối và chưa đăng nhập Apple; luồng Apple ID/2FA, ký/cài thật, Wi-Fi, gia hạn thực và Login Items sau khi khởi động lại cần xác minh trên thiết bị.

## Mã nguồn chính

- `Sources/NTDLoadly/NTDLoadly.swift`: UI, menu bar, Login Items, timer, wake observer, giao tiếp engine.
- `backend/bridge.py`: đăng nhập, quản lý IPA, khóa tiến trình, cài và gia hạn.
- `backend/scheduler.py`: chính sách lập lịch độc lập với engine.
- `scripts/`: thiết lập và đóng gói app.

NTDLoadly không phải sản phẩm của Sideloadly. Engine bên thứ ba được tải vào `.engine` để dùng riêng,
không đưa mã nguồn engine vào source của NTDLoadly. Nếu phân phối lại cần kiểm tra quyền sử dụng các thành phần upstream.

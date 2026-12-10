# MacLoadly

Ứng dụng macOS cá nhân để cài IPA và tự ký lại app iPhone/iPad qua USB hoặc Wi-Fi.
Giao diện, thư viện IPA và bộ lập lịch được viết riêng bằng SwiftUI/Python.
Phần Apple ID, provisioning, ký và cài đặt sử dụng engine [EmLoad](https://github.com/EmCommunity/EmLoad)
ở commit `5c30bc5132d8c4ffc91b903a6faa763d15a9a3df`, cùng [zsign](https://github.com/zhlynn/zsign).
Phiên bản 0.2 đã bổ sung bảo vệ Keychain và chính sách mạng; chưa xác minh cài/gia hạn trên thiết bị thực với tài khoản Apple. Xem [kết quả rà soát bảo mật](SECURITY.md) trước khi đăng nhập.

## Mở bản đã build trên Mac này

```sh
open dist/MacLoadly.app
```

1. Kết nối iPhone bằng cáp, mở khóa và chọn **Trust This Computer**.
2. Bật **Developer Mode** trên iPhone nếu iOS yêu cầu.
3. Trong Finder → iPhone → General, bật **Show this iPhone when on Wi-Fi** và Apply.
4. Trong MacLoadly, đăng nhập Apple và nhập mã xác thực khi được yêu cầu.
5. Chọn đúng thiết bị, bấm **Thêm IPA…**, chờ ký/cài hoàn tất.
6. Bật **Mở MacLoadly khi đăng nhập Mac**. Cho phép trong Login Items nếu macOS yêu cầu.
7. Giữ **Tự gia hạn mỗi 24 giờ** bật. Đóng cửa sổ vẫn chạy ở menu bar; **Thoát MacLoadly** sẽ dừng việc kiểm tra cho đến khi mở lại.

App Mac được ký ad hoc trên chính máy này, không sử dụng provisioning profile iOS 7 ngày.
Không cần app đồng hành trên iPhone. Bản build hiện dùng Python tại `.venv` trong thư mục dự án:
giữ nguyên vị trí thư mục dự án `NTDLoadly`; nếu di chuyển dự án, chạy build lại.
Không phải gói phân phối độc lập/notarized cho các Mac khác.

## Cơ chế tự gia hạn

- Khi app Mac khởi động, khi Mac thức dậy và mỗi 5 phút, kiểm tra thư viện.
- Mỗi app có thiết bị đích, tài khoản/team ký, định danh, IPA nguồn, thời hạn thật và lần thành công gần nhất.
- Đến 24 giờ sau lần thành công trước, chỉ ký lại nếu đúng iPhone đang kết nối. App còn dưới 24 giờ hoặc chưa xác định hạn được ưu tiên kiểm tra sớm.
- Không kết nối thì chờ vòng tiếp theo; không đánh dấu thành công. Cùng Wi-Fi cần thiết bị đã ghép đôi, có thể truy cập qua usbmuxd và mạng không chặn giao tiếp giữa các máy.
- Lỗi ký/cài áp dụng thời gian chờ tăng dần, từ 5 phút đến tối đa 320 phút; **Gia hạn** thủ công bỏ qua thời gian chờ.
- Sau khi cài lại, chỉ ghi nhận gia hạn thành công nếu profile mới còn hiệu lực và có hạn lớn hơn profile cũ. Apple trả lại hạn cũ thì hiển thị lỗi và thử lại sau.
- Cài đè giữ nguyên bundle ID và team đã dùng. Không gỡ app trước khi cài lại. Việc giữ dữ liệu còn phụ thuộc app và các entitlement mà tài khoản Apple cho phép.
- App được thêm bằng MacLoadly mới được tự quản lý; không tự nhập app từ Sideloadly/AltStore. Cần IPA nguồn để ký lại.
- Nút thùng rác chỉ ngừng quản lý, không gỡ app trên iPhone.

Mac phải thức, app phải chạy và có kết nối Internet đến Apple khi ký. Nếu Mac tắt nhiều ngày đến khi app iPhone hết hạn, mở MacLoadly và kết nối iPhone để thử ký/cài lại.
Giới hạn tài khoản Apple miễn phí và các entitlement vẫn do Apple quyết định; MacLoadly không bỏ qua chúng.
Phiên bản đầu loại bỏ app extensions khi ký; IPA mã hóa FairPlay không được hỗ trợ.

## Dữ liệu và đăng nhập

Dữ liệu lúc sử dụng nằm trong `~/Library/Application Support/NTDLoadly/`:

- `library.json`: danh sách app, lịch thành công, lần chờ và lỗi gần nhất; ghi nguyên tử.
- `IPAs/`: bản IPA nguồn riêng, không phụ thuộc file Downloads ban đầu.
- `Engine/EmLoad/`: metadata ký, certificate công khai/profile và CA TLS. Phiên Apple, dữ liệu 2FA, khóa riêng, P12 và danh tính anisette được giữ trong Keychain.
- `network-audit.jsonl`: tên miền/API được gọi hoặc sự kiện bị chặn; không ghi query, header, nội dung yêu cầu hoặc tài khoản.

Mật khẩu/mã xác thực đi từ giao diện sang tiến trình Python bằng stdin, không qua argv hay file cấu hình.
Mật khẩu không được lưu. App macOS đọc/ghi Keychain, gửi snapshot cho tiến trình Python qua pipe, rồi lưu các thay đổi vào Keychain trước khi báo kết quả. Nếu Keychain thất bại thì dừng, không lưu file rõ thay thế. P12 được giải mã trong bộ nhớ, khóa PEM đi vào zsign qua anonymous pipe; không tạo file private key/P12 rõ trên ổ đĩa trong luồng mới.
Không xuất token hoặc phản hồi đăng nhập thô ra giao diện/log.
Luồng hiện tại dùng anisette từ `mac-ani.jkcoxson.com`, có thể gửi dữ liệu định danh máy/provisioning khi đăng nhập hoặc gia hạn. Không phải chỉ tải thư viện một lần. Email, mật khẩu/giá trị xác thực, mã 2FA và token đăng nhập chỉ được luồng đã rà soát gửi đến Apple. App hiển thị thông tin này trước khi đăng nhập. SMS 2FA chưa được engine hỗ trợ.
Nếu từng dùng bản cũ, bấm **Bảo vệ dữ liệu cũ** để chuyển file phiên/khóa sang Keychain. File cũ chỉ được gỡ sau một lần đọc lại Keychain và đối chiếu; không bảo đảm xóa dữ liệu khỏi backup/snapshot của hệ điều hành.
Không gửi mật khẩu qua chat; nhập trực tiếp trong app.

## Build từ mã nguồn

Yêu cầu macOS 13+, Xcode/Swift và Python 3.12; đã build trên Apple silicon.

```sh
cd /Users/nguyenthedat/Documents/study/full-quy/NTDLoadly

# Chỉ cần khi thiết lập lần đầu hoặc thiếu dependencies
bash scripts/setup.sh

# Build và ký cục bộ
bash scripts/build.sh

# Kiểm tra chữ ký và mở app
codesign --verify --deep --strict dist/MacLoadly.app
open dist/MacLoadly.app
```

Kết quả build nằm tại `dist/MacLoadly.app`. Khi chỉ cập nhật mã nguồn, có thể chạy lại `build.sh` mà không cần chạy lại `setup.sh`.

`setup.sh` tải engine ở commit cố định, cài dependencies vào `.venv`, tải zsign vào `.runtime`.
`requirements.lock` ghi lại phiên bản Python packages đã kiểm tra trên Mac này.
Không xóa `.engine` hoặc `.venv` sau khi build. zsign được chép vào app.
`build.sh` không cài vào `/Applications` và không tự bật Login Items.

## Tạo file DMG

Sau khi build thành công, chạy trong thư mục dự án:

```sh
mkdir -p .runtime/dmg-stage
ditto dist/MacLoadly.app .runtime/dmg-stage/MacLoadly.app
ln -sfn /Applications .runtime/dmg-stage/Applications

hdiutil create \
  -volname "MacLoadly" \
  -srcfolder .runtime/dmg-stage \
  -format UDZO \
  -ov dist/MacLoadly.dmg
```

Kết quả: `dist/MacLoadly.dmg`. Tùy chọn `-ov` ghi đè file DMG cùng tên nếu đã có.

DMG hiện chỉ đóng gói `.app`, chưa kèm Python và engine thành một bộ độc lập. App vẫn sử dụng `.venv` và `.engine` tại đường dẫn dự án lúc build. Giữ nguyên vị trí thư mục dự án `NTDLoadly`; nếu di chuyển, cần build lại. Không thể chỉ gửi DMG này sang Mac khác và kỳ vọng chạy ngay.

## Cài đặt từ DMG và sử dụng

1. Thoát phiên MacLoadly đang chạy bằng menu bar → **Thoát MacLoadly**.
2. Mở `dist/MacLoadly.dmg`, kéo **MacLoadly → Applications**.
3. Tháo ổ DMG, rồi mở **MacLoadly** trong Applications. Dùng bản này khi bật Login Items để macOS ghi nhận đúng vị trí app.
4. Kết nối iPhone bằng cáp, mở khóa và chọn **Trust This Computer**.
5. Bật **Developer Mode** trên iPhone nếu được yêu cầu.
6. Trong **Finder → iPhone → General**, bật **Show this iPhone when on Wi-Fi**, bấm **Apply**.
7. Trong MacLoadly, đọc thông tin kết nối trước khi đăng nhập Apple. Nhập mã xác thực từ thiết bị tin cậy khi được yêu cầu; engine hiện chưa hỗ trợ SMS 2FA.
8. Chọn đúng iPhone → **Thêm IPA…** → chờ ký và cài hoàn tất.
9. Bật **Tự gia hạn mỗi 24 giờ** và **Mở MacLoadly khi đăng nhập Mac**. Cho phép trong Login Items nếu macOS yêu cầu.

MacLoadly kiểm tra mỗi 5 phút và khi Mac thức dậy. Mac phải thức, app đang chạy, có Internet và iPhone kết nối được qua USB hoặc Wi-Fi. Đóng cửa sổ vẫn chạy nền; chọn **Thoát MacLoadly** sẽ dừng kiểm tra cho đến khi mở lại. Chọn **Gia hạn ngay** để yêu cầu ký lại thủ công.

Luồng đăng nhập, cài và gia hạn trên iPhone thật chưa được kiểm chứng đầy đủ. Xem [ghi chú bảo mật](SECURITY.md) trước khi dùng tài khoản Apple chính.

## Kiểm thử

```sh
.venv/bin/python -m unittest discover -s tests -v
codesign --verify --deep --strict dist/MacLoadly.app
```

27 kiểm thử bao gồm lịch gia hạn, thất bại từng app, khóa trong pipe, ký IPA giả bằng zsign thật,
lưu phiên/khóa qua engine thật không ghi file rõ, migration hai bước, phát hiện sửa engine, chặn URL/redirect/proxy/tắt TLS và lọc lỗi nhạy cảm.
Kiểm thử Keychain riêng sử dụng keychain tạm, không sử dụng keychain/tài khoản iCloud của bạn:

```sh
swiftc -module-cache-path .build/module-cache Sources/MacLoadly/CredentialVault.swift tools/main.swift -o .build/keychain-self-test
.build/keychain-self-test "$PWD/.runtime/keychain-self-test.keychain-db"
dist/MacLoadly.app/Contents/MacOS/MacLoadly --security-smoke-test
```

Smoke test dùng vault giả rỗng và không đọc/ghi Keychain đăng nhập. macOS có thể yêu cầu quyền dịch vụ hệ thống khi chạy trong sandbox.
Diagnostics thực tế đã xác nhận Python/dependencies, dịch vụ usbmuxd và zsign 1.1.3 hoạt động.
Tại thời điểm kiểm tra chưa có iPhone kết nối và chưa đăng nhập Apple; luồng Apple ID/2FA, ký/cài thật, Wi-Fi, gia hạn thực và Login Items sau khi khởi động lại cần xác minh trên thiết bị.

## Mã nguồn chính

- `Sources/MacLoadly/MacLoadly.swift`: UI, menu bar, Login Items, timer, wake observer, giao tiếp engine.
- `backend/bridge.py`: đăng nhập, quản lý IPA, khóa tiến trình, cài và gia hạn.
- `backend/scheduler.py`: chính sách lập lịch độc lập với engine.
- `Sources/MacLoadly/CredentialVault.swift`: truy cập Keychain bằng Security framework.
- `backend/hardening.py`, `keychain_store.py`, `network_policy.py`: lớp tương thích Keychain, ký qua pipe và chính sách mạng.
- `security/engine-manifest.json`: SHA-256 mã nguồn engine đã rà soát, kiểm tra khi build và chạy.
- `scripts/`: thiết lập và đóng gói app.

MacLoadly không phải sản phẩm của Sideloadly. Engine bên thứ ba được tải vào `.engine` để dùng riêng,
không đưa mã nguồn engine vào source của MacLoadly. Nếu phân phối lại cần kiểm tra quyền sử dụng các thành phần upstream.

Tên ứng dụng đã đổi từ NTDLoadly sang MacLoadly. Bundle ID, service Keychain và thư mục dữ liệu giữ định danh cũ để tiếp tục dùng dữ liệu hiện có.

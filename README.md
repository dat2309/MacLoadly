# MacLoadly

Ứng dụng macOS cá nhân để cài IPA và tự ký lại app iPhone/iPad qua USB hoặc Wi-Fi.
Giao diện, thư viện IPA và bộ lập lịch được viết riêng bằng SwiftUI/Python.
Phần Apple ID, provisioning, ký và cài đặt sử dụng engine [EmLoad](https://github.com/EmCommunity/EmLoad)
ở commit `5c30bc5132d8c4ffc91b903a6faa763d15a9a3df`, cùng [zsign](https://github.com/zhlynn/zsign).
Phiên bản 0.3 đóng gói đầy đủ Python, engine, dependencies và zsign, đồng thời giữ bảo vệ Keychain và chính sách mạng; chưa xác minh cài/gia hạn trên thiết bị thực với tài khoản Apple. Xem [kết quả rà soát bảo mật](SECURITY.md) trước khi đăng nhập.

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
Không cần app đồng hành trên iPhone. Bản 0.3 chứa Python 3.12, engine, các Python packages, zsign và thư viện native ngay trong `.app`. Máy sử dụng không cần Python, Homebrew, `.venv`, `.engine` hoặc thư mục mã nguồn.
Bản build hiện tại dành cho **Apple Silicon (arm64), macOS 26.0 trở lên**; chưa phải universal binary cho Intel. App ký ad hoc, chưa được Apple notarize.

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

## Tìm iPhone qua Wi-Fi

Bản 0.4 bổ sung **CoreDevice**: trên Mac đã cài Xcode, app đọc danh sách thiết bị bằng `devicectl` và có thể dùng kết nối Wi-Fi mà Xcode đã ghép đôi, kể cả khi Bonjour/usbmuxd không liệt kê iPhone. Không cần mở giao diện Xcode. Thiết bị có nhãn **Wi-Fi · Xcode/CoreDevice**. Nhánh này dùng Xcode đã cài; app không đóng gói các công cụ Apple đó. Nếu không có Xcode, USB/Bonjour và runtime đóng gói vẫn hoạt động.

Trước khi ký/cài qua CoreDevice, app kết nối lại và kiểm tra đúng UDID, trạng thái ghép đôi và khả năng cài app/DDI. IPA đã ký được giải nén an toàn và cài qua `devicectl`; không gỡ app trước khi cài đè. Chỉ phát hiện được thiết bị chưa đủ để khẳng định cài/gia hạn sẽ thành công. Luồng ký/cài bằng tài khoản Apple thật vẫn cần kiểm chứng.

Bản 0.3.1 dò cả USB/usbmuxd và Bonjour `_apple-mobdev2._tcp` trên mạng nội bộ. Bonjour chạy trực tiếp trong app macOS để yêu cầu quyền đúng tên MacLoadly. Nếu iPhone đã ghép đôi với Mac và bật kết nối Wi-Fi trong Finder, không cần cắm cáp mỗi lần sử dụng.

1. Kết nối Mac và iPhone cùng mạng, mở khóa iPhone.
2. Khi macOS hỏi quyền **Local Network**, chọn **Allow** cho MacLoadly. Nếu đã từ chối: **System Settings → Privacy & Security → Local Network → MacLoadly**, bật quyền rồi mở lại app.
3. Bấm **Quét Wi-Fi**. Danh sách hiển thị tên iPhone và kết nối **Wi-Fi** hoặc **USB**.
4. Chọn iPhone để thêm IPA/gia hạn. Nếu cùng thiết bị xuất hiện qua cả hai kết nối, app gộp thành một mục và ưu tiên USB.

Khi usbmuxd không liệt kê iPhone Wi-Fi, app dùng địa chỉ Bonjour để mở kết nối lockdown trực tiếp và kiểm tra đúng UDID/ghép đôi trước khi dùng. Pair record đã đọc từ Mac được lưu trong Keychain để phục vụ kết nối lại, không gửi đến Apple hoặc anisette. App không tự tạo ghép đôi mới qua Wi-Fi.

Thiết bị có nhãn **chưa xác thực ghép đôi** chưa thể cài hoặc tự gia hạn; nếu không đọc được ghép đôi hiện có, kết nối cáp một lần và chọn Trust. Cùng Wi-Fi vẫn có thể bị mạng khách, VPN, tường lửa hoặc quyền Local Network chặn; bản thân việc bật Wi-Fi không bảo đảm thiết bị luôn truy cập được.

## Dữ liệu và đăng nhập

Dữ liệu lúc sử dụng nằm trong `~/Library/Application Support/NTDLoadly/`:

- `library.json`: danh sách app, lịch thành công, lần chờ và lỗi gần nhất; ghi nguyên tử.
- `IPAs/`: bản IPA nguồn riêng, không phụ thuộc file Downloads ban đầu.
- `Engine/EmLoad/`: metadata ký, certificate công khai/profile và CA TLS. Phiên Apple, dữ liệu 2FA, khóa riêng, P12 và danh tính anisette được giữ trong Keychain.
- `network-audit.jsonl`: tên miền/API được gọi hoặc sự kiện bị chặn; không ghi query, header, nội dung yêu cầu hoặc tài khoản.

Mật khẩu/mã xác thực đi từ giao diện sang tiến trình Python bằng stdin, không qua argv hay file cấu hình.
Mật khẩu không được lưu. App macOS đọc/ghi Keychain, gửi snapshot cho tiến trình Python qua pipe, rồi lưu các thay đổi vào Keychain trước khi báo kết quả. Nếu Keychain thất bại thì dừng, không lưu file rõ thay thế. P12 được giải mã trong bộ nhớ, khóa PEM đi vào zsign qua anonymous pipe; không tạo file private key/P12 rõ trên ổ đĩa trong luồng mới.
Không xuất token hoặc phản hồi đăng nhập thô ra giao diện/log.
Luồng hiện tại dùng anisette từ `mac-ani.jkcoxson.com`, có thể gửi dữ liệu định danh máy/provisioning khi đăng nhập hoặc gia hạn. Không phải chỉ tải thư viện một lần. Email, mật khẩu/giá trị xác thực, mã 2FA và token đăng nhập chỉ được luồng đã rà soát gửi đến Apple. App hiển thị thông tin này trước khi đăng nhập. Bản 0.5 bổ sung luồng SMS: lấy số tin cậy từ Apple, chọn số đã che bớt, chủ động yêu cầu gửi rồi nhập mã SMS. Luồng này mới được kiểm thử bằng mock, chưa xác minh gửi SMS/đăng nhập thành công với tài khoản thật.
Nếu từng dùng bản cũ, bấm **Bảo vệ dữ liệu cũ** để chuyển file phiên/khóa sang Keychain. File cũ chỉ được gỡ sau một lần đọc lại Keychain và đối chiếu; không bảo đảm xóa dữ liệu khỏi backup/snapshot của hệ điều hành.
Không gửi mật khẩu qua chat; nhập trực tiếp trong app.

## Build từ mã nguồn

Máy build cần Xcode/Swift, Python.org framework 3.12 và các dependencies được thiết lập bởi `setup.sh`. Script đóng gói hiện yêu cầu Python.org framework; bản đã tạo dành cho Apple Silicon, macOS 26.0+. Máy chỉ cài/sử dụng app không cần cài bộ công cụ này.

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
`.engine` và `.venv` chỉ cần cho phát triển/build lại, không cần để chạy bản `.app` đã đóng gói. Script gom runtime, đổi đường dẫn liên kết thư viện native sang đường dẫn tương đối trong app, ký lại và kiểm tra chữ ký. `Contents/Resources/bundle-info.json` ghi kiến trúc, phiên bản Python và macOS tối thiểu theo các thư viện thực tế.
`build.sh` không cài vào `/Applications` và không tự bật Login Items.

## Tạo file DMG

Sau khi build thành công, chạy trong thư mục dự án:

```sh
bash scripts/dmg.sh
```

Kết quả: `dist/MacLoadly.dmg`, chứa app đầy đủ, liên kết Applications và hướng dẫn cài. Script kiểm tra chữ ký trước khi đóng gói, chỉ lấy `.app`, không lấy dữ liệu tài khoản/Keychain/IPA cá nhân và không lấy môi trường phát triển. File DMG cùng tên sẽ được thay thế.

Bạn có thể chép DMG sang Mac tương thích: **Apple Silicon, macOS 26.0+** với bản build hiện tại. Sau khi kéo app vào Applications, máy đích không cần thư mục dự án, Python hoặc Homebrew. Kết nối Apple/anisette vẫn cần Internet. Bản cá nhân chưa có Developer ID/notarization; đóng gói đầy đủ không đồng nghĩa đã được Apple chứng nhận.

## Cài đặt từ DMG và sử dụng

1. Thoát phiên MacLoadly đang chạy bằng menu bar → **Thoát MacLoadly**.
2. Mở `dist/MacLoadly.dmg`, kéo **MacLoadly → Applications**.
3. Tháo ổ DMG, rồi mở **MacLoadly** trong Applications. Dùng bản này khi bật Login Items để macOS ghi nhận đúng vị trí app.
4. Kết nối iPhone bằng cáp, mở khóa và chọn **Trust This Computer**.
5. Bật **Developer Mode** trên iPhone nếu được yêu cầu.
6. Trong **Finder → iPhone → General**, bật **Show this iPhone when on Wi-Fi**, bấm **Apply**.
7. Trong MacLoadly, đọc thông tin kết nối trước khi đăng nhập Apple. Nếu Apple yêu cầu thiết bị tin cậy, nhập mã từ thiết bị đó. Nếu app hiện danh sách số tin cậy, chọn số → **Gửi mã SMS** → nhập mã trong tin nhắn → **Xác nhận**. Không dùng mã tạo thủ công trên Mac cho nhánh SMS.
8. Chọn đúng iPhone → **Thêm IPA…** → chờ ký và cài hoàn tất.
9. Bật **Tự gia hạn mỗi 24 giờ** và **Mở MacLoadly khi đăng nhập Mac**. Cho phép trong Login Items nếu macOS yêu cầu.

MacLoadly kiểm tra mỗi 5 phút và khi Mac thức dậy. Mac phải thức, app đang chạy, có Internet và iPhone kết nối được qua USB hoặc Wi-Fi. Đóng cửa sổ vẫn chạy nền; chọn **Thoát MacLoadly** sẽ dừng kiểm tra cho đến khi mở lại. Chọn **Gia hạn ngay** để yêu cầu ký lại thủ công.

Luồng đăng nhập, cài và gia hạn trên iPhone thật chưa được kiểm chứng đầy đủ. Xem [ghi chú bảo mật](SECURITY.md) trước khi dùng tài khoản Apple chính.

## Kiểm thử

```sh
.venv/bin/python -m unittest discover -s tests -v
codesign --verify --deep --strict dist/MacLoadly.app
.venv/bin/python scripts/check_bundle.py dist/MacLoadly.app
```

55 kiểm thử bao gồm lịch gia hạn, thất bại từng app, khóa trong pipe, ký IPA giả bằng zsign thật,
lưu phiên/khóa qua engine thật không ghi file rõ, migration hai bước, phát hiện sửa engine, chặn URL/redirect/proxy/tắt TLS và lọc lỗi nhạy cảm.
Kiểm thử Wi-Fi bao gồm gộp thiết bị, ưu tiên USB, dùng địa chỉ Bonjour native, giới hạn địa chỉ nội bộ, cache kết quả, từ chối sai UDID và không tự ghép đôi khi thiếu pair record.
Kiểm thử CoreDevice bao gồm đọc JSON, lọc nền tảng/UDID, kiểm tra khả năng cài, thiếu Xcode, giải nén IPA giữ executable/symlink và từ chối đường dẫn thoát thư mục. Đã xác nhận bộ dò CoreDevice nhận iPhone thực tế và preflight kết nối/cài thành công; chưa cài một IPA thật trong kiểm tra này.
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
- `scripts/build.sh`, `bundle_runtime.py`: build và gom toàn bộ runtime/thư viện vào app.
- `scripts/check_bundle.py`: kiểm tra runtime, imports và liên kết thư viện không phụ thuộc máy build.
- `scripts/dmg.sh`: tạo bộ cài DMG.

MacLoadly không phải sản phẩm của Sideloadly. Engine bên thứ ba được tải vào `.engine` để dùng riêng,
không đưa mã nguồn engine vào source của MacLoadly. Nếu phân phối lại cần kiểm tra quyền sử dụng các thành phần upstream.

Tên ứng dụng đã đổi từ NTDLoadly sang MacLoadly. Bundle ID, service Keychain và thư mục dữ liệu người dùng giữ định danh cũ để tiếp tục dùng dữ liệu hiện có; chúng không phụ thuộc vị trí app hoặc mã nguồn.

## Xác thực SMS từ bản 0.5

- Khi Apple trả nhánh `secondaryAuth`, app lấy danh sách số tin cậy bằng API Apple; không giả định ID số điện thoại là `1`.
- Chỉ hiển thị hai số cuối; chỉ gửi SMS sau khi người dùng chọn số và bấm **Gửi mã SMS**.
- Chỉ hiện ô nhập mã sau khi Apple trả HTTP thành công cho yêu cầu gửi. Điều này chưa chứng minh SMS đã đến điện thoại.
- Gửi lại phải cách ít nhất 60 giây; không tự gửi lại, không tự thử lại mật khẩu. Phiên hết hạn sau 10 phút tính từ lúc tạo.
- Nếu Apple từ chối, app hiển thị mã `E_2FA_HTTP_*` và không giả vờ đã gửi mã. Sau khi mã được chấp nhận, app thực hiện bước đăng nhập cuối để lấy token developer; vẫn có thể thất bại ở bước này.
- Các endpoint mới chỉ nằm trên `gsa.apple.com`. Token chờ, ID số và thông tin phiên tiếp tục được bảo vệ trong Keychain.
- Tham khảo giao thức: [SideStore apple-private-apis](https://github.com/SideStore/apple-private-apis/blob/master/icloud-auth/src/client.rs), [FindMy.py](https://github.com/malmeloo/FindMy.py/blob/main/findmy/reports/account.py). Không thay mã nguồn engine đã pin.
- Chưa thử bằng tài khoản Apple thật; kiểm thử tự động xác nhận payload, che số, chọn ID, chặn gửi sai số, hạn phiên, cooldown và xác nhận mã bằng transport giả.


## Thêm IPA từ bản 0.5.1

Bấm **Chọn IPA…** để đọc tên, biểu tượng, Bundle ID và phiên bản. Bước này chưa ký/cài app. Chọn iPhone, đăng nhập rồi bấm **Ký và cài**. Khi lỗi, IPA vẫn được chọn để kiểm tra; không tự gửi lại thao tác thêm IPA.

Mã `E_ADD_READ_IPA` là bước đọc file; `E_ADD_CACHE_IPA` là sao chép thư viện; `E_ADD_PREPARE_SIGNING` là chuẩn bị; `E_ADD_PROVISION` là xin chứng chỉ/profile Apple; `E_ADD_SIGN` là ký; `E_ADD_INSTALL` là cài lên iPhone; `E_ADD_SAVE_RECORD` là lưu dữ liệu quản lý sau cài. Mã này xác định bước thất bại, không tự chứng minh nguyên nhân. IPA mã hóa FairPlay bị chặn trước khi ký.

## Dùng chữ ký có sẵn hoặc chứng chỉ Xcode

- **Cài bằng chữ ký có sẵn** chuyển nguyên IPA đã ký sang iPhone. Profile trong IPA phải còn hạn và chứa đúng UDID. iOS kiểm tra chữ ký khi cài. Lượt cài này không tạo mục tự gia hạn.
- Để MacLoadly ký và gia hạn, đăng nhập bằng tài khoản thuộc cùng team với chứng chỉ Xcode. Trong Xcode, mở **Settings → Accounts → Manage Certificates**, xuất danh tính ký kèm khóa riêng dưới dạng `.p12`, rồi chọn **Nhập chứng chỉ Xcode…** trong MacLoadly và nhập mật khẩu file. Bản hiện tại đối chiếu chứng chỉ với team được engine chọn. File chỉ có certificate công khai không đủ để ký.
- Sau khi nhập, chọn IPA và dùng **Ký bằng chứng chỉ Xcode và cài**. MacLoadly giữ Bundle ID gốc và vẫn xin profile hợp lệ từ Apple. Nếu Apple không còn liệt kê chứng chỉ hoặc profile không chứa chứng chỉ đó, thao tác dừng. MacLoadly dùng lại danh tính đã nhập cho tài khoản này khi gia hạn.
- Khoá riêng đã nhập được giữ trong Keychain của MacLoadly. File `.p12` bạn xuất là bản sao của khóa ký, nên giữ riêng và không đưa lên Git.

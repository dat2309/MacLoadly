# MacLoadly

MacLoadly là ứng dụng macOS dùng để ký, cài và gia hạn IPA trên iPhone hoặc iPad qua USB hoặc Wi-Fi. Giao diện SwiftUI, đăng nhập Apple, provisioning, ký IPA, giao tiếp thiết bị và thư viện đều chạy bằng Swift. App dùng các framework và công cụ có sẵn của macOS.

## Build và chạy trong Xcode

Mở `MacLoadly.xcodeproj` bằng Xcode có Swift 5.9 trở lên. Chọn scheme **MacLoadly** và đích **My Mac**, rồi nhấn **⌘B** để build hoặc **⌘R** để chạy. Xcode đóng gói tài nguyên và ký ad hoc. App hỗ trợ macOS 14.0 trở lên.

Để tìm bản build, nhấp chuột phải vào **MacLoadly.app** trong nhóm **Products** của Xcode rồi chọn **Show in Finder**.

## Sử dụng app

1. Cắm iPhone, mở khóa và chọn **Trust This Computer** khi Finder hoặc iPhone hỏi.
2. Bật **Developer Mode** nếu iOS yêu cầu.
3. Đăng nhập Apple để vào MacLoadly. Nếu đã có tài khoản lưu trong app, MacLoadly tự mở phiên khi khởi động. Sau khi đăng xuất tài khoản cuối cùng, MacLoadly quay về màn hình đăng nhập.
4. Trong **Cài IPA**, chọn thiết bị, bấm **Chọn IPA…** rồi chọn chế độ ký lại hoặc cài bằng chữ ký có sẵn. Xem hạn ký trong **App đã quản lý**.
5. Trong **Cài đặt**, bật **Tự gia hạn khi iPhone kết nối**. Chọn **Bật bảng điều khiển khi khởi động** nếu muốn MacLoadly tự mở khi đăng nhập macOS.

### Chọn máy chủ anisette

Chọn **Máy chủ anisette** trên màn hình đăng nhập hoặc trong **Cài đặt**. MacLoadly ghi nhớ lựa chọn trên Mac và áp dụng cho đăng nhập, ký và gia hạn của mọi tài khoản.

- **Tự động** là mặc định. App thử StikStore (Mac), jkcoxson (Mac), rồi SideStore (New) khi không kết nối được hoặc máy chủ trả dữ liệu anisette không hợp lệ. Sau khi chuyển thành công, app ưu tiên máy chủ đã cấp dữ liệu cho lần sau.
- **Chọn thủ công** để chỉ dùng một máy chủ. Muốn đổi máy chủ khi đang chờ mã 2FA, hãy quay lại bước đăng nhập.
- **Kiểm tra** đo thời gian phản hồi của `/v3/client_info` trên máy chủ đã chọn hoặc cả ba máy chủ ở chế độ tự động. Kết quả chỉ cho biết khả năng kết nối và đọc thông tin công khai. Apple vẫn có thể từ chối đăng nhập.

Nếu Apple trả **HTTP 503** khi khởi tạo phiên đăng nhập, MacLoadly thử lại một lần sau 3 giây hoặc theo thời gian chờ Apple yêu cầu. Ở chế độ tự động, app thử máy chủ khác trước khi bước xác thực mật khẩu bắt đầu. Khi đã vào luồng 2FA, app giữ nguyên máy chủ. Nếu Apple yêu cầu chờ hơn 5 giây, app hiển thị thời gian chờ để bạn chủ động thử lại. App không tự gửi lại mã 2FA. Nếu lỗi kéo dài, kiểm tra [trạng thái dịch vụ Apple](https://www.apple.com/support/systemstatus/) và thử lại sau.

### Kết nối Wi-Fi

Trong Finder, chọn iPhone và bật **Show this iPhone when on Wi-Fi**. Đặt Mac và iPhone trên cùng mạng rồi bấm **Quét Wi-Fi**. Cho phép MacLoadly truy cập **Local Network** khi macOS hỏi. Có thể sửa quyền trong **System Settings → Privacy & Security → Local Network**.

App dò qua usbmuxd và Bonjour. Khi usbmuxd chưa liệt kê thiết bị, MacLoadly có thể kết nối Lockdown trực tiếp bằng ghép đôi đã có. Thiết bị chưa ghép đôi cần kết nối cáp và chọn Trust trong Finder trước khi cài. Thiết bị đang có nhiều đường kết nối chỉ hiện một lần. Khi có Xcode, CoreDevice cung cấp thêm đường kết nối và được ghi rõ trong danh sách. Các nhánh USB và Bonjour dùng API macOS.

## Ký, cài và gia hạn

- Khi ký lại, app dùng team Apple đang đăng nhập để đăng ký thiết bị, tạo App ID, lấy chứng chỉ và provisioning profile. Có thể nhập chứng chỉ P12 xuất từ Xcode nếu Apple liệt kê chứng chỉ đó trong team. Ký lại yêu cầu IPA chưa mã hóa FairPlay.
- Chế độ **Dùng chữ ký có sẵn** kiểm tra provisioning profile còn hạn và có UDID thiết bị. Có thể thêm theo dõi app đã cài nếu Bundle ID của IPA khớp app trên thiết bị.
- MacLoadly kiểm tra gia hạn khi mở app, khi Mac thức dậy và theo chu kỳ đặt trong **Cài đặt**, mặc định 30 phút. App bật **Tự gia hạn** được gia hạn khi còn dưới 48 giờ và iPhone đã kết nối. **Gia hạn** và **Gia hạn tất cả** có thể gia hạn thủ công khi app còn tối đa 7 ngày và iPhone sẵn sàng, kể cả trong thời gian chờ thử lại.
- Trước khi đọc IPA để gia hạn, MacLoadly kiểm tra lại kết nối với iPhone. Nếu máy đã ngắt kết nối hoặc không phản hồi, MacLoadly bỏ qua các app trên máy đó trong lượt kiểm tra hiện tại, giữ nguyên số lần thất bại và lịch thử lại. Các thiết bị khác vẫn được xử lý.
- Gia hạn sử dụng IPA nguồn đã lưu, Bundle ID, team cũ và tài khoản đã ký nếu thư viện có lưu tài khoản đó. Chỉ ghi nhận thành công nếu thiết bị báo cài xong và profile mới có hạn xa hơn.
- Nếu Apple báo **mã 1100**, bấm **Đăng nhập lại** trên app bị lỗi, xác thực tài khoản đã ký rồi bấm **Gia hạn tất cả**. Các app dùng chung tài khoản chỉ cần đăng nhập lại một lần. Không cần đăng xuất hay thu hồi chứng chỉ.
- **Gia hạn tất cả** có thể ký và cài đồng thời trên tối đa 3 thiết bị. Nếu một thiết bị có nhiều app cần gia hạn, MacLoadly xử lý các app đó lần lượt.
- Đóng cửa sổ vẫn tiếp tục kiểm tra trong menu bar. Chọn **Thoát MacLoadly** sẽ dừng kiểm tra cho đến khi mở lại. Xóa mục khỏi thư viện chỉ dừng theo dõi.
- Quyền ký, số lượng app, tuổi thọ profile và entitlement phụ thuộc tài khoản Apple. Cài, mở app và gia hạn trên iPhone thật cần được xác minh với tài khoản dùng để ký.

## Dữ liệu

MacLoadly giữ nguyên định dạng dữ liệu để mở được thư viện từ bản cũ.

- `~/Library/Application Support/NTDLoadly/library.json` lưu app, thiết bị, thời hạn và lịch thử lại.
- Thư mục `IPAs` giữ bản sao IPA nguồn để dùng khi gia hạn.
- `session-v2.enc` lưu phiên Apple và khóa ký đã mã hóa. `session.key` chứa khóa mở phiên tự động. Cả hai file có quyền `0600`. Đăng xuất xóa dữ liệu phiên khỏi kho.
- `network-audit.jsonl` ghi tên miền, đường dẫn API và kết quả kiểm tra chính sách mạng. Mật khẩu, mã xác thực và token đi qua luồng xác thực Apple trong Swift.

### Khi Apple từ chối cấp thêm chứng chỉ (7460)

Một chứng chỉ được Apple liệt kê chỉ dùng để ký khi MacLoadly có khóa riêng tương ứng. **Đăng xuất** sẽ xóa khóa ký của tài khoản khỏi MacLoadly. Khi cần làm mới phiên, chọn **Đăng nhập lại** để giữ khóa.

1. Chọn đúng tài khoản đã ký app. Nếu có bản sao chứa cả chứng chỉ và khóa riêng, chọn **Nhập .p12…** trên app bị lỗi hoặc **Tài khoản Apple → Nhập chứng chỉ Xcode…**. Sau khi nhập thành công, bấm **Gia hạn**.
2. Nếu thiếu bản sao, kiểm tra máy từng ký hoặc bản sao lưu trước khi đăng xuất. Xem [hướng dẫn của Apple về xuất danh tính ký](https://developer.apple.com/documentation/xcode/sharing-your-teams-signing-certificates).
3. Nếu không thể khôi phục khóa, chỉ thu hồi chứng chỉ khi đã xác định không còn cần đến nó. [Thu hồi làm mất hiệu lực các provisioning profile chứa chứng chỉ đó](https://developer.apple.com/help/account/certificates/revoke-a-certificate/). MacLoadly chỉ thu hồi khi bạn chọn và xác nhận trong giao diện.

Xem [ghi chú bảo mật](SECURITY.md) để biết cách MacLoadly xử lý kết nối Apple và anisette.

## Mã nguồn

- `Sources/MacLoadly` chứa giao diện, điều phối thao tác, kho phiên mã hóa và thư viện.
- `Sources/MacLoadlyCore` chứa xác thực Apple, provisioning, ký IPA, lập lịch và giao tiếp thiết bị.
- `Sources/MacLoadlyDevice` cung cấp công cụ Swift nhận yêu cầu qua stdin để kiểm tra bộ ký và giao tiếp thiết bị.

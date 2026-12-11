# MacLoadly

MacLoadly là ứng dụng macOS dùng để ký, cài và gia hạn IPA trên iPhone hoặc iPad qua USB hoặc Wi-Fi. Giao diện SwiftUI, đăng nhập Apple, provisioning, ký IPA, giao tiếp thiết bị và thư viện đều chạy bằng Swift. App dùng các framework và công cụ có sẵn của macOS.

## Build và chạy trong Xcode

Mở `MacLoadly.xcodeproj` bằng Xcode có Swift 5.9 trở lên. Chọn scheme **MacLoadly** và đích **My Mac**, rồi nhấn **⌘B** để build hoặc **⌘R** để chạy. Xcode đóng gói tài nguyên và ký ad hoc. App hỗ trợ macOS 14.0 trở lên.

Để tìm bản build, nhấp chuột phải vào **MacLoadly.app** trong nhóm **Products** của Xcode rồi chọn **Show in Finder**.

## Sử dụng app

1. Cắm iPhone, mở khóa và chọn **Trust This Computer** khi Finder hoặc iPhone hỏi.
2. Bật **Developer Mode** nếu iOS yêu cầu.
3. Đăng nhập Apple trong MacLoadly nếu cần ký lại IPA. Bạn cần đăng nhập lại sau khi thoát app và nhập lại file .p12 nếu dùng chứng chỉ Xcode.
4. Chọn thiết bị, bấm **Thêm IPA…** rồi chọn chế độ ký lại hoặc cài bằng chữ ký có sẵn.
5. Bật **Tự gia hạn mỗi 24 giờ**. Có thể bật **Mở MacLoadly khi đăng nhập Mac** trong phần cài đặt.

### Kết nối Wi-Fi

Trong Finder, chọn iPhone và bật **Show this iPhone when on Wi-Fi**. Đặt Mac và iPhone trên cùng mạng rồi bấm **Quét Wi-Fi**. Cho phép MacLoadly truy cập **Local Network** khi macOS hỏi. Có thể sửa quyền trong **System Settings → Privacy & Security → Local Network**.

App dò qua usbmuxd và Bonjour. Khi usbmuxd chưa liệt kê thiết bị, MacLoadly có thể kết nối Lockdown trực tiếp bằng ghép đôi đã có. Thiết bị chưa ghép đôi cần kết nối cáp và chọn Trust trong Finder trước khi cài. Thiết bị đang có nhiều đường kết nối chỉ hiện một lần. Khi có Xcode, CoreDevice cung cấp thêm đường kết nối và được ghi rõ trong danh sách. Các nhánh USB và Bonjour dùng API macOS.

## Ký, cài và gia hạn

- Khi ký lại, app dùng team Apple đang đăng nhập để đăng ký thiết bị, tạo App ID, lấy chứng chỉ và provisioning profile. Có thể nhập chứng chỉ P12 xuất từ Xcode nếu Apple liệt kê chứng chỉ đó trong team. Ký lại yêu cầu IPA chưa mã hóa FairPlay.
- Chế độ **Dùng chữ ký có sẵn** kiểm tra provisioning profile còn hạn và có UDID thiết bị. Có thể thêm theo dõi app đã cài nếu Bundle ID của IPA khớp app trên thiết bị.
- MacLoadly kiểm tra gia hạn khi mở app, khi Mac thức dậy và mỗi 5 phút. App được ký lại sau 24 giờ hoặc khi profile còn dưới 24 giờ nếu iPhone đang kết nối. **Gia hạn** thủ công bỏ qua thời gian chờ thử lại.
- Gia hạn sử dụng IPA nguồn đã lưu, Bundle ID và team cũ. Chỉ ghi nhận thành công nếu thiết bị báo cài xong và profile mới có hạn xa hơn.
- Đóng cửa sổ vẫn tiếp tục kiểm tra trong menu bar. Chọn **Thoát MacLoadly** sẽ dừng kiểm tra cho đến khi mở lại. Xóa mục khỏi thư viện chỉ dừng theo dõi.
- Quyền ký, số lượng app, tuổi thọ profile và entitlement phụ thuộc tài khoản Apple. Cài, mở app và gia hạn trên iPhone thật cần được xác minh với tài khoản dùng để ký.

## Dữ liệu

MacLoadly giữ nguyên định dạng dữ liệu để mở được thư viện từ bản cũ.

- `~/Library/Application Support/NTDLoadly/library.json` lưu app, thiết bị, thời hạn và lịch thử lại.
- Thư mục `IPAs` giữ bản sao IPA nguồn để dùng khi gia hạn.
- MacLoadly giữ phiên Apple, trạng thái 2FA, chứng chỉ và khóa ký, định danh anisette và dữ liệu ghép đôi của phiên trong bộ nhớ. Đăng xuất hoặc thoát app sẽ kết thúc phiên. Tự gia hạn tiếp tục sau khi bạn đăng nhập lại.
- `network-audit.jsonl` ghi tên miền, đường dẫn API và kết quả kiểm tra chính sách mạng. Mật khẩu, mã xác thực và token đi qua luồng xác thực Apple trong Swift.

Nếu Apple báo lỗi 7460 do đã có chứng chỉ Development đang dùng, nhập lại file .p12 tương ứng. MacLoadly chỉ thu hồi chứng chỉ khi bạn chọn và xác nhận trong giao diện. Xem [ghi chú bảo mật](SECURITY.md) để biết cách MacLoadly xử lý kết nối Apple và anisette.

## Mã nguồn

- `Sources/MacLoadly` chứa giao diện, điều phối thao tác, phiên trong bộ nhớ và thư viện.
- `Sources/MacLoadlyCore` chứa xác thực Apple, provisioning, ký IPA, lập lịch và giao tiếp thiết bị.
- `Sources/MacLoadlyDevice` cung cấp công cụ Swift nhận yêu cầu qua stdin để kiểm tra bộ ký và giao tiếp thiết bị.

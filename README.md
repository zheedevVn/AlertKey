# AlertKey

Framework **Objective-C + Lõi C ẩn symbol (`UIKit` / `Security` / `CommonCrypto`)** cho iOS với giao diện **Kính bóng (Glossy Liquid Glass)**, phủ toàn màn hình chống chạm nhầm, hỗ trợ **chống gian lận UDID + IP**, **chống AI reverse / crack**, tự rung **Haptic**, hỗ trợ **màn hình Dọc & Ngang**, và tự động lấy Key từ **Clipboard**.

## Preview

![AlertKey Preview](assets/preview.png)

---

## Tính năng & Lớp bảo mật

1. **Auto Load vòng xoay tròn (Radial Sweep)** ngay khi mở app.
2. **Xác thực thiết bị bắt buộc (IP + UDID)**:
   - Tự động lấy **IP** thiết bị (Public IP qua URL đã mã hóa XOR, fallback về IP mạng nội bộ).
   - Bấm **Get UDID** → mở Safari tải cấu hình `.mobileconfig` → bấm **Cài đặt** → **tự nhảy về app game** → **tự Auto Load và tự điền UDID** (lưu trong Keychain).
3. **Alert phủ toàn màn hình (`UIWindowLevelAlert + 100`)**:
   - Chặn toàn bộ thao tác chạm bên dưới, đếm ngược tự thoát app (`exit(0)`).
4. **Lõi bảo mật chống AI & Crack (`AlertKeySecurity.c`)**:
   - **Lõi C ẩn symbol (`__attribute__((visibility("hidden")))`) + Mã hóa chuỗi XOR**: Ẩn các hàm nhạy cảm và không để plain-text URL/chuỗi nhạy cảm trong `__TEXT.__cstring`.
   - **Anti-Debug & Anti-Frida/Dylib**: Chặn debugger (`P_TRACED`, `PT_DENY_ATTACH`), quét dylib inject (`FridaGadget`, `frida-agent`, `SSLKillSwitch`).
   - **IMP Hook Check**: Dùng `dladdr` kiểm tra `IMP` của `CustomAlertView` có bị hook sang dylib ngoài hay không.
   - **SSL Certificate Pinning**: Ghim SHA-256 của chứng chỉ server trong `NSURLSessionDelegate` để chặn Charles / Proxyman / Burp.
   - **Ký HMAC-SHA256 + Timestamp + Nonce + Dynamic Payload**: Chống giả lập `{ "ok": true }` từ proxy/server giả; server chỉ trả `payload` (offsets/config/session_token) sau khi xác thực thành công.

---

## 1. Cài đặt Framework

### Swift Package Manager (SPM)
Trong Xcode: **File → Add Package Dependencies...** và dán URL repo:
```text
https://github.com/zheedevVn/AlertKey.git
```

### CocoaPods
```ruby
pod 'AlertKey', :git => 'https://github.com/zheedevVn/AlertKey.git'
```

### Kéo trực tiếp (Dylib Inject / Theos / Xcode)
Copy toàn bộ thư mục `Sources/AlertKey/` vào dự án và link thêm `UIKit`, `Security`.

---

## 2. Cấu hình tự nhảy về App Game khi cài `.mobileconfig`

### Bước 2.1: Khai báo URL Scheme trong `Info.plist` của App Game
```xml
<key>CFBundleURLTypes</key>
<array>
    <dict>
        <key>CFBundleTypeRole</key>
        <string>Editor</string>
        <key>CFBundleURLName</key>
        <string>com.mygame.udidcallback</string>
        <key>CFBundleURLSchemes</key>
        <array>
            <string>mygame</string>
        </array>
    </dict>
</array>
```

### Bước 2.2: Upload `ServerExample/udid.php` lên hosting HTTPS
1. Sửa `$scheme = 'mygame';` khớp với `CFBundleURLSchemes` ở Bước 2.1.
2. Upload lên HTTPS (iOS bắt buộc HTTPS cho `.mobileconfig`), ví dụ `https://api.domain-cua-ban.com/udid.php`.
3. Khi người dùng bấm **Cài đặt** cấu hình trong iOS Settings, server nhận XML `UDID` từ Apple và trả `301 Moved Permanently` về `mygame://udid?udid=...` để iOS tự nhảy về app game.

### Bước 2.3: Bắt URL Scheme trong App Game / Dylib Inject
```objc
#import "CustomAlertView.h"

// AppDelegate.m (hoặc hook bằng Logos trong dylib inject)
- (BOOL)application:(UIApplication *)app
            openURL:(NSURL *)url
            options:(NSDictionary<UIApplicationOpenURLOptionsKey,id> *)options {
    if ([CustomAlertView handleOpenURL:url]) {
        return YES;
    }
    return NO;
}
```
Khi `handleOpenURL:` chạy, framework tự lưu UDID vào Keychain, chạy lại Auto Load và tự điền UDID.

---

## 3. Cách Add Server & Bật Full Bảo Mật (Chống AI Crack)

### Bước 3.1: Lấy mã SHA-256 chứng chỉ SSL của Server (để Pinning)
Chạy lệnh sau trên máy Mac/Linux (thay `api.domain-cua-ban.com` bằng domain của bạn):
```bash
openssl s_client -connect api.domain-cua-ban.com:443 </dev/null 2>/dev/null \
  | openssl x509 -outform DER \
  | openssl dgst -sha256 -binary \
  | openssl base64
```
Copy chuỗi Base64 kết quả đưa vào `pinnedCertSHA256List`.

### Bước 3.2: Upload `ServerExample/verify.php` & Cấu hình Secret
Mở `ServerExample/verify.php`, đổi `$HMAC_SECRET` thành chuỗi bí mật 64 ký tự và cấu hình `payload` (offsets/config/token) mà server chỉ trả về khi key + UDID + IP hợp lệ.

### Bước 3.3: Gọi `showSecuredKeyOverlayWithTitle:...` trong App / Dylib
```objc
#import "CustomAlertView.h"

NSURL *profileURL = [NSURL URLWithString:@"https://api.domain-cua-ban.com/udid.php"];
NSURL *verifyURL  = [NSURL URLWithString:@"https://api.domain-cua-ban.com/verify.php"];

// Lưu ý: Trong bản Release, nên XOR chuỗi secret hoặc ghép động thay vì để plain-text
NSString *secret = @"THAY_BANG_SECRET_KEY_CUA_BAN_64_KY_TU";
NSArray *pins    = @[@"BASE64_SHA256_CERT_CUA_BAN="];

[CustomAlertView showSecuredKeyOverlayWithTitle:@"Yêu cầu Key"
                                        message:@"Hết giờ ứng dụng sẽ tự thoát."
                                       keyTitle:@"Server Key"
                                 keyPlaceholder:@"Key..."
                                 udidProfileURL:profileURL
                                   verifyAPIURL:verifyURL
                                     hmacSecret:secret
                           pinnedCertSHA256List:pins
                               enableAntiTamper:YES
                                 timeoutSeconds:30
                               autoLoadSavedKey:YES
                                     onVerified:^(NSString *serverKey, NSString *udid, NSString *ipAddress, NSDictionary *serverPayload) {
    // Chỉ kích hoạt tính năng dựa trên dynamic payload từ server trả về!
    NSDictionary *offsets = serverPayload[@"offsets"];
    NSLog(@"Đã mở khóa! Chúc bạn chơi game vui vẻ. Offsets: %@", offsets);
}];
```

---

## 4. Khuyến nghị nâng cao chống AI Decompile (OLLVM)

Để ngăn AI đọc hiểu luồng `if/else` và vá binary trong IDA/Ghidra:
1. **Không để `offsets` hay logic tính năng chính nằm cứng trong binary** — luôn lấy từ `serverPayload` sau khi `verify.php` xác nhận.
2. **Biên dịch dylib với OLLVM** (Control Flow Flattening + Bogus Control Flow + Instruction Substitution):
   ```text
   -mllvm -fla -mllvm -bcf -mllvm -sub
   ```
3. **Strip toàn bộ symbol** khi build bản Release (`STRIP_INSTALLED_PRODUCT = YES`, `DEPLOYMENT_POSTPROCESSING = YES`).

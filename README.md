# AlertKey

Framework **Objective-C (`UIKit`)** cho iOS với giao diện **Kính bóng (Glossy Liquid Glass)**, phủ toàn màn hình chống chạm nhầm, hỗ trợ **chống gian lận UDID + IP**, tự rung **Haptic**, hỗ trợ **màn hình Dọc & Ngang**, và tự động lấy Key từ **Clipboard**.

---

## Tính năng chính

1. **Auto Load vòng xoay tròn (Radial Sweep)** ngay khi mở app.
2. **Xác thực thiết bị bắt buộc (IP + UDID)**:
   - Tự động lấy **IP** thiết bị (Public IP qua `api.ipify.org`, fallback về IP mạng nội bộ).
   - Bấm **Get UDID** → mở Safari tải cấu hình `.mobileconfig` → bấm **Cài đặt** → **tự nhảy về app game** → **tự Auto Load và tự điền UDID** vào bảng (lưu bền vững trong Keychain).
3. **Alert phủ toàn màn hình (`UIWindowLevelAlert + 100`)**:
   - Chặn toàn bộ thao tác chạm bên dưới.
   - Đếm ngược thời gian chờ — hết giờ chưa nhập Key sẽ tự thoát app (`exit(0)`).
4. **Nhập Server Key thông minh**:
   - Tự đọc **Clipboard** trước; nếu Clipboard trống mới cho nhập tay.
   - Bấm nút bất kỳ đều có phản hồi rung **Haptic** (`UIImpactFeedbackGenerator`).
   - Hỗ trợ xoay **màn hình Dọc & Ngang** và tự đẩy khung lên khi bàn phím hiện.

---

## 1. Cài đặt Framework

### Cách A: Swift Package Manager (SPM)
Trong Xcode: **File → Add Package Dependencies...** và dán URL repo:
```text
https://github.com/zheedevVn/AlertKey.git
```

### Cách B: CocoaPods
Thêm vào `Podfile`:
```ruby
pod 'AlertKey', :git => 'https://github.com/zheedevVn/AlertKey.git'
```

### Cách C: Kéo trực tiếp (Dylib Inject / Theos / Xcode)
Copy 2 file sau vào dự án của bạn và link thêm framework `UIKit`, `Security`:
- `Sources/AlertKey/include/CustomAlertView.h`
- `Sources/AlertKey/CustomAlertView.m`

---

## 2. Cấu hình tự nhảy về App Game khi cài `.mobileconfig`

Để iOS tự động mở lại app game ngay sau khi người dùng bấm **Cài đặt** cấu hình UDID, bạn cần làm đủ **3 bước** sau:

### Bước 2.1: Khai báo URL Scheme trong `Info.plist` của App Game
Mở `Info.plist` của app game (hoặc chỉnh khi đóng gói `.ipa`), thêm `CFBundleURLTypes` với scheme riêng (ví dụ `mygame`):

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

### Bước 2.2: Upload file `ServerExample/udid.php` lên hosting HTTPS
1. Mở file `ServerExample/udid.php` và sửa biến `$scheme`:
   ```php
   $scheme = 'mygame'; // Phải khớp 100% với CFBundleURLSchemes ở Bước 2.1
   ```
2. Upload lên server có **HTTPS** (iOS bắt buộc HTTPS để cài `.mobileconfig`), ví dụ:
   `https://api.domain-cua-ban.com/udid.php`
3. Cơ chế hoạt động của `udid.php`:
   - Khi app mở `https://api.domain-cua-ban.com/udid.php`, server trả về file `udid_auth.mobileconfig` (`PayloadType: Profile Service`).
   - Khi người dùng bấm **Cài đặt** trong Cài đặt iOS, Apple gửi XML `POST` chứa `UDID` về `udid.php?action=receive`.
   - Server đọc `UDID` và trả về **HTTP `301 Moved Permanently`** với header:
     ```text
     Location: mygame://udid?udid=00008130-001A4C81...
     ```
   - Safari/iOS nhận redirect `301` này sẽ **tự động nhảy thẳng về app game** của bạn.

### Bước 2.3: Bắt URL Scheme trong App Game / Dylib Inject

#### Nếu bạn code trực tiếp trong `AppDelegate.m`:
```objc
#import "CustomAlertView.h"

- (BOOL)application:(UIApplication *)app
            openURL:(NSURL *)url
            options:(NSDictionary<UIApplicationOpenURLOptionsKey,id> *)options {
    if ([CustomAlertView handleOpenURL:url]) {
        return YES;
    }
    return NO;
}
```

#### Nếu dùng `SceneDelegate.m` (iOS 13+):
```objc
#import "CustomAlertView.h"

- (void)scene:(UIScene *)scene openURLContexts:(NSSet<UIOpenURLContext *> *)URLContexts {
    NSURL *url = URLContexts.allObjects.firstObject.URL;
    [CustomAlertView handleOpenURL:url];
}
```

#### Nếu bạn Inject Dylib vào game có sẵn (không có source code):
Hook vào `application:openURL:options:` (hoặc `scene:openURLContexts:`) bằng Logos / MSHookMessageEx:
```objc
%hook AppDelegate // Hoặc UnityAppController / tên AppDelegate của game
- (BOOL)application:(UIApplication *)app openURL:(NSURL *)url options:(NSDictionary *)options {
    if ([CustomAlertView handleOpenURL:url]) {
        return YES;
    }
    return %orig;
}
%end
```
Ngay khi `[CustomAlertView handleOpenURL:url]` chạy, framework sẽ lưu `UDID` vào **Keychain**, tự chạy lại **Auto Load** và **tự điền UDID** vào bảng.

---

## 3. Cách Add Server kiểm tra Key + UDID + IP

### Bước 3.1: Upload API kiểm tra lên Server
Dùng file mẫu `ServerExample/verify.php` (hoặc viết bằng Node.js / Python / Go) nhận JSON `POST`:
- **Request body**: `{ "key": "...", "udid": "...", "ip": "..." }`
- **Response JSON**:
  - Hợp lệ: `{ "ok": true, "message": "Chúc bạn chơi game vui vẻ" }`
  - Từ chối (sai key / sai UDID / hết hạn): `{ "ok": false, "message": "Lý do..." }`

### Bước 3.2: Gọi `AlertKey` và gửi dữ liệu lên Server của bạn
Trong `viewDidAppear:` hoặc hàm khởi tạo khi inject dylib:

```objc
#import "CustomAlertView.h"

NSURL *profileURL = [NSURL URLWithString:@"https://api.domain-cua-ban.com/udid.php"];

[CustomAlertView showMandatoryKeyOverlayWithTitle:@"Yêu cầu Key"
                                          message:@"Hết giờ ứng dụng sẽ tự thoát."
                                         keyTitle:@"Server Key"
                                   keyPlaceholder:@"Nhập key..."
                                   udidProfileURL:profileURL
                                   timeoutSeconds:30
                                 autoLoadSavedKey:YES
                                       onVerified:^(NSString *serverKey, NSString *udid, NSString *ipAddress) {
    // Gửi serverKey + udid + ipAddress lên server của bạn để xác thực chống gian lận
    NSURL *verifyURL = [NSURL URLWithString:@"https://api.domain-cua-ban.com/verify.php"];
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:verifyURL];
    req.HTTPMethod = @"POST";
    [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];

    NSDictionary *payload = @{
        @"key": serverKey,
        @"udid": udid,
        @"ip": ipAddress
    };
    req.HTTPBody = [NSJSONSerialization dataWithJSONObject:payload options:0 error:nil];

    [[[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *res, NSError *err) {
        NSDictionary *json = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
        BOOL isValid = [json[@"ok"] boolValue];

        dispatch_async(dispatch_get_main_queue(), ^{
            if (isValid) {
                // Hợp lệ -> Cho phép vào game ("Chúc bạn chơi game vui vẻ")
                NSLog(@"Xác thực thành công: %@", json[@"message"]);
            } else {
                // Sai key hoặc phát hiện gian lận -> Xóa key cũ và hiện lại bảng nhập hoặc thoát app
                [CustomAlertView clearSavedServerKey];
                exit(0);
            }
        });
    }] resume];
}];
```

---

## 4. Các hàm tiện ích khác

- **Xóa Key đã lưu** (khi key hết hạn hoặc người dùng đổi key):
  ```objc
  [CustomAlertView clearSavedServerKey];
  ```
- **Xóa UDID đã lưu trong Keychain** (dùng khi test lại luồng Get UDID):
  ```objc
  [CustomAlertView clearSavedUDID];
  ```

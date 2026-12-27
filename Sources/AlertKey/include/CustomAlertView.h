#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

@interface CustomAlertView : UIView

/// Hiển thị overlay kính bóng phủ toàn màn hình (hỗ trợ cả Dọc & Ngang):
/// Auto Load (vòng xoay) -> Tự lấy IP + Get UDID qua Safari (.mobileconfig) -> Quay lại app tự Auto Load & điền UDID -> Alert đếm ngược -> Nhập Key (ưu tiên Clipboard).
+ (void)showMandatoryKeyOverlayWithTitle:(NSString *)alertTitle
                                 message:(NSString *)alertMessage
                                keyTitle:(NSString *)keyTitle
                          keyPlaceholder:(nullable NSString *)keyPlaceholder
                          udidProfileURL:(NSURL *)udidProfileURL
                          timeoutSeconds:(NSInteger)timeoutSeconds
                        autoLoadSavedKey:(BOOL)autoLoadSavedKey
                              onVerified:(void (^)(NSString *serverKey, NSString *udid, NSString *ipAddress))onVerified;

/// Gọi trong AppDelegate/SceneDelegate (hoặc hook trong dylib inject) khi Safari redirect URL Scheme mang UDID quay lại app.
+ (BOOL)handleOpenURL:(NSURL *)url;

+ (void)clearSavedServerKey;
+ (void)clearSavedUDID;

@end

NS_ASSUME_NONNULL_END

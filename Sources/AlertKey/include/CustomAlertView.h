#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

@interface CustomAlertView : UIView

/// Phiên bản đầy đủ: tích hợp Anti-Debug, Anti-Frida/Hook, SSL Pinning, và ký HMAC-SHA256 + nhận dynamic payload từ Server.
+ (void)showSecuredKeyOverlayWithTitle:(NSString *)alertTitle
                               message:(NSString *)alertMessage
                              keyTitle:(NSString *)keyTitle
                        keyPlaceholder:(nullable NSString *)keyPlaceholder
                        udidProfileURL:(NSURL *)udidProfileURL
                          verifyAPIURL:(nullable NSURL *)verifyAPIURL
                            hmacSecret:(nullable NSString *)hmacSecret
                  pinnedCertSHA256List:(nullable NSArray<NSString *> *)pinnedCertSHA256List
                encryptedPayloadBase64:(nullable NSString *)encryptedPayloadBase64
                      enableAntiTamper:(BOOL)enableAntiTamper
                        timeoutSeconds:(NSInteger)timeoutSeconds
                      autoLoadSavedKey:(BOOL)autoLoadSavedKey
                            onVerified:(void (^)(NSString *serverKey, NSString *udid, NSString *ipAddress, NSDictionary * _Nullable serverPayload))onVerified;

/// Phiên bản cơ bản (tự xử lý gửi server trong callback onVerified).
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

#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import "CustomAlertView.h"

static BOOL (*orig_openURL)(id, SEL, UIApplication *, NSURL *, NSDictionary *) = NULL;
static BOOL sAlertKeyTriggered = NO;

static BOOL ak_swizzled_openURL(id self, SEL _cmd, UIApplication *app, NSURL *url, NSDictionary *options) {
    if ([CustomAlertView handleOpenURL:url]) {
        return YES;
    }
    if (orig_openURL) {
        return orig_openURL(self, _cmd, app, url, options);
    }
    return NO;
}

static void ak_hookAppDelegateOpenURL(void) {
    static dispatch_once_t hookOnce;
    dispatch_once(&hookOnce, ^{
        id<UIApplicationDelegate> delegate = UIApplication.sharedApplication.delegate;
        if (!delegate) return;
        Class cls = [delegate class];
        SEL sel = @selector(application:openURL:options:);
        Method m = class_getInstanceMethod(cls, sel);
        if (m) {
            orig_openURL = (BOOL (*)(id, SEL, UIApplication *, NSURL *, NSDictionary *))method_getImplementation(m);
            method_setImplementation(m, (IMP)ak_swizzled_openURL);
        } else {
            class_addMethod(cls, sel, (IMP)ak_swizzled_openURL, "B@:@@@");
        }
    });
}

static BOOL ak_hasReadyWindowOrScene(void) {
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        if ([scene isKindOfClass:[UIWindowScene class]] &&
            (scene.activationState == UISceneActivationStateForegroundActive ||
             scene.activationState == UISceneActivationStateForegroundInactive)) {
            return YES;
        }
    }
    for (UIWindow *w in UIApplication.sharedApplication.windows) {
        if (!w.hidden && w.bounds.size.width > 0) return YES;
    }
    return NO;
}

static void ak_tryShowOverlay(NSInteger attempt) {
    if (sAlertKeyTriggered) return;

    if (!ak_hasReadyWindowOrScene() && attempt < 15) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.4 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            ak_tryShowOverlay(attempt + 1);
        });
        return;
    }

    sAlertKeyTriggered = YES;
    ak_hookAppDelegateOpenURL();

    NSDictionary *info = NSBundle.mainBundle.infoDictionary;
    NSString *profileStr = [info[@"AlertKeyProfileURL"] isKindOfClass:[NSString class]] ? info[@"AlertKeyProfileURL"] : @"https://example.com/udid.php";
    NSString *verifyStr  = [info[@"AlertKeyVerifyURL"] isKindOfClass:[NSString class]] ? info[@"AlertKeyVerifyURL"] : nil;
    NSString *hmacSecret = [info[@"AlertKeyHMACSecret"] isKindOfClass:[NSString class]] ? info[@"AlertKeyHMACSecret"] : nil;
    NSInteger timeout    = [info[@"AlertKeyTimeout"] integerValue] > 0 ? [info[@"AlertKeyTimeout"] integerValue] : 15;

    NSURL *profileURL = [NSURL URLWithString:profileStr];
    NSURL *verifyURL  = verifyStr.length > 0 ? [NSURL URLWithString:verifyStr] : nil;

    [CustomAlertView showSecuredKeyOverlayWithTitle:@"Yêu cầu Key"
                                            message:@"Hết giờ ứng dụng sẽ tự thoát."
                                           keyTitle:@"Server Key"
                                     keyPlaceholder:@"Key..."
                                     udidProfileURL:profileURL
                                       verifyAPIURL:verifyURL
                                         hmacSecret:hmacSecret
                               pinnedCertSHA256List:nil
                             encryptedPayloadBase64:nil
                                   enableAntiTamper:NO
                                     timeoutSeconds:timeout
                                   autoLoadSavedKey:YES
                                         onVerified:^(NSString *serverKey, NSString *udid, NSString *ipAddress, NSDictionary *serverPayload) {
        NSLog(@"[AlertKey] Unlocked! Key=%@ UDID=%@ IP=%@", serverKey, udid, ipAddress);
    }];
}

__attribute__((constructor))
static void ak_autoInjectInit(void) {
    NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];
    [nc addObserverForName:UIApplicationDidFinishLaunchingNotification object:nil queue:[NSOperationQueue mainQueue] usingBlock:^(__unused NSNotification *note) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            ak_tryShowOverlay(0);
        });
    }];
    [nc addObserverForName:UIApplicationDidBecomeActiveNotification object:nil queue:[NSOperationQueue mainQueue] usingBlock:^(__unused NSNotification *note) {
        ak_tryShowOverlay(0);
    }];
    if (@available(iOS 13.0, *)) {
        [nc addObserverForName:UISceneDidActivateNotification object:nil queue:[NSOperationQueue mainQueue] usingBlock:^(__unused NSNotification *note) {
            ak_tryShowOverlay(0);
        }];
    }
}

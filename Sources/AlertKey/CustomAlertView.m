#import "CustomAlertView.h"
#import "AlertKeySecurity.h"
#import <CommonCrypto/CommonDigest.h>
#import <Security/Security.h>
#import <ifaddrs.h>
#import <arpa/inet.h>
#import <objc/runtime.h>
#import <stdlib.h>

static NSString * const kSavedServerKeyDefaultsKey = @"CustomAlertFramework_SavedServerKey";
static NSString * const kKeychainService = @"com.customalert.device";
static NSString * const kKeychainUDIDAccount = @"profile_udid";

@class CustomAlertOverlayController;
static __weak CustomAlertOverlayController *sActiveController = nil;

#pragma mark - SSL Pinning Delegate

@interface AlertKeyPinningDelegate : NSObject <NSURLSessionDelegate>
@property (nonatomic, copy, nullable) NSArray<NSString *> *pinnedSHA256List;
@end

@implementation AlertKeyPinningDelegate

- (void)URLSession:(NSURLSession *)session
didReceiveChallenge:(NSURLAuthenticationChallenge *)challenge
 completionHandler:(void (^)(NSURLSessionAuthChallengeDisposition, NSURLCredential * _Nullable))completionHandler {
    if (self.pinnedSHA256List.count == 0 ||
        ![challenge.protectionSpace.authenticationMethod isEqualToString:NSURLAuthenticationMethodServerTrust]) {
        completionHandler(NSURLSessionAuthChallengePerformDefaultHandling, nil);
        return;
    }

    SecTrustRef serverTrust = challenge.protectionSpace.serverTrust;
    if (!serverTrust) {
        completionHandler(NSURLSessionAuthChallengeCancelAuthenticationChallenge, nil);
        return;
    }

    CFErrorRef err = NULL;
    if (!SecTrustEvaluateWithError(serverTrust, &err)) {
        if (err) CFRelease(err);
        completionHandler(NSURLSessionAuthChallengeCancelAuthenticationChallenge, nil);
        return;
    }

    CFArrayRef certChain = SecTrustCopyCertificateChain(serverTrust);
    BOOL matched = NO;
    if (certChain && CFArrayGetCount(certChain) > 0) {
        SecCertificateRef leaf = (SecCertificateRef)CFArrayGetValueAtIndex(certChain, 0);
        NSData *certData = (__bridge_transfer NSData *)SecCertificateCopyData(leaf);
        uint8_t digest[CC_SHA256_DIGEST_LENGTH];
        CC_SHA256(certData.bytes, (CC_LONG)certData.length, digest);
        NSData *hashData = [NSData dataWithBytes:digest length:CC_SHA256_DIGEST_LENGTH];
        NSString *b64 = [hashData base64EncodedStringWithOptions:0];
        matched = [self.pinnedSHA256List containsObject:b64];
    }
    if (certChain) CFRelease(certChain);

    if (matched) {
        completionHandler(NSURLSessionAuthChallengeUseCredential, [NSURLCredential credentialForTrust:serverTrust]);
    } else {
        completionHandler(NSURLSessionAuthChallengeCancelAuthenticationChallenge, nil);
    }
}

@end

#pragma mark - Overlay Controller

@interface CustomAlertOverlayController : UIViewController
@property (nonatomic, strong) UIWindow *overlayWindow;
@property (nonatomic, strong) NSTimer *countdownTimer;
@property (nonatomic, assign) NSInteger remainingSeconds;
@property (nonatomic, assign) NSInteger totalSeconds;

@property (nonatomic, strong) UIVisualEffectView *cardView;
@property (nonatomic, strong) CAGradientLayer *glossLayer;
@property (nonatomic, strong) NSLayoutConstraint *cardCenterYConstraint;
@property (nonatomic, strong) UIView *progressTrack;
@property (nonatomic, strong) UIView *progressFill;
@property (nonatomic, strong) NSLayoutConstraint *progressWidthConstraint;

@property (nonatomic, strong) UIView *clockView;
@property (nonatomic, strong) UILabel *countdownPill;
@property (nonatomic, strong) UILabel *titleLabel;
@property (nonatomic, strong) UILabel *messageLabel;
@property (nonatomic, strong) UIView *deviceInfoBox;
@property (nonatomic, strong) UILabel *ipValueLabel;
@property (nonatomic, strong) UILabel *udidValueLabel;
@property (nonatomic, strong) UITextField *keyField;
@property (nonatomic, strong) UILabel *errorLabel;
@property (nonatomic, strong) UIView *divider;
@property (nonatomic, strong) UIStackView *actionsStack;

@property (nonatomic, copy) NSString *alertTitle;
@property (nonatomic, copy) NSString *alertMessage;
@property (nonatomic, copy) NSString *keyTitle;
@property (nonatomic, copy, nullable) NSString *keyPlaceholder;
@property (nonatomic, strong) NSURL *udidProfileURL;
@property (nonatomic, strong, nullable) NSURL *verifyAPIURL;
@property (nonatomic, copy, nullable) NSString *hmacSecret;
@property (nonatomic, copy, nullable) NSArray<NSString *> *pinnedCertSHA256List;
@property (nonatomic, copy, nullable) NSString *encryptedPayloadBase64;
@property (nonatomic, assign) BOOL enableAntiTamper;
@property (nonatomic, assign) BOOL autoLoadSavedKey;
@property (nonatomic, copy) void (^onVerified)(NSString *serverKey, NSString *udid, NSString *ipAddress, NSDictionary * _Nullable serverPayload);

@property (nonatomic, strong, nullable) AlertKeyPinningDelegate *pinningDelegate;
@property (nonatomic, copy) NSString *resolvedUDID;
@property (nonatomic, copy) NSString *resolvedIP;
@property (nonatomic, strong) NSLayoutConstraint *cardWidthConstraint;

- (void)startInitialClockAutoLoad;
@end

@implementation CustomAlertOverlayController

- (UIInterfaceOrientationMask)supportedInterfaceOrientations {
    return UIInterfaceOrientationMaskAll;
}

- (BOOL)shouldAutorotate {
    return YES;
}

- (void)dealloc {
    [[NSNotificationCenter defaultCenter] removeObserver:self];
    [self.countdownTimer invalidate];
}

- (void)triggerHaptic {
    UIImpactFeedbackGenerator *generator = [[UIImpactFeedbackGenerator alloc] initWithStyle:UIImpactFeedbackStyleMedium];
    [generator prepare];
    [generator impactOccurred];
}

- (BOOL)verifyEnvironmentIntegrity {
    if (!self.enableAntiTamper) return YES;
    Method m = class_getClassMethod([CustomAlertView class], @selector(showSecuredKeyOverlayWithTitle:message:keyTitle:keyPlaceholder:udidProfileURL:verifyAPIURL:hmacSecret:pinnedCertSHA256List:enableAntiTamper:timeoutSeconds:autoLoadSavedKey:onVerified:));
    void *imp = m ? (void *)method_getImplementation(m) : NULL;
    return ak_run_integrity_checks(true, (void *)&ak_run_integrity_checks, imp);
}

#pragma mark - Keychain UDID & IP

+ (nullable NSString *)fetchSavedProfileUDID {
    NSDictionary *query = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: kKeychainService,
        (__bridge id)kSecAttrAccount: kKeychainUDIDAccount,
        (__bridge id)kSecReturnData: @YES,
        (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitOne
    };

    CFTypeRef result = NULL;
    if (SecItemCopyMatching((__bridge CFDictionaryRef)query, &result) == errSecSuccess && result != NULL) {
        NSData *data = (__bridge_transfer NSData *)result;
        NSString *existing = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
        if (existing.length > 0) return existing;
    }
    return nil;
}

+ (void)saveProfileUDID:(NSString *)udid {
    if (udid.length == 0) return;
    NSData *data = [udid dataUsingEncoding:NSUTF8StringEncoding];
    NSDictionary *deleteQuery = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: kKeychainService,
        (__bridge id)kSecAttrAccount: kKeychainUDIDAccount
    };
    SecItemDelete((__bridge CFDictionaryRef)deleteQuery);

    NSDictionary *addQuery = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: kKeychainService,
        (__bridge id)kSecAttrAccount: kKeychainUDIDAccount,
        (__bridge id)kSecValueData: data,
        (__bridge id)kSecAttrAccessible: (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
    };
    SecItemAdd((__bridge CFDictionaryRef)addQuery, NULL);
}

+ (void)clearSavedProfileUDID {
    NSDictionary *deleteQuery = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: kKeychainService,
        (__bridge id)kSecAttrAccount: kKeychainUDIDAccount
    };
    SecItemDelete((__bridge CFDictionaryRef)deleteQuery);
}

- (NSString *)localInterfaceIP {
    NSString *address = nil;
    struct ifaddrs *interfaces = NULL;
    if (getifaddrs(&interfaces) == 0) {
        struct ifaddrs *temp = interfaces;
        while (temp != NULL) {
            if (temp->ifa_addr && temp->ifa_addr->sa_family == AF_INET) {
                NSString *name = [NSString stringWithUTF8String:temp->ifa_name];
                if ([name isEqualToString:@"en0"] || [name isEqualToString:@"pdp_ip0"]) {
                    address = [NSString stringWithUTF8String:inet_ntoa(((struct sockaddr_in *)temp->ifa_addr)->sin_addr)];
                    break;
                }
            }
            temp = temp->ifa_next;
        }
    }
    freeifaddrs(interfaces);
    return address;
}

- (void)fetchPublicIPWithCompletion:(void (^)(NSString * _Nullable ip))completion {
    // "https://api.ipify.org?format=json" XORed with 0x22 + i*7
    const uint8_t encUrl[] = {
        0x4a, 0x5d, 0x44, 0x47, 0x4d, 0x7f, 0x63, 0x7c, 0x3b, 0x11, 0x01, 0x41,
        0x1f, 0x0d, 0xed, 0xed, 0xeb, 0xb7, 0xcf, 0xd5, 0xc9, 0x8a, 0xda, 0xac,
        0xb8, 0xbc, 0xb9, 0xab, 0xdb, 0x87, 0x87, 0x94, 0x6c
    };
    char urlBuf[40];
    ak_xor_decode(encUrl, sizeof(encUrl), 0x22, urlBuf);
    NSURL *url = [NSURL URLWithString:[NSString stringWithUTF8String:urlBuf]];
    ak_secure_zero(urlBuf, sizeof(urlBuf));

    NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    cfg.timeoutIntervalForRequest = 1.8;
    cfg.timeoutIntervalForResource = 1.8;
    NSURLSession *session = [NSURLSession sessionWithConfiguration:cfg];

    [[session dataTaskWithURL:url completionHandler:^(NSData * _Nullable data, NSURLResponse * _Nullable response, NSError * _Nullable error) {
        NSString *ip = nil;
        if (data && !error) {
            NSDictionary *json = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
            if ([json isKindOfClass:[NSDictionary class]] && [json[@"ip"] isKindOfClass:[NSString class]]) {
                ip = json[@"ip"];
            }
        }
        if (ip.length == 0) {
            ip = [self localInterfaceIP];
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            if (completion) completion(ip);
        });
    }] resume];
}

#pragma mark - Lifecycle

- (void)viewDidLoad {
    [super viewDidLoad];
    self.overrideUserInterfaceStyle = UIUserInterfaceStyleDark;
    self.view.backgroundColor = [UIColor colorWithRed:0.04 green:0.05 blue:0.08 alpha:0.72];
    self.view.userInteractionEnabled = YES;

    UIVisualEffectView *blurBg = [[UIVisualEffectView alloc] initWithEffect:[UIBlurEffect effectWithStyle:UIBlurEffectStyleSystemMaterialDark]];
    blurBg.frame = self.view.bounds;
    blurBg.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    [self.view addSubview:blurBg];

    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(keyboardWillChangeFrame:)
                                                 name:UIKeyboardWillChangeFrameNotification
                                               object:nil];

    [self setupCard];
    [self startInitialClockAutoLoad];
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    self.glossLayer.frame = self.cardView.bounds;

    CGSize sz = self.view.bounds.size;
    BOOL isLandscape = sz.width > sz.height;
    CGFloat targetW = isLandscape ? MIN(sz.width * 0.50, 390.0) : MIN(sz.width - 40.0, 340.0);
    if (targetW > 240.0 && self.cardWidthConstraint.constant != targetW) {
        self.cardWidthConstraint.constant = targetW;
    }
}

- (void)keyboardWillChangeFrame:(NSNotification *)note {
    CGRect endFrame = [note.userInfo[UIKeyboardFrameEndUserInfoKey] CGRectValue];
    CGFloat screenHeight = self.view.bounds.size.height;
    CGFloat keyboardHeight = MAX(0, screenHeight - endFrame.origin.y);
    CGFloat offset = (keyboardHeight > 0) ? -(keyboardHeight * 0.42) : 0.0;

    self.cardCenterYConstraint.constant = offset;
    NSTimeInterval duration = [note.userInfo[UIKeyboardAnimationDurationUserInfoKey] doubleValue] ?: 0.25;
    [UIView animateWithDuration:duration animations:^{
        [self.view layoutIfNeeded];
    }];
}

- (UIView *)buildClockLoaderView {
    UIView *container = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 52, 52)];
    container.translatesAutoresizingMaskIntoConstraints = NO;

    UIBezierPath *haloPath = [UIBezierPath bezierPathWithArcCenter:CGPointMake(26, 26)
                                                           radius:20
                                                       startAngle:0
                                                         endAngle:M_PI * 2
                                                        clockwise:YES];
    CAShapeLayer *haloLayer = [CAShapeLayer layer];
    haloLayer.frame = container.bounds;
    haloLayer.path = haloPath.CGPath;
    haloLayer.strokeColor = [UIColor colorWithRed:0.28 green:0.65 blue:1.0 alpha:0.45].CGColor;
    haloLayer.fillColor = UIColor.clearColor.CGColor;
    haloLayer.lineWidth = 2.0;
    [container.layer addSublayer:haloLayer];

    CABasicAnimation *haloScale = [CABasicAnimation animationWithKeyPath:@"transform.scale"];
    haloScale.fromValue = @0.85;
    haloScale.toValue = @1.32;
    CABasicAnimation *haloAlpha = [CABasicAnimation animationWithKeyPath:@"opacity"];
    haloAlpha.fromValue = @0.65;
    haloAlpha.toValue = @0.0;
    CAAnimationGroup *haloGroup = [CAAnimationGroup animation];
    haloGroup.animations = @[haloScale, haloAlpha];
    haloGroup.duration = 1.45;
    haloGroup.repeatCount = HUGE_VALF;
    haloGroup.timingFunction = [CAMediaTimingFunction functionWithName:kCAMediaTimingFunctionEaseOut];
    [haloLayer addAnimation:haloGroup forKey:@"haloPulse"];

    UIBezierPath *circlePath = [UIBezierPath bezierPathWithArcCenter:CGPointMake(26, 26)
                                                             radius:20
                                                         startAngle:-M_PI_2
                                                           endAngle:M_PI * 1.5
                                                          clockwise:YES];

    CAShapeLayer *trackLayer = [CAShapeLayer layer];
    trackLayer.path = circlePath.CGPath;
    trackLayer.strokeColor = [UIColor colorWithRed:0.28 green:0.65 blue:1.0 alpha:0.18].CGColor;
    trackLayer.fillColor = UIColor.clearColor.CGColor;
    trackLayer.lineWidth = 3.2;
    [container.layer addSublayer:trackLayer];

    CAShapeLayer *sweepLayer = [CAShapeLayer layer];
    sweepLayer.frame = container.bounds;
    sweepLayer.path = circlePath.CGPath;
    sweepLayer.strokeColor = [UIColor colorWithRed:0.28 green:0.65 blue:1.0 alpha:1.0].CGColor;
    sweepLayer.fillColor = UIColor.clearColor.CGColor;
    sweepLayer.lineWidth = 3.4;
    sweepLayer.lineCap = kCALineCapRound;
    sweepLayer.strokeStart = 0.0;
    sweepLayer.strokeEnd = 0.34;
    sweepLayer.shadowColor = [UIColor colorWithRed:0.28 green:0.65 blue:1.0 alpha:1.0].CGColor;
    sweepLayer.shadowRadius = 6.0;
    sweepLayer.shadowOpacity = 0.75;
    sweepLayer.shadowOffset = CGSizeZero;
    [container.layer addSublayer:sweepLayer];

    CABasicAnimation *spin = [CABasicAnimation animationWithKeyPath:@"transform.rotation.z"];
    spin.fromValue = @0;
    spin.toValue = @(M_PI * 2);
    spin.duration = 1.1;
    spin.repeatCount = HUGE_VALF;
    [sweepLayer addAnimation:spin forKey:@"radialSweep"];

    return container;
}

- (void)setupCard {
    self.cardView = [[UIVisualEffectView alloc] initWithEffect:[UIBlurEffect effectWithStyle:UIBlurEffectStyleSystemChromeMaterialDark]];
    self.cardView.translatesAutoresizingMaskIntoConstraints = NO;
    self.cardView.backgroundColor = [UIColor colorWithRed:0.11 green:0.12 blue:0.17 alpha:0.55];
    self.cardView.layer.cornerRadius = 24;
    self.cardView.layer.borderWidth = 0.8;
    self.cardView.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.28].CGColor;
    self.cardView.clipsToBounds = YES;
    self.cardView.transform = CGAffineTransformMakeScale(0.94, 0.94);
    self.cardView.alpha = 0;

    self.glossLayer = [CAGradientLayer layer];
    self.glossLayer.colors = @[
        (id)[UIColor colorWithWhite:1.0 alpha:0.20].CGColor,
        (id)[UIColor colorWithWhite:1.0 alpha:0.03].CGColor,
        (id)[UIColor colorWithWhite:1.0 alpha:0.12].CGColor
    ];
    self.glossLayer.locations = @[@0.0, @0.5, @1.0];
    self.glossLayer.startPoint = CGPointMake(0, 0);
    self.glossLayer.endPoint = CGPointMake(1, 1);
    [self.cardView.contentView.layer insertSublayer:self.glossLayer atIndex:0];

    [self.view addSubview:self.cardView];

    self.progressTrack = [UIView new];
    self.progressTrack.translatesAutoresizingMaskIntoConstraints = NO;
    self.progressTrack.backgroundColor = [UIColor colorWithWhite:1.0 alpha:0.15];

    self.progressFill = [UIView new];
    self.progressFill.translatesAutoresizingMaskIntoConstraints = NO;
    self.progressFill.backgroundColor = [UIColor systemRedColor];
    [self.progressTrack addSubview:self.progressFill];

    self.clockView = [self buildClockLoaderView];

    self.countdownPill = [UILabel new];
    self.countdownPill.translatesAutoresizingMaskIntoConstraints = NO;
    self.countdownPill.font = [UIFont monospacedDigitSystemFontOfSize:13 weight:UIFontWeightSemibold];
    self.countdownPill.textColor = [UIColor colorWithRed:1.0 green:0.38 blue:0.38 alpha:1.0];
    self.countdownPill.backgroundColor = [[UIColor systemRedColor] colorWithAlphaComponent:0.18];
    self.countdownPill.layer.cornerRadius = 12;
    self.countdownPill.clipsToBounds = YES;
    self.countdownPill.textAlignment = NSTextAlignmentCenter;

    self.titleLabel = [UILabel new];
    self.titleLabel.translatesAutoresizingMaskIntoConstraints = NO;
    self.titleLabel.font = [UIFont systemFontOfSize:17 weight:UIFontWeightSemibold];
    self.titleLabel.textColor = [UIColor whiteColor];
    self.titleLabel.textAlignment = NSTextAlignmentCenter;
    self.titleLabel.numberOfLines = 0;

    self.messageLabel = [UILabel new];
    self.messageLabel.translatesAutoresizingMaskIntoConstraints = NO;
    self.messageLabel.font = [UIFont systemFontOfSize:13 weight:UIFontWeightRegular];
    self.messageLabel.textColor = [UIColor colorWithWhite:1.0 alpha:0.72];
    self.messageLabel.textAlignment = NSTextAlignmentCenter;
    self.messageLabel.numberOfLines = 0;

    self.deviceInfoBox = [UIView new];
    self.deviceInfoBox.translatesAutoresizingMaskIntoConstraints = NO;

    UIView *ipRow = [self makeInfoRowWithTitle:@"IP" valueLabelOut:&_ipValueLabel valueColor:[UIColor systemGreenColor]];
    UIView *udidRow = [self makeInfoRowWithTitle:@"UDID" valueLabelOut:&_udidValueLabel valueColor:[UIColor labelColor]];
    UIStackView *deviceStack = [[UIStackView alloc] initWithArrangedSubviews:@[ipRow, udidRow]];
    deviceStack.translatesAutoresizingMaskIntoConstraints = NO;
    deviceStack.axis = UILayoutConstraintAxisVertical;
    deviceStack.spacing = 6;
    [self.deviceInfoBox addSubview:deviceStack];
    [NSLayoutConstraint activateConstraints:@[
        [deviceStack.topAnchor constraintEqualToAnchor:self.deviceInfoBox.topAnchor],
        [deviceStack.leadingAnchor constraintEqualToAnchor:self.deviceInfoBox.leadingAnchor],
        [deviceStack.trailingAnchor constraintEqualToAnchor:self.deviceInfoBox.trailingAnchor],
        [deviceStack.bottomAnchor constraintEqualToAnchor:self.deviceInfoBox.bottomAnchor]
    ]];

    self.keyField = [UITextField new];
    self.keyField.translatesAutoresizingMaskIntoConstraints = NO;
    self.keyField.placeholder = self.keyPlaceholder ?: @"Key...";
    self.keyField.secureTextEntry = YES;
    self.keyField.autocapitalizationType = UITextAutocapitalizationTypeNone;
    self.keyField.autocorrectionType = UITextAutocorrectionTypeNo;
    self.keyField.font = [UIFont monospacedSystemFontOfSize:13 weight:UIFontWeightRegular];
    self.keyField.backgroundColor = [UIColor colorWithWhite:0 alpha:0.18];
    self.keyField.layer.cornerRadius = 12;
    self.keyField.layer.borderWidth = 1.0;
    self.keyField.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.22].CGColor;
    self.keyField.leftView = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 12, 38)];
    self.keyField.leftViewMode = UITextFieldViewModeAlways;

    UIButton *toggleBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    [toggleBtn setTitle:@"Hiện" forState:UIControlStateNormal];
    toggleBtn.titleLabel.font = [UIFont systemFontOfSize:12 weight:UIFontWeightMedium];
    toggleBtn.frame = CGRectMake(0, 0, 48, 38);
    __weak typeof(self) weakSelf = self;
    [toggleBtn addAction:[UIAction actionWithHandler:^(__kindof UIAction * _Nonnull action) {
        [weakSelf triggerHaptic];
        weakSelf.keyField.secureTextEntry = !weakSelf.keyField.secureTextEntry;
        [toggleBtn setTitle:(weakSelf.keyField.secureTextEntry ? @"Hiện" : @"Ẩn") forState:UIControlStateNormal];
    }] forControlEvents:UIControlEventTouchUpInside];
    self.keyField.rightView = toggleBtn;
    self.keyField.rightViewMode = UITextFieldViewModeAlways;

    self.errorLabel = [UILabel new];
    self.errorLabel.translatesAutoresizingMaskIntoConstraints = NO;
    self.errorLabel.text = @"Key không hợp lệ";
    self.errorLabel.font = [UIFont systemFontOfSize:12 weight:UIFontWeightRegular];
    self.errorLabel.textColor = [UIColor systemRedColor];
    self.errorLabel.textAlignment = NSTextAlignmentCenter;
    self.errorLabel.hidden = YES;

    self.divider = [UIView new];
    self.divider.translatesAutoresizingMaskIntoConstraints = NO;
    self.divider.backgroundColor = [UIColor colorWithWhite:1.0 alpha:0.18];

    self.actionsStack = [UIStackView new];
    self.actionsStack.translatesAutoresizingMaskIntoConstraints = NO;
    self.actionsStack.axis = UILayoutConstraintAxisHorizontal;
    self.actionsStack.distribution = UIStackViewDistributionFillEqually;

    UIView *clockWrapper = [UIView new];
    clockWrapper.translatesAutoresizingMaskIntoConstraints = NO;
    [clockWrapper addSubview:self.clockView];

    UIStackView *contentStack = [[UIStackView alloc] initWithArrangedSubviews:@[
        clockWrapper,
        self.countdownPill,
        self.titleLabel,
        self.messageLabel,
        self.deviceInfoBox,
        self.keyField,
        self.errorLabel
    ]];
    contentStack.translatesAutoresizingMaskIntoConstraints = NO;
    contentStack.axis = UILayoutConstraintAxisVertical;
    contentStack.alignment = UIStackViewAlignmentFill;
    contentStack.spacing = 8;

    [self.cardView.contentView addSubview:self.progressTrack];
    [self.cardView.contentView addSubview:contentStack];
    [self.cardView.contentView addSubview:self.divider];
    [self.cardView.contentView addSubview:self.actionsStack];

    self.progressWidthConstraint = [self.progressFill.widthAnchor constraintEqualToAnchor:self.progressTrack.widthAnchor multiplier:1.0];
    self.cardCenterYConstraint = [self.cardView.centerYAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.centerYAnchor];

    self.cardWidthConstraint = [self.cardView.widthAnchor constraintEqualToConstant:340];

    [NSLayoutConstraint activateConstraints:@[
        [self.cardView.centerXAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.centerXAnchor],
        self.cardCenterYConstraint,
        self.cardWidthConstraint,
        [self.cardView.leadingAnchor constraintGreaterThanOrEqualToAnchor:self.view.safeAreaLayoutGuide.leadingAnchor constant:20],
        [self.cardView.trailingAnchor constraintLessThanOrEqualToAnchor:self.view.safeAreaLayoutGuide.trailingAnchor constant:-20],

        [self.clockView.widthAnchor constraintEqualToConstant:52],
        [self.clockView.heightAnchor constraintEqualToConstant:52],
        [self.clockView.centerXAnchor constraintEqualToAnchor:clockWrapper.centerXAnchor],
        [self.clockView.topAnchor constraintEqualToAnchor:clockWrapper.topAnchor],
        [self.clockView.bottomAnchor constraintEqualToAnchor:clockWrapper.bottomAnchor],

        [self.progressTrack.topAnchor constraintEqualToAnchor:self.cardView.contentView.topAnchor],
        [self.progressTrack.leadingAnchor constraintEqualToAnchor:self.cardView.contentView.leadingAnchor],
        [self.progressTrack.trailingAnchor constraintEqualToAnchor:self.cardView.contentView.trailingAnchor],
        [self.progressTrack.heightAnchor constraintEqualToConstant:3],

        [self.progressFill.topAnchor constraintEqualToAnchor:self.progressTrack.topAnchor],
        [self.progressFill.leadingAnchor constraintEqualToAnchor:self.progressTrack.leadingAnchor],
        [self.progressFill.bottomAnchor constraintEqualToAnchor:self.progressTrack.bottomAnchor],
        self.progressWidthConstraint,

        [self.countdownPill.heightAnchor constraintEqualToConstant:24],
        [self.keyField.heightAnchor constraintEqualToConstant:42],

        [contentStack.topAnchor constraintEqualToAnchor:self.progressTrack.bottomAnchor constant:20],
        [contentStack.leadingAnchor constraintEqualToAnchor:self.cardView.contentView.leadingAnchor constant:20],
        [contentStack.trailingAnchor constraintEqualToAnchor:self.cardView.contentView.trailingAnchor constant:-20],

        [self.divider.topAnchor constraintEqualToAnchor:contentStack.bottomAnchor constant:18],
        [self.divider.leadingAnchor constraintEqualToAnchor:self.cardView.contentView.leadingAnchor],
        [self.divider.trailingAnchor constraintEqualToAnchor:self.cardView.contentView.trailingAnchor],
        [self.divider.heightAnchor constraintEqualToConstant:0.5],

        [self.actionsStack.topAnchor constraintEqualToAnchor:self.divider.bottomAnchor],
        [self.actionsStack.leadingAnchor constraintEqualToAnchor:self.cardView.contentView.leadingAnchor],
        [self.actionsStack.trailingAnchor constraintEqualToAnchor:self.cardView.contentView.trailingAnchor],
        [self.actionsStack.heightAnchor constraintEqualToConstant:46],
        [self.actionsStack.bottomAnchor constraintEqualToAnchor:self.cardView.contentView.bottomAnchor]
    ]];

    [self updateCountdownUI];
}

- (UIView *)makeInfoRowWithTitle:(NSString *)title valueLabelOut:(UILabel * __strong *)outLabel valueColor:(UIColor *)color {
    UIView *row = [UIView new];
    row.translatesAutoresizingMaskIntoConstraints = NO;
    row.backgroundColor = [UIColor colorWithWhite:0 alpha:0.26];
    row.layer.cornerRadius = 12;
    row.layer.borderWidth = 0.6;
    row.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.16].CGColor;

    UILabel *keyLbl = [UILabel new];
    keyLbl.translatesAutoresizingMaskIntoConstraints = NO;
    keyLbl.text = title;
    keyLbl.font = [UIFont systemFontOfSize:13 weight:UIFontWeightMedium];
    keyLbl.textColor = [UIColor colorWithWhite:1.0 alpha:0.65];

    UILabel *valLbl = [UILabel new];
    valLbl.translatesAutoresizingMaskIntoConstraints = NO;
    valLbl.font = [UIFont monospacedSystemFontOfSize:13 weight:UIFontWeightSemibold];
    valLbl.textColor = color;
    valLbl.textAlignment = NSTextAlignmentRight;
    valLbl.lineBreakMode = NSLineBreakByTruncatingMiddle;
    *outLabel = valLbl;

    [row addSubview:keyLbl];
    [row addSubview:valLbl];
    [NSLayoutConstraint activateConstraints:@[
        [row.heightAnchor constraintEqualToConstant:38],
        [keyLbl.leadingAnchor constraintEqualToAnchor:row.leadingAnchor constant:12],
        [keyLbl.centerYAnchor constraintEqualToAnchor:row.centerYAnchor],
        [valLbl.leadingAnchor constraintGreaterThanOrEqualToAnchor:keyLbl.trailingAnchor constant:8],
        [valLbl.trailingAnchor constraintEqualToAnchor:row.trailingAnchor constant:-12],
        [valLbl.centerYAnchor constraintEqualToAnchor:row.centerYAnchor]
    ]];
    return row;
}

#pragma mark - Steps

- (void)animateStepTransition {
    self.cardView.transform = CGAffineTransformMakeScale(0.96, 0.96);
    [UIView transitionWithView:self.cardView
                      duration:0.26
                       options:UIViewAnimationOptionTransitionCrossDissolve | UIViewAnimationOptionAllowUserInteraction
                    animations:^{
        [self.cardView layoutIfNeeded];
    } completion:nil];
    [UIView animateWithDuration:0.34 delay:0 usingSpringWithDamping:0.78 initialSpringVelocity:0.6 options:UIViewAnimationOptionAllowUserInteraction animations:^{
        self.cardView.transform = CGAffineTransformIdentity;
    } completion:nil];
}

- (void)startInitialClockAutoLoad {
    [self.countdownTimer invalidate];
    self.countdownTimer = nil;

    if (![self verifyEnvironmentIntegrity]) {
        exit(0);
    }

    CFTimeInterval loadStart = CACurrentMediaTime();

    self.clockView.superview.hidden = NO;
    self.countdownPill.hidden = YES;
    self.progressTrack.hidden = YES;
    self.deviceInfoBox.hidden = YES;
    self.keyField.hidden = YES;
    self.errorLabel.hidden = YES;
    self.divider.hidden = YES;
    self.actionsStack.hidden = YES;

    NSString *savedUDID = [CustomAlertOverlayController fetchSavedProfileUDID];
    self.resolvedUDID = savedUDID ?: @"";

    self.titleLabel.text = @"Đang tải...";
    self.messageLabel.hidden = YES;

    [UIView animateWithDuration:0.36 delay:0 usingSpringWithDamping:0.78 initialSpringVelocity:0.6 options:0 animations:^{
        self.cardView.alpha = 1;
        self.cardView.transform = CGAffineTransformIdentity;
    } completion:nil];

    [self fetchPublicIPWithCompletion:^(NSString * _Nullable ip) {
        self.resolvedIP = ip ?: @"";
        CFTimeInterval elapsed = CACurrentMediaTime() - loadStart;
        NSTimeInterval remainingWait = MAX(0.0, 1.45 - elapsed);
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(remainingWait * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            if (self.resolvedIP.length == 0) {
                exit(0);
            }
            NSString *savedKey = [[NSUserDefaults standardUserDefaults] stringForKey:kSavedServerKeyDefaultsKey];
            if (self.autoLoadSavedKey && savedKey.length > 0 && self.resolvedUDID.length > 0) {
                [self verifyAndUnlockWithKey:savedKey];
            } else {
                [self showDeviceIdentificationStep];
            }
        });
    }];
}

- (void)showDeviceIdentificationStep {
    self.clockView.superview.hidden = YES;
    self.countdownPill.hidden = YES;
    self.progressTrack.hidden = YES;
    self.deviceInfoBox.hidden = NO;
    self.keyField.hidden = YES;
    self.errorLabel.hidden = YES;
    self.divider.hidden = NO;
    self.actionsStack.hidden = NO;

    self.titleLabel.text = @"Thiết bị";
    self.messageLabel.hidden = YES;
    self.ipValueLabel.text = self.resolvedIP;

    BOOL hasUDID = (self.resolvedUDID.length > 0);
    self.udidValueLabel.text = hasUDID ? self.resolvedUDID : @"Chưa có";
    self.udidValueLabel.textColor = hasUDID ? [UIColor whiteColor] : [UIColor colorWithRed:1.0 green:0.72 blue:0.28 alpha:1.0];

    [self clearActions];
    __weak typeof(self) weakSelf = self;
    if (hasUDID) {
        UIButton *nextBtn = [self actionButtonWithTitle:@"Tiếp tục" color:[UIColor systemBlueColor] bold:YES handler:^{
            [weakSelf showAlertStep];
            [weakSelf startCountdown];
        }];
        [self.actionsStack addArrangedSubview:nextBtn];
    } else {
        UIButton *getUDIDBtn = [self actionButtonWithTitle:@"Get UDID" color:[UIColor systemBlueColor] bold:YES handler:^{
            if (weakSelf.udidProfileURL) {
                [[UIApplication sharedApplication] openURL:weakSelf.udidProfileURL options:@{} completionHandler:nil];
            }
        }];
        [self.actionsStack addArrangedSubview:getUDIDBtn];
    }
    [self animateStepTransition];
}

- (void)showAlertStep {
    self.clockView.superview.hidden = YES;
    self.countdownPill.hidden = NO;
    self.progressTrack.hidden = NO;
    self.deviceInfoBox.hidden = YES;
    self.divider.hidden = NO;
    self.actionsStack.hidden = NO;

    self.titleLabel.text = self.alertTitle;
    self.messageLabel.hidden = (self.alertMessage.length == 0);
    self.messageLabel.text = self.alertMessage;
    self.keyField.hidden = YES;
    self.errorLabel.hidden = YES;
    [self.keyField resignFirstResponder];

    [self clearActions];
    __weak typeof(self) weakSelf = self;
    UIButton *enterBtn = [self actionButtonWithTitle:@"Nhập Key" color:[UIColor systemBlueColor] bold:YES handler:^{
        [weakSelf showKeyInputStep];
    }];
    [self.actionsStack addArrangedSubview:enterBtn];
    [self animateStepTransition];
}

- (void)showKeyInputStep {
    self.clockView.superview.hidden = YES;
    self.deviceInfoBox.hidden = YES;
    self.titleLabel.text = self.keyTitle;
    self.messageLabel.hidden = YES;
    self.keyField.hidden = NO;
    self.errorLabel.hidden = YES;

    NSString *clip = [[UIPasteboard generalPasteboard].string stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    self.keyField.text = (clip.length > 0) ? clip : @"";

    [self clearActions];
    __weak typeof(self) weakSelf = self;
    UIButton *backBtn = [self actionButtonWithTitle:@"Quay lại" color:[UIColor secondaryLabelColor] bold:NO handler:^{
        [weakSelf showAlertStep];
    }];
    UIButton *saveBtn = [self actionButtonWithTitle:@"Kết nối" color:[UIColor systemBlueColor] bold:YES handler:^{
        [weakSelf handleSaveKey];
    }];
    [self.actionsStack addArrangedSubview:backBtn];
    [self.actionsStack addArrangedSubview:saveBtn];
    [self animateStepTransition];

    [self.keyField becomeFirstResponder];
}

- (void)handleSaveKey {
    NSString *trimmed = [self.keyField.text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (trimmed.length == 0) {
        self.errorLabel.text = @"Key không được để trống";
        self.errorLabel.hidden = NO;
        self.keyField.layer.borderColor = [UIColor systemRedColor].CGColor;
        return;
    }

    if (![self verifyEnvironmentIntegrity]) {
        exit(0);
    }

    [self.keyField resignFirstResponder];
    [self verifyAndUnlockWithKey:trimmed];
}

- (void)verifyAndUnlockWithKey:(NSString *)serverKey {
    if (!self.verifyAPIURL) {
        [[NSUserDefaults standardUserDefaults] setObject:serverKey forKey:kSavedServerKeyDefaultsKey];
        [[NSUserDefaults standardUserDefaults] synchronize];
        [self.countdownTimer invalidate];
        self.countdownTimer = nil;
        [self dismissAndCompleteWithKey:serverKey payload:nil];
        return;
    }

    self.clockView.superview.hidden = NO;
    self.keyField.hidden = YES;
    self.errorLabel.hidden = YES;
    self.divider.hidden = YES;
    self.actionsStack.hidden = YES;
    self.titleLabel.text = @"Đang xác thực...";

    long long ts = (long long)[[NSDate date] timeIntervalSince1970];
    NSString *nonce = [[NSUUID UUID] UUIDString];
    NSString *udid = self.resolvedUDID ?: @"";
    NSString *ip = self.resolvedIP ?: @"";

    NSString *signBase = [NSString stringWithFormat:@"%@|%@|%@|%lld|%@", serverKey, udid, ip, ts, nonce];
    char sigHex[65] = {0};
    if (self.hmacSecret.length > 0) {
        const char *sec = self.hmacSecret.UTF8String;
        const char *msg = signBase.UTF8String;
        ak_hmac_sha256_hex(sec, strlen(sec), msg, strlen(msg), sigHex);
    }

    NSDictionary *body = @{
        @"key": serverKey,
        @"udid": udid,
        @"ip": ip,
        @"ts": @(ts),
        @"nonce": nonce,
        @"sig": [NSString stringWithUTF8String:sigHex]
    };

    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:self.verifyAPIURL];
    req.HTTPMethod = @"POST";
    [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    req.HTTPBody = [NSJSONSerialization dataWithJSONObject:body options:0 error:nil];

    self.pinningDelegate = [AlertKeyPinningDelegate new];
    self.pinningDelegate.pinnedSHA256List = self.pinnedCertSHA256List;

    NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    cfg.timeoutIntervalForRequest = 8.0;
    NSURLSession *session = [NSURLSession sessionWithConfiguration:cfg delegate:self.pinningDelegate delegateQueue:nil];

    __weak typeof(self) weakSelf = self;
    [[session dataTaskWithRequest:req completionHandler:^(NSData * _Nullable data, NSURLResponse * _Nullable response, NSError * _Nullable error) {
        NSDictionary *json = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
        BOOL ok = [json isKindOfClass:[NSDictionary class]] && [json[@"ok"] boolValue];

        // Verify server response HMAC signature if hmacSecret is set
        if (ok && weakSelf.hmacSecret.length > 0) {
            NSString *respSig = [json[@"sig"] isKindOfClass:[NSString class]] ? json[@"sig"] : @"";
            NSString *respTs = json[@"ts"] ? [NSString stringWithFormat:@"%@", json[@"ts"]] : @"";
            NSString *respBase = [NSString stringWithFormat:@"1|%@|%@|%@", udid, nonce, respTs];
            char expectedHex[65] = {0};
            ak_hmac_sha256_hex(weakSelf.hmacSecret.UTF8String, strlen(weakSelf.hmacSecret.UTF8String),
                               respBase.UTF8String, strlen(respBase.UTF8String), expectedHex);
            if (respSig.length != 64 || !ak_const_time_eq(respSig.UTF8String, expectedHex, 64)) {
                ok = NO;
            }
        }

        NSDictionary *finalPayload = [json[@"payload"] isKindOfClass:[NSDictionary class]] ? json[@"payload"] : nil;
        if (ok && weakSelf.encryptedPayloadBase64.length > 0) {
            NSString *decryptKeyHex = [json[@"decrypt_key"] isKindOfClass:[NSString class]] ? json[@"decrypt_key"] : @"";
            NSData *rawEnc = [[NSData alloc] initWithBase64EncodedString:weakSelf.encryptedPayloadBase64 options:0];
            uint8_t *plain = NULL;
            size_t plainLen = 0;
            if (rawEnc.length > 0 && decryptKeyHex.length == 64 &&
                ak_aes256_decrypt_raw((const uint8_t *)rawEnc.bytes, rawEnc.length, decryptKeyHex.UTF8String, &plain, &plainLen)) {
                NSData *plainData = [NSData dataWithBytes:plain length:plainLen];
                ak_secure_zero(plain, plainLen);
                free(plain);
                NSDictionary *decryptedDict = [NSJSONSerialization JSONObjectWithData:plainData options:0 error:nil];
                if ([decryptedDict isKindOfClass:[NSDictionary class]]) {
                    finalPayload = decryptedDict;
                } else {
                    ok = NO;
                }
            } else {
                ok = NO;
            }
        }

        dispatch_async(dispatch_get_main_queue(), ^{
            if (ok) {
                [[NSUserDefaults standardUserDefaults] setObject:serverKey forKey:kSavedServerKeyDefaultsKey];
                [[NSUserDefaults standardUserDefaults] synchronize];
                [weakSelf.countdownTimer invalidate];
                weakSelf.countdownTimer = nil;
                [weakSelf dismissAndCompleteWithKey:serverKey payload:finalPayload];
            } else {
                [CustomAlertView clearSavedServerKey];
                weakSelf.clockView.superview.hidden = YES;
                weakSelf.divider.hidden = NO;
                weakSelf.actionsStack.hidden = NO;
                [weakSelf showKeyInputStep];
                weakSelf.errorLabel.text = [json[@"message"] isKindOfClass:[NSString class]] ? json[@"message"] : @"Xác thực thất bại";
                weakSelf.errorLabel.hidden = NO;
                if (!weakSelf.countdownTimer) [weakSelf startCountdown];
            }
        });
    }] resume];
}

- (void)dismissAndCompleteWithKey:(NSString *)serverKey payload:(nullable NSDictionary *)payload {
    [UIView animateWithDuration:0.22 animations:^{
        self.view.alpha = 0;
        self.cardView.transform = CGAffineTransformMakeScale(0.95, 0.95);
    } completion:^(BOOL finished) {
        self.overlayWindow.hidden = YES;
        self.overlayWindow = nil;
        if (self.onVerified) {
            self.onVerified(serverKey, self.resolvedUDID ?: @"", self.resolvedIP ?: @"", payload);
        }
    }];
}

- (void)startCountdown {
    [self.countdownTimer invalidate];
    __weak typeof(self) weakSelf = self;
    self.countdownTimer = [NSTimer scheduledTimerWithTimeInterval:1.0 repeats:YES block:^(NSTimer * _Nonnull timer) {
        weakSelf.remainingSeconds -= 1;
        [weakSelf updateCountdownUI];
        if (weakSelf.remainingSeconds <= 0) {
            [timer invalidate];
            weakSelf.countdownTimer = nil;
            exit(0);
        }
    }];
}

- (void)updateCountdownUI {
    self.countdownPill.text = [NSString stringWithFormat:@"%lds", (long)MAX(0, self.remainingSeconds)];
    CGFloat ratio = (self.totalSeconds > 0) ? ((CGFloat)MAX(0, self.remainingSeconds) / (CGFloat)self.totalSeconds) : 0.0;

    [self.progressWidthConstraint setActive:NO];
    self.progressWidthConstraint = [self.progressFill.widthAnchor constraintEqualToAnchor:self.progressTrack.widthAnchor multiplier:MAX(0.0, ratio)];
    [self.progressWidthConstraint setActive:YES];

    [UIView animateWithDuration:0.95 delay:0 options:UIViewAnimationOptionCurveLinear animations:^{
        [self.progressTrack layoutIfNeeded];
    } completion:nil];
}

- (void)clearActions {
    for (UIView *v in [self.actionsStack.arrangedSubviews copy]) {
        [self.actionsStack removeArrangedSubview:v];
        [v removeFromSuperview];
    }
}

- (UIButton *)actionButtonWithTitle:(NSString *)title color:(UIColor *)color bold:(BOOL)bold handler:(void (^)(void))handler {
    UIButton *btn = [UIButton buttonWithType:UIButtonTypeSystem];
    [btn setTitle:title forState:UIControlStateNormal];
    btn.titleLabel.font = [UIFont systemFontOfSize:16 weight:(bold ? UIFontWeightSemibold : UIFontWeightRegular)];
    UIColor *resolvedColor = [color isEqual:[UIColor systemBlueColor]]
        ? [UIColor colorWithRed:0.28 green:0.65 blue:1.0 alpha:1.0]
        : color;
    [btn setTitleColor:resolvedColor forState:UIControlStateNormal];
    __weak typeof(self) weakSelf = self;
    __weak typeof(btn) weakBtn = btn;
    [btn addAction:[UIAction actionWithHandler:^(__kindof UIAction * _Nonnull action) {
        [UIView animateWithDuration:0.1 animations:^{
            weakBtn.transform = CGAffineTransformMakeScale(0.95, 0.95);
            weakBtn.alpha = 0.7;
        }];
    }] forControlEvents:UIControlEventTouchDown];

    [btn addAction:[UIAction actionWithHandler:^(__kindof UIAction * _Nonnull action) {
        [UIView animateWithDuration:0.22 delay:0 usingSpringWithDamping:0.65 initialSpringVelocity:0.8 options:UIViewAnimationOptionAllowUserInteraction animations:^{
            weakBtn.transform = CGAffineTransformIdentity;
            weakBtn.alpha = 1.0;
        } completion:nil];
    }] forControlEvents:(UIControlEventTouchUpOutside | UIControlEventTouchCancel)];

    [btn addAction:[UIAction actionWithHandler:^(__kindof UIAction * _Nonnull action) {
        [UIView animateWithDuration:0.22 delay:0 usingSpringWithDamping:0.65 initialSpringVelocity:0.8 options:UIViewAnimationOptionAllowUserInteraction animations:^{
            weakBtn.transform = CGAffineTransformIdentity;
            weakBtn.alpha = 1.0;
        } completion:nil];
        [weakSelf triggerHaptic];
        if (handler) handler();
    }] forControlEvents:UIControlEventTouchUpInside];
    return btn;
}

@end

@implementation CustomAlertView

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
                            onVerified:(void (^)(NSString *serverKey, NSString *udid, NSString *ipAddress, NSDictionary * _Nullable serverPayload))onVerified {
    dispatch_async(dispatch_get_main_queue(), ^{
        static UIWindow *sOverlayWindow = nil;
        UIWindowScene *activeScene = nil;
        for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
            if ([scene isKindOfClass:[UIWindowScene class]]) {
                UIWindowScene *ws = (UIWindowScene *)scene;
                if (ws.activationState == UISceneActivationStateForegroundActive) {
                    activeScene = ws;
                    break;
                }
                if (!activeScene && ws.activationState == UISceneActivationStateForegroundInactive) {
                    activeScene = ws;
                }
            }
        }
        if (!activeScene) {
            for (UIWindow *w in UIApplication.sharedApplication.windows) {
                if (w.windowScene) {
                    activeScene = w.windowScene;
                    break;
                }
            }
        }

        UIWindow *window = activeScene
            ? [[UIWindow alloc] initWithWindowScene:activeScene]
            : [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];

        window.frame = activeScene ? activeScene.coordinateSpace.bounds : UIScreen.mainScreen.bounds;
        window.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
        window.windowLevel = UIWindowLevelAlert + 100;
        window.backgroundColor = [UIColor clearColor];
        sOverlayWindow = window;

        CustomAlertOverlayController *vc = [CustomAlertOverlayController new];
        sActiveController = vc;
        vc.overlayWindow = window;
        vc.totalSeconds = MAX(1, timeoutSeconds);
        vc.remainingSeconds = vc.totalSeconds;
        vc.alertTitle = alertTitle;
        vc.alertMessage = alertMessage;
        vc.keyTitle = keyTitle;
        vc.keyPlaceholder = keyPlaceholder;
        vc.udidProfileURL = udidProfileURL;
        vc.verifyAPIURL = verifyAPIURL;
        vc.hmacSecret = hmacSecret;
        vc.pinnedCertSHA256List = pinnedCertSHA256List;
        vc.encryptedPayloadBase64 = encryptedPayloadBase64;
        vc.enableAntiTamper = enableAntiTamper;
        vc.autoLoadSavedKey = autoLoadSavedKey;
        vc.onVerified = onVerified;

        window.rootViewController = vc;
        [window makeKeyAndVisible];
    });
}

+ (void)showMandatoryKeyOverlayWithTitle:(NSString *)alertTitle
                                 message:(NSString *)alertMessage
                                keyTitle:(NSString *)keyTitle
                          keyPlaceholder:(nullable NSString *)keyPlaceholder
                          udidProfileURL:(NSURL *)udidProfileURL
                          timeoutSeconds:(NSInteger)timeoutSeconds
                        autoLoadSavedKey:(BOOL)autoLoadSavedKey
                              onVerified:(void (^)(NSString *serverKey, NSString *udid, NSString *ipAddress))onVerified {
    [self showSecuredKeyOverlayWithTitle:alertTitle
                                 message:alertMessage
                                keyTitle:keyTitle
                          keyPlaceholder:keyPlaceholder
                          udidProfileURL:udidProfileURL
                            verifyAPIURL:nil
                              hmacSecret:nil
                    pinnedCertSHA256List:nil
                  encryptedPayloadBase64:nil
                        enableAntiTamper:NO
                          timeoutSeconds:timeoutSeconds
                        autoLoadSavedKey:autoLoadSavedKey
                              onVerified:^(NSString *serverKey, NSString *udid, NSString *ipAddress, NSDictionary * _Nullable serverPayload) {
        if (onVerified) onVerified(serverKey, udid, ipAddress);
    }];
}

+ (BOOL)handleOpenURL:(NSURL *)url {
    if (!url) return NO;
    NSURLComponents *components = [NSURLComponents componentsWithURL:url resolvingAgainstBaseURL:NO];
    NSString *udidValue = nil;
    for (NSURLQueryItem *item in components.queryItems) {
        if ([item.name.lowercaseString isEqualToString:@"udid"] && item.value.length > 0) {
            udidValue = item.value;
            break;
        }
    }
    if (udidValue.length == 0) return NO;

    [CustomAlertOverlayController saveProfileUDID:udidValue];
    dispatch_async(dispatch_get_main_queue(), ^{
        if (sActiveController) {
            sActiveController.resolvedUDID = udidValue;
            [sActiveController startInitialClockAutoLoad];
        }
    });
    return YES;
}

+ (void)clearSavedServerKey {
    [[NSUserDefaults standardUserDefaults] removeObjectForKey:kSavedServerKeyDefaultsKey];
    [[NSUserDefaults standardUserDefaults] synchronize];
}

+ (void)clearSavedUDID {
    [CustomAlertOverlayController clearSavedProfileUDID];
}

@end

#import "CustomAlertView.h"
#import <Security/Security.h>
#import <ifaddrs.h>
#import <arpa/inet.h>
#import <stdlib.h>

static NSString * const kSavedServerKeyDefaultsKey = @"CustomAlertFramework_SavedServerKey";
static NSString * const kKeychainService = @"com.customalert.device";
static NSString * const kKeychainUDIDAccount = @"profile_udid";

@class CustomAlertOverlayController;
static __weak CustomAlertOverlayController *sActiveController = nil;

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
@property (nonatomic, strong) UILabel *clipboardHintLabel;
@property (nonatomic, strong) UITextField *keyField;
@property (nonatomic, strong) UILabel *errorLabel;
@property (nonatomic, strong) UIView *divider;
@property (nonatomic, strong) UIStackView *actionsStack;

@property (nonatomic, copy) NSString *alertTitle;
@property (nonatomic, copy) NSString *alertMessage;
@property (nonatomic, copy) NSString *keyTitle;
@property (nonatomic, copy, nullable) NSString *keyPlaceholder;
@property (nonatomic, strong) NSURL *udidProfileURL;
@property (nonatomic, assign) BOOL autoLoadSavedKey;
@property (nonatomic, copy) void (^onVerified)(NSString *serverKey, NSString *udid, NSString *ipAddress);

@property (nonatomic, copy) NSString *resolvedUDID;
@property (nonatomic, copy) NSString *resolvedIP;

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
    NSURL *url = [NSURL URLWithString:@"https://api.ipify.org?format=json"];
    NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    cfg.timeoutIntervalForRequest = 4.0;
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
    self.view.backgroundColor = [UIColor colorWithWhite:0 alpha:0.5];
    self.view.userInteractionEnabled = YES;

    UIVisualEffectView *blurBg = [[UIVisualEffectView alloc] initWithEffect:[UIBlurEffect effectWithStyle:UIBlurEffectStyleSystemUltraThinMaterialDark]];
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
    UIView *container = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 44, 44)];
    container.translatesAutoresizingMaskIntoConstraints = NO;

    UIBezierPath *circlePath = [UIBezierPath bezierPathWithArcCenter:CGPointMake(22, 22)
                                                             radius:19
                                                         startAngle:-M_PI_2
                                                           endAngle:M_PI * 1.5
                                                          clockwise:YES];

    CAShapeLayer *trackLayer = [CAShapeLayer layer];
    trackLayer.path = circlePath.CGPath;
    trackLayer.strokeColor = [[UIColor systemBlueColor] colorWithAlphaComponent:0.18].CGColor;
    trackLayer.fillColor = UIColor.clearColor.CGColor;
    trackLayer.lineWidth = 3.0;
    [container.layer addSublayer:trackLayer];

    CAShapeLayer *sweepLayer = [CAShapeLayer layer];
    sweepLayer.frame = container.bounds;
    sweepLayer.path = circlePath.CGPath;
    sweepLayer.strokeColor = [UIColor systemBlueColor].CGColor;
    sweepLayer.fillColor = UIColor.clearColor.CGColor;
    sweepLayer.lineWidth = 3.0;
    sweepLayer.lineCap = kCALineCapRound;
    sweepLayer.strokeStart = 0.0;
    sweepLayer.strokeEnd = 0.28;
    [container.layer addSublayer:sweepLayer];

    CABasicAnimation *spin = [CABasicAnimation animationWithKeyPath:@"transform.rotation.z"];
    spin.fromValue = @0;
    spin.toValue = @(M_PI * 2);
    spin.duration = 0.95;
    spin.repeatCount = HUGE_VALF;
    [sweepLayer addAnimation:spin forKey:@"radialSweep"];

    return container;
}

- (void)setupCard {
    self.cardView = [[UIVisualEffectView alloc] initWithEffect:[UIBlurEffect effectWithStyle:UIBlurEffectStyleSystemUltraThinMaterial]];
    self.cardView.translatesAutoresizingMaskIntoConstraints = NO;
    self.cardView.layer.cornerRadius = 22;
    self.cardView.layer.borderWidth = 0.8;
    self.cardView.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.32].CGColor;
    self.cardView.clipsToBounds = YES;
    self.cardView.transform = CGAffineTransformMakeScale(0.92, 0.92);
    self.cardView.alpha = 0;

    self.glossLayer = [CAGradientLayer layer];
    self.glossLayer.colors = @[
        (id)[UIColor colorWithWhite:1.0 alpha:0.24].CGColor,
        (id)[UIColor colorWithWhite:1.0 alpha:0.04].CGColor,
        (id)[UIColor colorWithWhite:1.0 alpha:0.14].CGColor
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
    self.countdownPill.font = [UIFont monospacedDigitSystemFontOfSize:12 weight:UIFontWeightSemibold];
    self.countdownPill.textColor = [UIColor systemRedColor];
    self.countdownPill.backgroundColor = [[UIColor systemRedColor] colorWithAlphaComponent:0.16];
    self.countdownPill.layer.cornerRadius = 11;
    self.countdownPill.clipsToBounds = YES;
    self.countdownPill.textAlignment = NSTextAlignmentCenter;

    self.titleLabel = [UILabel new];
    self.titleLabel.translatesAutoresizingMaskIntoConstraints = NO;
    self.titleLabel.font = [UIFont systemFontOfSize:16 weight:UIFontWeightSemibold];
    self.titleLabel.textAlignment = NSTextAlignmentCenter;
    self.titleLabel.numberOfLines = 0;

    self.messageLabel = [UILabel new];
    self.messageLabel.translatesAutoresizingMaskIntoConstraints = NO;
    self.messageLabel.font = [UIFont systemFontOfSize:12 weight:UIFontWeightRegular];
    self.messageLabel.textColor = [UIColor secondaryLabelColor];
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

    self.clipboardHintLabel = [UILabel new];
    self.clipboardHintLabel.translatesAutoresizingMaskIntoConstraints = NO;
    self.clipboardHintLabel.font = [UIFont systemFontOfSize:12 weight:UIFontWeightMedium];
    self.clipboardHintLabel.textAlignment = NSTextAlignmentCenter;
    self.clipboardHintLabel.hidden = YES;

    self.keyField = [UITextField new];
    self.keyField.translatesAutoresizingMaskIntoConstraints = NO;
    self.keyField.placeholder = self.keyPlaceholder ?: @"Nhập key thủ công...";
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
    self.errorLabel.text = @"Key không được để trống.";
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
        self.clipboardHintLabel,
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

    NSLayoutConstraint *maxWidth = [self.cardView.widthAnchor constraintLessThanOrEqualToConstant:300];
    NSLayoutConstraint *leadingMargin = [self.cardView.leadingAnchor constraintGreaterThanOrEqualToAnchor:self.view.safeAreaLayoutGuide.leadingAnchor constant:20];
    NSLayoutConstraint *trailingMargin = [self.cardView.trailingAnchor constraintLessThanOrEqualToAnchor:self.view.safeAreaLayoutGuide.trailingAnchor constant:-20];
    NSLayoutConstraint *prefWidth = [self.cardView.widthAnchor constraintEqualToConstant:288];
    prefWidth.priority = UILayoutPriorityDefaultHigh;

    [NSLayoutConstraint activateConstraints:@[
        [self.cardView.centerXAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.centerXAnchor],
        self.cardCenterYConstraint,
        maxWidth,
        leadingMargin,
        trailingMargin,
        prefWidth,

        [self.clockView.widthAnchor constraintEqualToConstant:44],
        [self.clockView.heightAnchor constraintEqualToConstant:44],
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

        [self.countdownPill.heightAnchor constraintEqualToConstant:22],
        [self.keyField.heightAnchor constraintEqualToConstant:38],

        [contentStack.topAnchor constraintEqualToAnchor:self.progressTrack.bottomAnchor constant:16],
        [contentStack.leadingAnchor constraintEqualToAnchor:self.cardView.contentView.leadingAnchor constant:16],
        [contentStack.trailingAnchor constraintEqualToAnchor:self.cardView.contentView.trailingAnchor constant:-16],

        [self.divider.topAnchor constraintEqualToAnchor:contentStack.bottomAnchor constant:14],
        [self.divider.leadingAnchor constraintEqualToAnchor:self.cardView.contentView.leadingAnchor],
        [self.divider.trailingAnchor constraintEqualToAnchor:self.cardView.contentView.trailingAnchor],
        [self.divider.heightAnchor constraintEqualToConstant:0.5],

        [self.actionsStack.topAnchor constraintEqualToAnchor:self.divider.bottomAnchor],
        [self.actionsStack.leadingAnchor constraintEqualToAnchor:self.cardView.contentView.leadingAnchor],
        [self.actionsStack.trailingAnchor constraintEqualToAnchor:self.cardView.contentView.trailingAnchor],
        [self.actionsStack.heightAnchor constraintEqualToConstant:42],
        [self.actionsStack.bottomAnchor constraintEqualToAnchor:self.cardView.contentView.bottomAnchor]
    ]];

    [self updateCountdownUI];
}

- (UIView *)makeInfoRowWithTitle:(NSString *)title valueLabelOut:(UILabel * __strong *)outLabel valueColor:(UIColor *)color {
    UIView *row = [UIView new];
    row.translatesAutoresizingMaskIntoConstraints = NO;
    row.backgroundColor = [UIColor colorWithWhite:0 alpha:0.18];
    row.layer.cornerRadius = 10;
    row.layer.borderWidth = 0.6;
    row.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.16].CGColor;

    UILabel *keyLbl = [UILabel new];
    keyLbl.translatesAutoresizingMaskIntoConstraints = NO;
    keyLbl.text = title;
    keyLbl.font = [UIFont systemFontOfSize:12 weight:UIFontWeightMedium];
    keyLbl.textColor = [UIColor secondaryLabelColor];

    UILabel *valLbl = [UILabel new];
    valLbl.translatesAutoresizingMaskIntoConstraints = NO;
    valLbl.font = [UIFont monospacedSystemFontOfSize:12 weight:UIFontWeightMedium];
    valLbl.textColor = color;
    valLbl.textAlignment = NSTextAlignmentRight;
    valLbl.lineBreakMode = NSLineBreakByTruncatingMiddle;
    *outLabel = valLbl;

    [row addSubview:keyLbl];
    [row addSubview:valLbl];
    [NSLayoutConstraint activateConstraints:@[
        [row.heightAnchor constraintEqualToConstant:32],
        [keyLbl.leadingAnchor constraintEqualToAnchor:row.leadingAnchor constant:10],
        [keyLbl.centerYAnchor constraintEqualToAnchor:row.centerYAnchor],
        [valLbl.leadingAnchor constraintGreaterThanOrEqualToAnchor:keyLbl.trailingAnchor constant:8],
        [valLbl.trailingAnchor constraintEqualToAnchor:row.trailingAnchor constant:-10],
        [valLbl.centerYAnchor constraintEqualToAnchor:row.centerYAnchor]
    ]];
    return row;
}

#pragma mark - Steps

- (void)startInitialClockAutoLoad {
    [self.countdownTimer invalidate];
    self.countdownTimer = nil;

    self.clockView.superview.hidden = NO;
    self.countdownPill.hidden = YES;
    self.progressTrack.hidden = YES;
    self.deviceInfoBox.hidden = YES;
    self.keyField.hidden = YES;
    self.clipboardHintLabel.hidden = YES;
    self.errorLabel.hidden = YES;
    self.divider.hidden = YES;
    self.actionsStack.hidden = YES;

    NSString *savedUDID = [CustomAlertOverlayController fetchSavedProfileUDID];
    self.resolvedUDID = savedUDID ?: @"";

    self.titleLabel.text = @"Đang Auto Load...";
    self.messageLabel.hidden = NO;
    self.messageLabel.text = (self.resolvedUDID.length > 0) ? @"Đang tự điền UDID..." : @"Đang lấy IP thiết bị";

    [UIView animateWithDuration:0.3 delay:0 usingSpringWithDamping:0.82 initialSpringVelocity:0.5 options:0 animations:^{
        self.cardView.alpha = 1;
        self.cardView.transform = CGAffineTransformIdentity;
    } completion:nil];

    [self fetchPublicIPWithCompletion:^(NSString * _Nullable ip) {
        self.resolvedIP = ip ?: @"";
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            if (self.resolvedIP.length == 0) {
                exit(0);
            }
            NSString *savedKey = [[NSUserDefaults standardUserDefaults] stringForKey:kSavedServerKeyDefaultsKey];
            if (self.autoLoadSavedKey && savedKey.length > 0 && self.resolvedUDID.length > 0) {
                [self dismissAndCompleteWithKey:savedKey];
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
    self.clipboardHintLabel.hidden = YES;
    self.errorLabel.hidden = YES;
    self.divider.hidden = NO;
    self.actionsStack.hidden = NO;

    self.titleLabel.text = @"Xác thực thiết bị";
    self.messageLabel.hidden = NO;
    self.messageLabel.text = @"Bắt buộc lấy IP & UDID chống gian lận";
    self.ipValueLabel.text = self.resolvedIP;

    BOOL hasUDID = (self.resolvedUDID.length > 0);
    self.udidValueLabel.text = hasUDID ? self.resolvedUDID : @"Chưa có";
    self.udidValueLabel.textColor = hasUDID ? [UIColor labelColor] : [UIColor systemOrangeColor];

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
}

- (void)showAlertStep {
    self.clockView.superview.hidden = YES;
    self.countdownPill.hidden = NO;
    self.progressTrack.hidden = NO;
    self.deviceInfoBox.hidden = YES;
    self.divider.hidden = NO;
    self.actionsStack.hidden = NO;

    self.titleLabel.text = self.alertTitle;
    self.messageLabel.hidden = NO;
    self.messageLabel.text = self.alertMessage;
    self.clipboardHintLabel.hidden = YES;
    self.keyField.hidden = YES;
    self.errorLabel.hidden = YES;
    [self.keyField resignFirstResponder];

    [self clearActions];
    __weak typeof(self) weakSelf = self;
    UIButton *enterBtn = [self actionButtonWithTitle:@"Nhập Key" color:[UIColor systemBlueColor] bold:YES handler:^{
        [weakSelf showKeyInputStep];
    }];
    [self.actionsStack addArrangedSubview:enterBtn];
}

- (void)showKeyInputStep {
    self.clockView.superview.hidden = YES;
    self.deviceInfoBox.hidden = YES;
    self.titleLabel.text = self.keyTitle;
    self.messageLabel.hidden = YES;
    self.keyField.hidden = NO;
    self.errorLabel.hidden = YES;
    self.clipboardHintLabel.hidden = NO;

    NSString *clip = [[UIPasteboard generalPasteboard].string stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (clip.length > 0) {
        self.keyField.text = clip;
        self.clipboardHintLabel.text = @"Đã tự dán từ Clipboard";
        self.clipboardHintLabel.textColor = [UIColor systemGreenColor];
    } else {
        self.keyField.text = @"";
        self.clipboardHintLabel.text = @"Clipboard trống — nhập tay";
        self.clipboardHintLabel.textColor = [UIColor secondaryLabelColor];
    }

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

    [self.keyField becomeFirstResponder];
}

- (void)handleSaveKey {
    NSString *trimmed = [self.keyField.text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (trimmed.length == 0) {
        self.errorLabel.hidden = NO;
        self.keyField.layer.borderColor = [UIColor systemRedColor].CGColor;
        return;
    }

    [[NSUserDefaults standardUserDefaults] setObject:trimmed forKey:kSavedServerKeyDefaultsKey];
    [[NSUserDefaults standardUserDefaults] synchronize];

    [self.countdownTimer invalidate];
    self.countdownTimer = nil;
    [self.keyField resignFirstResponder];

    [self dismissAndCompleteWithKey:trimmed];
}

- (void)dismissAndCompleteWithKey:(NSString *)serverKey {
    [UIView animateWithDuration:0.22 animations:^{
        self.view.alpha = 0;
        self.cardView.transform = CGAffineTransformMakeScale(0.95, 0.95);
    } completion:^(BOOL finished) {
        self.overlayWindow.hidden = YES;
        self.overlayWindow = nil;
        if (self.onVerified) {
            self.onVerified(serverKey, self.resolvedUDID ?: @"", self.resolvedIP ?: @"");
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
    btn.titleLabel.font = [UIFont systemFontOfSize:15 weight:(bold ? UIFontWeightSemibold : UIFontWeightRegular)];
    [btn setTitleColor:color forState:UIControlStateNormal];
    __weak typeof(self) weakSelf = self;
    [btn addAction:[UIAction actionWithHandler:^(__kindof UIAction * _Nonnull action) {
        [weakSelf triggerHaptic];
        if (handler) handler();
    }] forControlEvents:UIControlEventTouchUpInside];
    return btn;
}

@end

@implementation CustomAlertView

+ (void)showMandatoryKeyOverlayWithTitle:(NSString *)alertTitle
                                 message:(NSString *)alertMessage
                                keyTitle:(NSString *)keyTitle
                          keyPlaceholder:(nullable NSString *)keyPlaceholder
                          udidProfileURL:(NSURL *)udidProfileURL
                          timeoutSeconds:(NSInteger)timeoutSeconds
                        autoLoadSavedKey:(BOOL)autoLoadSavedKey
                              onVerified:(void (^)(NSString *serverKey, NSString *udid, NSString *ipAddress))onVerified {
    dispatch_async(dispatch_get_main_queue(), ^{
        UIWindowScene *activeScene = nil;
        for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
            if (scene.activationState == UISceneActivationStateForegroundActive && [scene isKindOfClass:[UIWindowScene class]]) {
                activeScene = (UIWindowScene *)scene;
                break;
            }
        }

        UIWindow *window = activeScene
            ? [[UIWindow alloc] initWithWindowScene:activeScene]
            : [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];

        window.windowLevel = UIWindowLevelAlert + 100;
        window.backgroundColor = [UIColor clearColor];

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
        vc.autoLoadSavedKey = autoLoadSavedKey;
        vc.onVerified = onVerified;

        window.rootViewController = vc;
        [window makeKeyAndVisible];
    });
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

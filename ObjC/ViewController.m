#import "ViewController.h"
#import "JobRunner.h"
#import "ELBridge.h"
#import "TraceLog.h"
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>

static UIColor *TintColor(void) {
    return [UIColor colorWithRed:0.05 green:0.47 blue:0.49 alpha:1.0];
}

@interface ViewController () <UIDocumentPickerDelegate>
@property (nonatomic, strong) UIScrollView *scrollView;
@property (nonatomic, strong) UIStackView *stack;

@property (nonatomic, strong) UILabel *systemTitleLabel;
@property (nonatomic, strong) UILabel *systemDetailLabel;
@property (nonatomic, strong) UILabel *deviceStatusLabel;
@property (nonatomic, strong) UIButton *recheckButton;

@property (nonatomic, strong) UIButton *pickButton;
@property (nonatomic, strong) UILabel *inputNameLabel;

@property (nonatomic, strong) UIView *progressCard;
@property (nonatomic, strong) UILabel *stepLabel;
@property (nonatomic, strong) UIProgressView *progressView;

@property (nonatomic, strong) UIView *resultCard;
@property (nonatomic, strong) UILabel *summaryLabel;
@property (nonatomic, strong) UILabel *logPreviewLabel;

@property (nonatomic, strong) UIView *bottomBar;
@property (nonatomic, strong) UIButton *exportButton;
@property (nonatomic, strong) UIButton *cleanButton;

@property (nonatomic, copy) NSString *inputPath;
@property (nonatomic, copy) NSString *resultIPA;
@property (nonatomic, copy) NSString *resultReport;
@property (nonatomic, assign) BOOL targetAvailable;
@property (nonatomic, assign) BOOL busy;
@end

@implementation ViewController

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.systemGroupedBackgroundColor;
    self.title = @"Encore IPA";

    UINavigationBarAppearance *appearance = [UINavigationBarAppearance new];
    [appearance configureWithDefaultBackground];
    self.navigationController.navigationBar.standardAppearance = appearance;
    self.navigationController.navigationBar.scrollEdgeAppearance = appearance;

    // Bottom fixed bar
    self.bottomBar = [UIView new];
    self.bottomBar.backgroundColor = UIColor.secondarySystemGroupedBackgroundColor;
    self.bottomBar.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:self.bottomBar];

    self.exportButton = [self actionButton:@"处理并导出" prominent:YES icon:@"arrow.down.doc.fill"];
    self.exportButton.translatesAutoresizingMaskIntoConstraints = NO;
    [self.exportButton addTarget:self action:@selector(startExport) forControlEvents:UIControlEventTouchUpInside];
    [self.bottomBar addSubview:self.exportButton];

    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [self.bottomBar.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [self.bottomBar.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [self.bottomBar.bottomAnchor constraintEqualToAnchor:safe.bottomAnchor],
        [self.exportButton.topAnchor constraintEqualToAnchor:self.bottomBar.topAnchor constant:10],
        [self.exportButton.leadingAnchor constraintEqualToAnchor:self.bottomBar.leadingAnchor constant:16],
        [self.exportButton.trailingAnchor constraintEqualToAnchor:self.bottomBar.trailingAnchor constant:-16],
        [self.exportButton.heightAnchor constraintGreaterThanOrEqualToConstant:48],
        [self.exportButton.bottomAnchor constraintEqualToAnchor:self.bottomBar.bottomAnchor constant:-10],
    ]];

    // Scroll content above the bar
    self.scrollView = [[UIScrollView alloc] init];
    self.scrollView.translatesAutoresizingMaskIntoConstraints = NO;
    self.scrollView.alwaysBounceVertical = YES;
    self.scrollView.keyboardDismissMode = UIScrollViewKeyboardDismissModeOnDrag;
    [self.view addSubview:self.scrollView];

    self.stack = [UIStackView new];
    self.stack.axis = UILayoutConstraintAxisVertical;
    self.stack.spacing = 14;
    self.stack.alignment = UIStackViewAlignmentFill;
    self.stack.translatesAutoresizingMaskIntoConstraints = NO;
    [self.scrollView addSubview:self.stack];

    [NSLayoutConstraint activateConstraints:@[
        [self.scrollView.topAnchor constraintEqualToAnchor:safe.topAnchor],
        [self.scrollView.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [self.scrollView.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [self.scrollView.bottomAnchor constraintEqualToAnchor:self.bottomBar.topAnchor],

        [self.stack.topAnchor constraintEqualToAnchor:self.scrollView.contentLayoutGuide.topAnchor constant:14],
        [self.stack.leadingAnchor constraintEqualToAnchor:self.scrollView.frameLayoutGuide.leadingAnchor constant:16],
        [self.stack.trailingAnchor constraintEqualToAnchor:self.scrollView.frameLayoutGuide.trailingAnchor constant:-16],
        [self.stack.bottomAnchor constraintEqualToAnchor:self.scrollView.contentLayoutGuide.bottomAnchor constant:-16],
    ]];

    [self buildSystemCard];
    [self buildInputCard];
    [self buildProgressCard];
    [self buildResultCard];
    [self buildLogCard];

    self.cleanButton = [UIButton buttonWithType:UIButtonTypeSystem];
    [self.cleanButton setTitle:@"清理处理缓存" forState:UIControlStateNormal];
    self.cleanButton.tintColor = UIColor.systemRedColor;
    self.cleanButton.titleLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleFootnote];
    [self.cleanButton addTarget:self action:@selector(confirmClean) forControlEvents:UIControlEventTouchUpInside];
    UIView *wrap = [UIView new];
    self.cleanButton.translatesAutoresizingMaskIntoConstraints = NO;
    [wrap addSubview:self.cleanButton];
    [NSLayoutConstraint activateConstraints:@[
        [self.cleanButton.topAnchor constraintEqualToAnchor:wrap.topAnchor],
        [self.cleanButton.centerXAnchor constraintEqualToAnchor:wrap.centerXAnchor],
        [self.cleanButton.bottomAnchor constraintEqualToAnchor:wrap.bottomAnchor],
    ]];
    [self.stack addArrangedSubview:wrap];

    UILabel *note = [self labelWithText:@"巨魔 iOS 15 适配版 · 内置 0.6.12 · 每次转换自动更新官方最新组件"
                                  style:UIFontTextStyleCaption2 color:UIColor.tertiaryLabelColor];
    note.textAlignment = NSTextAlignmentCenter;
    [self.stack addArrangedSubview:note];

    [self refresh];
    [self refreshLogPreview];
    TraceLog(@"[UI] 首页 viewDidLoad 完成，targetAvailable=%d", self.targetAvailable);

    __weak typeof(self) weakSelf = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.4 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [weakSelf checkLastCrashAlert];
    });
}

- (UIView *)makeCardWithTitle:(NSString *)title {
    UIView *card = [UIView new];
    card.backgroundColor = UIColor.secondarySystemGroupedBackgroundColor;
    card.layer.cornerRadius = 14;
    card.layer.cornerCurve = kCACornerCurveContinuous;
    card.clipsToBounds = YES;

    UIStackView *body = [UIStackView new];
    body.axis = UILayoutConstraintAxisVertical;
    body.spacing = 10;
    body.translatesAutoresizingMaskIntoConstraints = NO;
    [card addSubview:body];

    if (title.length) {
        UILabel *header = [self labelWithText:title style:UIFontTextStyleSubheadline color:UIColor.secondaryLabelColor];
        [body addArrangedSubview:header];
    }
    [NSLayoutConstraint activateConstraints:@[
        [body.topAnchor constraintEqualToAnchor:card.topAnchor constant:14],
        [body.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
        [body.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
        [body.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-14],
    ]];
    [self.stack addArrangedSubview:card];
    return card;
}

- (UIStackView *)bodyOf:(UIView *)card {
    for (UIView *sub in card.subviews) if ([sub isKindOfClass:UIStackView.class]) return (UIStackView *)sub;
    return nil;
}

- (UILabel *)labelWithText:(NSString *)text style:(UIFontTextStyle)style color:(UIColor *)color {
    UILabel *l = [UILabel new];
    l.text = text;
    l.font = [UIFont preferredFontForTextStyle:style];
    l.textColor = color ?: UIColor.labelColor;
    l.numberOfLines = 0;
    return l;
}

- (UIButton *)actionButton:(NSString *)title prominent:(BOOL)prominent icon:(NSString *)iconName {
    UIButton *btn = [UIButton buttonWithType:UIButtonTypeSystem];
    UIButtonConfiguration *cfg = prominent ? [UIButtonConfiguration filledButtonConfiguration] : [UIButtonConfiguration tintedButtonConfiguration];
    cfg.title = title;
    if (iconName) {
        cfg.image = [UIImage systemImageNamed:iconName];
        cfg.imagePadding = 6;
        cfg.imagePlacement = NSDirectionalRectEdgeLeading;
    }
    cfg.cornerStyle = UIButtonConfigurationCornerStyleMedium;
    cfg.contentInsets = NSDirectionalEdgeInsetsMake(11, 14, 11, 14);
    cfg.baseBackgroundColor = TintColor();
    cfg.baseForegroundColor = prominent ? UIColor.whiteColor : TintColor();
    cfg.attributedTitle = [[NSAttributedString alloc] initWithString:title attributes:@{
        NSFontAttributeName: prominent ? [UIFont boldSystemFontOfSize:17] : [UIFont systemFontOfSize:15 weight:UIFontWeightMedium]
    }];
    btn.configuration = cfg;
    return btn;
}

- (void)buildSystemCard {
    UIView *card = [self makeCardWithTitle:@"本机系统"];
    UIStackView *body = [self bodyOf:card];

    self.systemTitleLabel = [self labelWithText:@"正在识别系统" style:UIFontTextStyleTitle2 color:UIColor.labelColor];
    self.systemTitleLabel.font = [UIFont boldSystemFontOfSize:23];
    [body addArrangedSubview:self.systemTitleLabel];

    self.systemDetailLabel = [self labelWithText:@"" style:UIFontTextStyleSubheadline color:UIColor.secondaryLabelColor];
    [body addArrangedSubview:self.systemDetailLabel];

    self.deviceStatusLabel = [self labelWithText:@"尚未检测" style:UIFontTextStyleFootnote color:TintColor()];
    [body addArrangedSubview:self.deviceStatusLabel];

    self.recheckButton = [self actionButton:@"重新检测本机系统" prominent:NO icon:@"arrow.clockwise"];
    [self.recheckButton addTarget:self action:@selector(refresh) forControlEvents:UIControlEventTouchUpInside];
    [body addArrangedSubview:self.recheckButton];

    UILabel *foot = [self labelWithText:@"每次转换自动查询官方源最新组件包并校验更新；慢网/离线或更新失败时自动跳过并使用本机最新组件（内置 0.6.12，15 秒无进度自动跳过）。"
                                  style:UIFontTextStyleCaption1 color:UIColor.secondaryLabelColor];
    [body addArrangedSubview:foot];
}

- (void)buildInputCard {
    UIView *card = [self makeCardWithTitle:@"输入文件"];
    UIStackView *body = [self bodyOf:card];

    self.pickButton = [self actionButton:@"从文件选择 IPA" prominent:NO icon:@"doc.badge.plus"];
    [self.pickButton addTarget:self action:@selector(pickIPA) forControlEvents:UIControlEventTouchUpInside];
    [body addArrangedSubview:self.pickButton];

    self.inputNameLabel = [self labelWithText:@"未选择文件" style:UIFontTextStyleFootnote color:UIColor.secondaryLabelColor];
    [body addArrangedSubview:self.inputNameLabel];

    UILabel *foot = [self labelWithText:@"仅处理未加密（已砸壳）的原始 IPA。全程本地处理，原文件保留，不自动安装或运行目标应用。导出后用 TrollStore 打开安装即可（TrollStore 会自动签名）。" style:UIFontTextStyleCaption1 color:UIColor.secondaryLabelColor];
    [body addArrangedSubview:foot];
}

- (void)buildProgressCard {
    self.progressCard = [self makeCardWithTitle:@"处理中"];
    UIStackView *body = [self bodyOf:self.progressCard];
    self.stepLabel = [self labelWithText:@"准备处理" style:UIFontTextStyleSubheadline color:UIColor.labelColor];
    [body addArrangedSubview:self.stepLabel];
    self.progressView = [[UIProgressView alloc] initWithProgressViewStyle:UIProgressViewStyleDefault];
    self.progressView.tintColor = TintColor();
    self.progressView.progress = 0;
    [body addArrangedSubview:self.progressView];
    UILabel *hint = [self labelWithText:@"请保持应用在前台并确保存储空间充足；处理大型游戏可能需要数分钟，请勿切后台。"
                                style:UIFontTextStyleCaption1 color:UIColor.systemOrangeColor];
    [body addArrangedSubview:hint];
    self.progressCard.hidden = YES;
}

- (void)buildResultCard {
    self.resultCard = [self makeCardWithTitle:@"导出结果"];
    UIStackView *body = [self bodyOf:self.resultCard];

    UILabel *ok = [self labelWithText:@"✓ 已打包，可用 TrollStore 直接安装" style:UIFontTextStyleHeadline color:TintColor()];
    [body addArrangedSubview:ok];
    self.summaryLabel = [self labelWithText:@"" style:UIFontTextStyleFootnote color:UIColor.secondaryLabelColor];
    [body addArrangedSubview:self.summaryLabel];

    UIButton *save = [self actionButton:@"将 IPA 和报告存入文件" prominent:NO icon:@"folder.badge.plus"];
    [save addTarget:self action:@selector(exportFilesToPicker) forControlEvents:UIControlEventTouchUpInside];
    [body addArrangedSubview:save];

    UIButton *shareIPA = [self actionButton:@"分享 IPA（隔空投送 / 用其他应用打开）" prominent:NO icon:@"square.and.arrow.up"];
    [shareIPA addTarget:self action:@selector(shareIPAAction) forControlEvents:UIControlEventTouchUpInside];
    [body addArrangedSubview:shareIPA];

    UIButton *shareReport = [self actionButton:@"分享 JSON 检查报告" prominent:NO icon:@"doc.text"];
    [shareReport addTarget:self action:@selector(shareReportAction) forControlEvents:UIControlEventTouchUpInside];
    [body addArrangedSubview:shareReport];

    UILabel *foot = [self labelWithText:@"结果保存在应用缓存中，请及时另存。打包成功只代表处理与打包校验通过，具体能否运行请看报告里的强未解析项与真机测试。" style:UIFontTextStyleCaption1 color:UIColor.secondaryLabelColor];
    [body addArrangedSubview:foot];
    self.resultCard.hidden = YES;
}

- (void)refresh {
    if (self.busy) return;
    NSDictionary *probe = [JobRunner inspectDevice];
    NSString *version = probe[@"target"];
    NSString *machine = probe[@"machine"] ?: @"未知机型";
    NSString *build = probe[@"build"] ?: @"未知 Build";
    self.systemTitleLabel.text = version ? [@"iOS " stringByAppendingString:version] : @"无法识别系统";

    uint32_t packed = [ELBridge versionNumber:version ?: @""];
    NSString *key = packed ? [JobRunner supportedComponentKeyForVersion:packed] : nil;
    self.systemDetailLabel.text = key ? [NSString stringWithFormat:@"%@ · %@ · 组件 %@", machine, build, key]
                                     : [NSString stringWithFormat:@"%@ · %@", machine, build];

    NSString *jsonPath = [[NSBundle mainBundle] pathForResource:@"Components" ofType:@"json"];
    NSDictionary *manifest = jsonPath ? [NSJSONSerialization JSONObjectWithData:[NSData dataWithContentsOfFile:jsonPath] options:0 error:nil] : nil;
    NSArray<NSString *> *keys = manifest[@"component_keys"];

    if ([probe[@"available"] boolValue] && key && [keys containsObject:key]) {
        self.targetAvailable = YES;
        self.deviceStatusLabel.text = [NSString stringWithFormat:@"✓ 本机可用 · %@ 个镜像 · %@ 项自检通过", probe[@"images"] ?: @0, probe[@"checks"] ?: @0];
        self.deviceStatusLabel.textColor = TintColor();
    } else {
        self.targetAvailable = NO;
        self.deviceStatusLabel.text = probe[@"reason"] ?: (key ? @"本机组件未内置" : @"不支持此 iOS 版本的独立导出（支持 15.x、16.x、17.0～17.3.x）");
        self.deviceStatusLabel.textColor = UIColor.systemRedColor;
    }
    [self updateButtons];
}

- (void)updateButtons {
    self.exportButton.enabled = (self.targetAvailable && self.inputPath != nil && !self.busy);
    self.pickButton.enabled = !self.busy;
    self.recheckButton.enabled = !self.busy;
    self.cleanButton.enabled = !self.busy;
}

- (void)setBusyState:(BOOL)busy {
    self.busy = busy;
    self.progressCard.hidden = !busy;
    if (busy) self.resultCard.hidden = YES;
    UIButtonConfiguration *cfg = [self.exportButton.configuration copy];
    cfg.attributedTitle = [[NSAttributedString alloc] initWithString:(busy ? @"正在处理，请稍候…" : @"处理并导出") attributes:@{NSFontAttributeName:[UIFont boldSystemFontOfSize:17]}];
    self.exportButton.configuration = cfg;
    [self updateButtons];
    if (busy) {
        [UIView animateWithDuration:0.2 animations:^{
            [self.view layoutIfNeeded];
        }];
        CGRect rect = [self.progressCard.superview convertRect:self.progressCard.frame toView:self.scrollView];
        [self.scrollView scrollRectToVisible:rect animated:YES];
    }
}

- (void)pickIPA {
    if (self.busy) return;
    UIDocumentPickerViewController *picker = [[UIDocumentPickerViewController alloc] initForOpeningContentTypes:@[UTTypeData] asCopy:YES];
    picker.delegate = self;
    picker.allowsMultipleSelection = NO;
    [self presentViewController:picker animated:YES completion:nil];
}

- (void)documentPicker:(UIDocumentPickerViewController *)controller didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls {
    NSURL *url = urls.firstObject;
    if (!url) return;
    if (![url.pathExtension.lowercaseString isEqualToString:@"ipa"]) {
        [self showErrorTitle:@"请选择 .ipa 文件" message:nil];
        return;
    }
    BOOL scoped = [url startAccessingSecurityScopedResource];
    @try {
        NSFileManager *fm = NSFileManager.defaultManager;
        NSString *dir = [[NSSearchPathForDirectoriesInDomains(NSCachesDirectory, NSUserDomainMask, YES) firstObject] stringByAppendingPathComponent:@"PickedInput"];
        [fm createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
        NSString *dest = [dir stringByAppendingPathComponent:@"picked_input.ipa"];
        [fm removeItemAtPath:dest error:nil];
        NSError *err = nil;
        if (![fm copyItemAtURL:url toURL:[NSURL fileURLWithPath:dest] error:&err]) {
            [self showErrorTitle:@"无法读取所选 IPA" message:@"请确认文件已下载到本机（iCloud 文件需先点一下下载），或试试换个位置存放。"];
            return;
        }
        unsigned long long size = [fm attributesOfItemAtPath:dest error:nil].fileSize;
        self.inputPath = dest;
        self.resultIPA = nil;
        self.resultReport = nil;
        self.resultCard.hidden = YES;
        self.inputNameLabel.text = [NSString stringWithFormat:@"已选择：%@（%.1f MB）", url.lastPathComponent, size / 1048576.0];
        [self updateButtons];
    } @finally {
        if (scoped) [url stopAccessingSecurityScopedResource];
    }
}

- (void)startExport {
    if (self.busy || !self.targetAvailable || !self.inputPath) {
        TraceLog(@"[UI] 导出被忽略 busy=%d avail=%d input=%@", self.busy, self.targetAvailable, self.inputPath);
        return;
    }
    TraceLog(@"[UI] 点击“处理并导出”，input=%@", self.inputPath);
    NSString *input = [self.inputPath copy];
    UIApplication.sharedApplication.idleTimerDisabled = YES;
    [self setBusyState:YES];
    self.progressView.progress = 0;
    self.stepLabel.text = @"准备处理";

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        TraceLog(@"[BG] 进入后台导出队列");
        NSDictionary *raw = nil;
        @try {
            raw = [JobRunner runWithInput:input progress:^(NSString *step, double fraction) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    if (!self.busy) return;
                    self.stepLabel.text = step ?: @"处理中";
                    [self.progressView setProgress:(float)fraction animated:YES];
                });
            }];
        } @catch (NSException *e) {
            TraceLog(@"[BG] 外层捕获未处理异常: %@ - %@", e.name, e.reason);
            raw = @{@"errorMessage":[NSString stringWithFormat:@"未处理异常: %@", e.reason ?: e.name]};
        }
        NSDictionary *result = (raw[@"ipa"] != nil) ? raw : nil;
        NSString *errorText = result ? nil : (raw[@"errorMessage"] ?: @"未生成可用结果");
        TraceLog(@"[BG] 后台任务返回 result=%@", result ? @"success" : errorText);

        dispatch_async(dispatch_get_main_queue(), ^{
            UIApplication.sharedApplication.idleTimerDisabled = NO;
            [self setBusyState:NO];
            [self refreshLogPreview];
            if (result) {
                self.resultIPA = result[@"ipa"];
                self.resultReport = result[@"report"];
                self.summaryLabel.text = [NSString stringWithFormat:@"%@\n文件：%@", result[@"summary"] ?: @"已生成 IPA 和检查报告", self.resultIPA.lastPathComponent];
                self.resultCard.hidden = NO;
                [self.view layoutIfNeeded];
                CGRect rect = [self.resultCard.superview convertRect:self.resultCard.frame toView:self.scrollView];
                [self.scrollView scrollRectToVisible:rect animated:YES];
            } else {
                [self showErrorWithCopyLog:@"处理未完成" message:errorText];
            }
        });
    });
}

- (void)exportFilesToPicker {
    NSMutableArray<NSURL *> *urls = [NSMutableArray array];
    if (self.resultIPA) [urls addObject:[NSURL fileURLWithPath:self.resultIPA]];
    if (self.resultReport) [urls addObject:[NSURL fileURLWithPath:self.resultReport]];
    if (!urls.count) return;
    UIDocumentPickerViewController *picker = [[UIDocumentPickerViewController alloc] initForExportingURLs:urls asCopy:YES];
    [self presentViewController:picker animated:YES completion:nil];
}

- (void)shareIPAAction {
    if (!self.resultIPA) return;
    [self presentShare:@[ [NSURL fileURLWithPath:self.resultIPA] ] fromButton:self.view];
}

- (void)shareReportAction {
    if (!self.resultReport) return;
    [self presentShare:@[ [NSURL fileURLWithPath:self.resultReport] ] fromButton:self.view];
}

- (void)presentShare:(NSArray *)items fromButton:(UIView *)source {
    UIActivityViewController *vc = [[UIActivityViewController alloc] initWithActivityItems:items applicationActivities:nil];
    vc.popoverPresentationController.sourceView = source;
    vc.popoverPresentationController.sourceRect = CGRectMake(source.bounds.size.width / 2, source.bounds.size.height - 100, 1, 1);
    [self presentViewController:vc animated:YES completion:nil];
}

- (void)confirmClean {
    if (self.busy) return;
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"清理处理缓存？"
                                                                   message:@"将删除未另存的导出结果和临时文件。你在「文件」里另存的副本不受影响。"
                                                            preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"取消" style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:@"清理" style:UIAlertActionStyleDestructive handler:^(UIAlertAction *action) {
        BOOL ok = [JobRunner cleanCache];
        self.inputPath = nil;
        self.resultIPA = nil;
        self.resultReport = nil;
        self.inputNameLabel.text = @"未选择文件";
        self.resultCard.hidden = YES;
        [self updateButtons];
        [self showErrorTitle:(ok ? @"已清理" : @"部分缓存未能删除") message:@"原始 IPA 和已另存到「文件」的副本不受影响。"];
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)showErrorTitle:(NSString *)title message:(NSString *)message {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:title message:message preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"知道了" style:UIAlertActionStyleDefault handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)buildLogCard {
    UIView *card = [self makeCardWithTitle:@"调试日志（闪退排查用）"];
    UIStackView *body = [self bodyOf:card];

    UILabel *tip = [self labelWithText:@"日志实时保存在“文件”App → 我的 iPhone → Encore IPA → encore_debug.log。闪退后重开 App 会自动提示上次崩在哪一步，也可以直接点下面按钮复制日志发给我。" style:UIFontTextStyleCaption1 color:UIColor.secondaryLabelColor];
    [body addArrangedSubview:tip];

    self.logPreviewLabel = [self labelWithText:@"" style:UIFontTextStyleCaption2 color:UIColor.secondaryLabelColor];
    self.logPreviewLabel.font = [UIFont fontWithName:@"Menlo" size:10] ?: [UIFont systemFontOfSize:10];
    [body addArrangedSubview:self.logPreviewLabel];

    UIButton *copy = [self actionButton:@"复制完整调试日志" prominent:NO icon:@"doc.on.doc"];
    [copy addTarget:self action:@selector(copyLogToClipboard) forControlEvents:UIControlEventTouchUpInside];
    [body addArrangedSubview:copy];

    UIButton *share = [self actionButton:@"分享日志文件" prominent:NO icon:@"square.and.arrow.up"];
    [share addTarget:self action:@selector(shareLogFile) forControlEvents:UIControlEventTouchUpInside];
    [body addArrangedSubview:share];

    UIButton *ref = [self actionButton:@"刷新预览" prominent:NO icon:@"arrow.clockwise"];
    [ref addTarget:self action:@selector(refreshLogPreview) forControlEvents:UIControlEventTouchUpInside];
    [body addArrangedSubview:ref];

    UIButton *clr = [self actionButton:@"清空日志" prominent:NO icon:@"trash"];
    [clr addTarget:self action:@selector(clearLogAction) forControlEvents:UIControlEventTouchUpInside];
    [body addArrangedSubview:clr];
}

- (void)refreshLogPreview {
    NSString *all = TraceReadLogTail(6000);
    NSArray *lines = [all componentsSeparatedByString:@"\n"];
    NSUInteger n = lines.count;
    NSUInteger start = n > 12 ? n - 12 : 0;
    self.logPreviewLabel.text = [[lines subarrayWithRange:NSMakeRange(start, n - start)] componentsJoinedByString:@"\n"];
}

- (void)clearLogAction {
    [[NSFileManager defaultManager] removeItemAtPath:TraceLogPath() error:nil];
    TraceLog(@"=== 用户手动清空日志 ===");
    [self refreshLogPreview];
}

- (void)copyLogQuietly {
    UIPasteboard.generalPasteboard.string = TraceReadLogTail(2000000);
}

- (void)copyLogToClipboard {
    [self copyLogQuietly];
    [self showErrorTitle:@"已复制调试日志" message:@"回到豆包聊天框，长按输入框选择“粘贴”直接发给我就可以。"];
}

- (void)shareLogFile {
    NSString *p = TraceLogPath();
    if (![[NSFileManager defaultManager] fileExistsAtPath:p]) {
        [self showErrorTitle:@"还没有日志文件" message:@"先运行一次任务就会生成日志。"];
        return;
    }
    [self presentShare:@[[NSURL fileURLWithPath:p]] fromButton:self.view];
}

- (void)checkLastCrashAlert {
    NSString *summary = nil;
    if (!TraceDetectsLastCrash(&summary)) return;
    TraceLog(@"[UI] 检测到上次异常中断记录");
    NSString *shortMsg = summary.length > 600 ? [summary substringFromIndex:summary.length - 600] : summary;
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"检测到上次任务异常退出（未正常结束）"
                                                                   message:[NSString stringWithFormat:@"最后日志片段：\n\n%@", shortMsg]
                                                            preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"复制完整日志发给我" style:UIAlertActionStyleDefault handler:^(UIAlertAction *a) {
        [self copyLogToClipboard];
    }]];
    [alert addAction:[UIAlertAction actionWithTitle:@"知道了" style:UIAlertActionStyleCancel handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)showErrorWithCopyLog:(NSString *)title message:(NSString *)message {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:title message:message preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"复制日志详情" style:UIAlertActionStyleDefault handler:^(UIAlertAction *a) {
        [self copyLogToClipboard];
    }]];
    [alert addAction:[UIAlertAction actionWithTitle:@"关闭" style:UIAlertActionStyleCancel handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}

@end

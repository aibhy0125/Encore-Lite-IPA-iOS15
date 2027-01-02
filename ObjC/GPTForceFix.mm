// GPTForceFix.mm — ChatGPT 切后台回前台黑屏：环境失效实验（GPT-FORCE.md）。
//
// 已证伪：setNeedsLayout/Display、frame nudge、style 翻转、rootView KVC、
// GOT 重绑 Graph。内容被 SwiftUI 移除（subviews 13→1），重绘空视图无效。
// 用户实证：点输入框激活输入法并输入文字后界面恢复——环境失效这条路通。
// 本实验把键盘触发里最干净的成分逐个单独抽出来，分阶段升级、恢复即停、
// 日志区分功劳，全程不弹键盘、不碰文本：
//   A additionalSafeAreaInsets 1pt 抖动（safe area 环境值）
//   B safe area 44pt 抖动（键盘高度量级）
//   C 空 inputView 的 first responder 周期（FR 切换，无键盘）
//   D horizontalSizeClass trait override 翻转（另一个环境维度）
//   E 模态 present/dismiss 透明 VC（外观周期，副作用最大放最后）
// 附带一次性内省：枚举 rootVC / hosting view 的方法与 ivar，筛
// invalidate/update/graph/rootView/appearance/hosting，纯日志零风险。
// 方案 5（rootVC 摘下重挂）、6（windowScene 解绑）不进第一轮。
//
// 约束：只对 com.openai.chat；健康回前台零动作；冷启动不动作；
// 已有 first responder 时跳过 C；已有模态时跳过 E；纯 ObjC 不写代码页。
// Kill switch：GPT_FORCE_DISABLE=1 全关；GPT_FORCE_FORCE=1 跳过黑屏
// 检测强制执行（调试用，会真的跑 A–E，慎用）。

#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>

#pragma mark - Logging (plain C: must work in an early constructor)

static pthread_mutex_t gff_logLock = PTHREAD_MUTEX_INITIALIZER;
static void gff_log(const char *fmt, ...) {
    char msg[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    fprintf(stderr, "[GPTForceFix] %s\n", msg);
    const char *home = getenv("HOME");
    if (!home || !*home) return;
    char dir[1024], path[1088];
    snprintf(dir, sizeof dir, "%s/Documents", home);
    mkdir(dir, 0755);
    snprintf(path, sizeof path, "%s/gpt_force_fix.log", dir);
    pthread_mutex_lock(&gff_logLock);
    if (FILE *f = fopen(path, "a")) {
        fprintf(f, "[%ld] %s\n", (long)time(nullptr), msg);
        fclose(f);
    }
    pthread_mutex_unlock(&gff_logLock);
}

static BOOL gff_env(const char *name) {
    const char *value = getenv(name);
    return value && *value && strcmp(value, "0") != 0;
}

#pragma mark - State / diagnosis (same thresholds as gpt-bg-fix)

static BOOL gff_wasBackgrounded = NO;
static BOOL gff_running = NO;
static BOOL gff_introspected = NO;
static const NSUInteger kGFFBrokenViewCount = 12;
static const NSUInteger kGFFRestoredViewCount = 20;

static NSUInteger gff_countViews(UIView *view) {
    NSUInteger count = 1;
    for (UIView *sub in view.subviews) count += gff_countViews(sub);
    return count;
}

static UIWindow *gff_keyWindow(void) {
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        if (![scene isKindOfClass:UIWindowScene.class]) continue;
        for (UIWindow *window in ((UIWindowScene *)scene).windows)
            if (window.isKeyWindow) return window;
    }
    return UIApplication.sharedApplication.keyWindow;
}

static NSUInteger gff_windowViewCount(void) {
    UIWindow *window = gff_keyWindow();
    return window ? gff_countViews(window) : 0;
}

static BOOL gff_restored(void) {
    return gff_windowViewCount() >= kGFFRestoredViewCount;
}

static UIViewController *gff_rootVC(void) {
    return gff_keyWindow().rootViewController;
}

static UIView *gff_firstResponder(UIView *view) {
    if (view.isFirstResponder) return view;
    for (UIView *sub in view.subviews) {
        UIView *found = gff_firstResponder(sub);
        if (found) return found;
    }
    return nil;
}

static void gff_after(double seconds, dispatch_block_t block) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(seconds * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), block);
}

#pragma mark - One-shot introspection (diagnostic only, no calls)

static BOOL gff_interesting(const char *name) {
    static const char *keys[] = {"invalidate", "update", "graph", "rootview",
                                 "appearance", "hosting", "scenephase"};
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++)
        if (strcasestr(name, keys[i])) return YES;
    return NO;
}

static void gff_introspectClass(Class cls, Class stopAt) {
    for (Class c = cls; c && c != stopAt; c = class_getSuperclass(c)) {
        unsigned int count = 0;
        Method *methods = class_copyMethodList(c, &count);
        int logged = 0;
        for (unsigned int i = 0; i < count && logged < 40; i++) {
            const char *name = sel_getName(method_getName(methods[i]));
            if (gff_interesting(name)) {
                gff_log("introspect %s method %s", class_getName(c), name);
                logged++;
            }
        }
        free(methods);
        Ivar *ivars = class_copyIvarList(c, &count);
        logged = 0;
        for (unsigned int i = 0; i < count && logged < 40; i++) {
            const char *name = ivar_getName(ivars[i]);
            if (name && gff_interesting(name)) {
                gff_log("introspect %s ivar %s %s", class_getName(c), name,
                        ivar_getTypeEncoding(ivars[i]) ?: "?");
                logged++;
            }
        }
        free(ivars);
    }
}

static void gff_introspectOnce(void) {
    if (gff_introspected) return;
    gff_introspected = YES;
    UIViewController *root = gff_rootVC();
    if (!root) { gff_log("introspect: no rootVC"); return; }
    gff_log("introspect rootVC=%s view=%s subviews=%lu children=%lu",
            NSStringFromClass(root.class).UTF8String,
            NSStringFromClass(root.view.class).UTF8String,
            (unsigned long)root.view.subviews.count,
            (unsigned long)root.childViewControllers.count);
    for (UIView *sub in root.view.subviews)
        gff_log("introspect root subview %s subviews=%lu",
                NSStringFromClass(sub.class).UTF8String,
                (unsigned long)sub.subviews.count);
    gff_introspectClass(root.class, UIViewController.class);
    gff_introspectClass(root.view.class, UIView.class);
    gff_log("introspect done");
}

#pragma mark - Stages A–E

static void gff_finish(const char *stage) {
    gff_log("finish stage=%s views=%lu restored=%d", stage,
            (unsigned long)gff_windowViewCount(), gff_restored());
    gff_running = NO;
}

// Forward declarations for the escalation chain.
static void gff_stageB(void);
static void gff_stageC(void);
static void gff_stageD(void);
static void gff_stageE(void);

// A/B: safe-area environment jitter. Restore the original insets so a
// healthy layout is never left shifted.
static void gff_safeAreaJitter(CGFloat bottom, double hold, const char *stage,
                               dispatch_block_t next) {
    UIViewController *root = gff_rootVC();
    if (!root) { gff_log("%s: no rootVC, skip", stage); next(); return; }
    UIEdgeInsets original = root.additionalSafeAreaInsets;
    UIEdgeInsets jittered = original;
    jittered.bottom += bottom;
    root.additionalSafeAreaInsets = jittered;
    gff_log("%s: additionalSafeAreaInsets.bottom %.0f -> %.0f views=%lu",
            stage, original.bottom, jittered.bottom,
            (unsigned long)gff_windowViewCount());
    gff_after(hold, ^{
        root.additionalSafeAreaInsets = original;
        gff_after(0.45, ^{
            gff_log("%s: check views=%lu restored=%d", stage,
                    (unsigned long)gff_windowViewCount(), gff_restored());
            if (gff_restored()) gff_finish(stage);
            else next();
        });
    });
}

static void gff_stageA(void) {
    // 1pt, restored next runloop: pure environment-value change.
    gff_safeAreaJitter(1, 0.0, "A-safearea-1pt", ^{ gff_stageB(); });
}

static void gff_stageB(void) {
    // Keyboard-height magnitude, held briefly so layout really moves.
    gff_safeAreaJitter(44, 0.35, "B-safearea-44pt", ^{ gff_stageC(); });
}

// C: first-responder cycle with an empty inputView — full FR switch,
// no keyboard ever appears.
@interface GFFDummyResponder : UIView
@end
@implementation GFFDummyResponder
- (BOOL)canBecomeFirstResponder { return YES; }
- (UIView *)inputView { return [UIView new]; }  // empty: replaces keyboard
@end

static void gff_stageC(void) {
    UIWindow *window = gff_keyWindow();
    if (!window) { gff_log("C: no key window, skip"); gff_stageD(); return; }
    if (gff_firstResponder(window)) {
        gff_log("C: first responder already active, skip");
        gff_stageD();
        return;
    }
    GFFDummyResponder *dummy =
        [[GFFDummyResponder alloc] initWithFrame:CGRectMake(0, 0, 1, 1)];
    dummy.alpha = 0.01;
    [window addSubview:dummy];
    BOOL became = [dummy becomeFirstResponder];
    gff_log("C: empty-inputView becomeFirstResponder=%d views=%lu", became,
            (unsigned long)gff_windowViewCount());
    gff_after(0.35, ^{
        [dummy resignFirstResponder];
        [dummy removeFromSuperview];
        gff_after(0.45, ^{
            gff_log("C: check views=%lu restored=%d",
                    (unsigned long)gff_windowViewCount(), gff_restored());
            if (gff_restored()) gff_finish("C-empty-fr");
            else gff_stageD();
        });
    });
}

// D: horizontalSizeClass is a SwiftUI environment value; flip it via
// trait override, check, then always clear the override.
static void gff_stageD(void) {
    UIViewController *root = gff_rootVC();
    if (!root) { gff_log("D: no rootVC, skip"); gff_stageE(); return; }
    UIUserInterfaceSizeClass current = root.traitCollection.horizontalSizeClass;
    UIUserInterfaceSizeClass flipped =
        (current == UIUserInterfaceSizeClassCompact)
            ? UIUserInterfaceSizeClassRegular
            : UIUserInterfaceSizeClassCompact;
    UIViewController *target = root.childViewControllers.firstObject ?: root;
    UITraitCollection *override =
        [UITraitCollection traitCollectionWithHorizontalSizeClass:flipped];
    [root setOverrideTraitCollection:override forChildViewController:target];
    gff_log("D: sizeClass %ld -> %ld target=%s views=%lu", (long)current,
            (long)flipped, NSStringFromClass(target.class).UTF8String,
            (unsigned long)gff_windowViewCount());
    gff_after(0.45, ^{
        BOOL restored = gff_restored();
        gff_log("D: check views=%lu restored=%d",
                (unsigned long)gff_windowViewCount(), restored);
        [root setOverrideTraitCollection:nil forChildViewController:target];
        if (restored) gff_finish("D-sizeclass");
        else gff_stageE();
    });
}

// E: transparent modal present/dismiss — forces the appearance cycle
// (viewWillDisappear/Appear + safe-area/trait recomputation) that
// out2–out8 never touched. Largest side effect, last stage.
static void gff_stageE(void) {
    UIViewController *root = gff_rootVC();
    if (!root) { gff_log("E: no rootVC"); gff_finish("E-skipped"); return; }
    if (root.presentedViewController) {
        gff_log("E: modal already presented (%s), skip",
                NSStringFromClass(root.presentedViewController.class).UTF8String);
        gff_finish("E-skipped-modal");
        return;
    }
    UIViewController *blank = [UIViewController new];
    blank.view.backgroundColor = UIColor.clearColor;
    blank.modalPresentationStyle = UIModalPresentationOverFullScreen;
    [root presentViewController:blank animated:NO completion:^{
        gff_log("E: presented blank modal views=%lu",
                (unsigned long)gff_windowViewCount());
        gff_after(0.3, ^{
            [blank dismissViewControllerAnimated:NO completion:^{
                gff_after(0.45, ^{
                    gff_log("E: check views=%lu restored=%d",
                            (unsigned long)gff_windowViewCount(), gff_restored());
                    gff_finish(gff_restored() ? "E-modal" : "all-failed");
                });
            }];
        });
    }];
}

#pragma mark - Foreground diagnosis

static void gff_onBecomeActive(void) {
    if (!gff_wasBackgrounded || gff_running) return;
    gff_wasBackgrounded = NO;
    gff_after(0.35, ^{
        NSUInteger views = gff_windowViewCount();
        BOOL broken = views <= kGFFBrokenViewCount;
        gff_log("foreground check views=%lu broken=%d",
                (unsigned long)views, broken);
        if (!broken && !gff_env("GPT_FORCE_FORCE")) return;
        gff_running = YES;
        gff_introspectOnce();
        gff_stageA();
    });
}

#pragma mark - Constructor

__attribute__((constructor(103))) static void gff_init(void) {
    gff_log("constructor");  // first line proves injection
    if (gff_env("GPT_FORCE_DISABLE")) { gff_log("disabled by env"); return; }
    dispatch_async(dispatch_get_main_queue(), ^{
        NSString *bundleID = NSBundle.mainBundle.bundleIdentifier ?: @"";
        if (![bundleID isEqualToString:@"com.openai.chat"]) {
            gff_log("bundle %s is not ChatGPT, inactive", bundleID.UTF8String);
            return;
        }
        gff_log("active for com.openai.chat");
        NSNotificationCenter *center = NSNotificationCenter.defaultCenter;
        [center addObserverForName:UIApplicationDidEnterBackgroundNotification
                            object:nil queue:NSOperationQueue.mainQueue
                        usingBlock:^(NSNotification *note) {
                            gff_wasBackgrounded = YES;
                        }];
        [center addObserverForName:UIApplicationDidBecomeActiveNotification
                            object:nil queue:NSOperationQueue.mainQueue
                        usingBlock:^(NSNotification *note) {
                            gff_onBecomeActive();
                        }];
    });
}

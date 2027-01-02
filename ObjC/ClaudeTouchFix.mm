// ClaudeTouchFix.mm — E1 experiment: three Encore-Lite mobile shims ported into
// libEncoreBaseEnv.dylib (injected into every converted app), merged into one file.
//
// Sources, logic verbatim unless noted under "Port adaptations" below:
//   EL/shims/mobile/ControlTaps.m   — a tap on a UIKit control inside a SwiftUI view with its
//                                     own tap gesture: iOS 16 SwiftUI recognizes the tap on the
//                                     hosting view and cancels the touch, so the control does
//                                     nothing (Claude: copy/expand buttons of a code block).
//                                     Here the tap leaves the touch alone if the control has
//                                     something to do; a drag ("began") still cancels as before.
//   EL/shims/mobile/HostHitTest.m   — SwiftUI wraps each UIViewRepresentable in a
//                                     PlatformViewHost; if the represented view declines a touch
//                                     (hitTest: returns nil), iOS 16's wrapper takes it itself
//                                     and whatever is below never sees it (Claude lays such a
//                                     view over its send button for the long-press menu).
//                                     Only that case changes; a view that does not take part in
//                                     touches keeps iOS 16 behavior SwiftUI gestures rely on.
//   EL/shims/mobile/HostingNudge.m  — an Observation change invalidates the attribute that read
//                                     the value, but on iOS 16 nothing schedules the update cycle
//                                     that re-runs the body, so a finished-loading screen can
//                                     stay stale until an unrelated event. iOS 16's hosting view
//                                     evaluates the invalidated graph in layoutSubviews, so ask
//                                     every hosting view for a layout pass (coalesced, repeated
//                                     a few times because the first update can be swallowed).
//
// Why BaseEnv: delivery independent of the compat-library version bundled in the converter.
// If the compat library already installed the same methods, class_addMethod below no-ops and
// the log says "already present" — that outcome is itself an E1 result (delivery was not the
// missing piece). Note EncoreBaseEnv.mm / OfficialVisualFix.mm deliberately exclude hitTest /
// setState hooks; this file is a test-branch experiment, not a main-line change.
//
// Port adaptations (everything else is the upstream code, statics renamed ctf_*):
//   1. One constructor; its first action writes the first line of
//      Documents/claude_touch_fix.log, so a missing log proves this file never ran.
//      Install outcomes (installed / already present / class not loaded) are logged too.
//   2. Install retry: ControlTaps upstream defers to the main queue once; if SwiftUI is not
//      loaded yet at that point it silently never installs. Here pending installs retry at
//      0.5/2/5/10 s. "Already present" is final and never retried or overridden.
//   3. HostingNudge upstream is driven by Graph.c (encoreRefreshReader) in the compat
//      library; BaseEnv has no such caller, so without a trigger it would be dead code.
//      Added triggers: app did-become-active and window-did-become-visible run the upstream
//      burst; plus a 0.5 s main-queue timer (active app only, single pass) so a mid-screen
//      @Observable flip is picked up within half a second. Disable only the timer with
//      CLAUDE_TOUCH_FIX_NO_NUDGE_TIMER=1 to get the verbatim upstream behavior.
//      encoreNudgeHostingViews keeps its upstream name and C linkage (extern "C" in this
//      .mm) so a Graph bridge that looks it up still finds it.
//   4. hasAction guards enumerateEventHandlers: availability (BaseEnv deployment target is
//      iOS 15) and falls back to allControlEvents.
//   5. Kill switches: CLAUDE_TOUCH_FIX_DISABLE=1 (all), or per part
//      CLAUDE_TOUCH_FIX_DISABLE_CONTROLTAPS / _HOSTHITTEST / _HOSTINGNUDGE =1.

#import <UIKit/UIKit.h>
#import <objc/message.h>
#import <objc/runtime.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#pragma mark - Logging (plain C: must work in an early constructor)

static pthread_mutex_t ctf_logLock = PTHREAD_MUTEX_INITIALIZER;
static void ctf_log(const char *fmt, ...) {
    char msg[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    fprintf(stderr, "[ClaudeTouchFix] %s\n", msg);
    const char *home = getenv("HOME");
    if (!home || !*home) return;
    char dir[1024], path[1088];
    snprintf(dir, sizeof dir, "%s/Documents", home);
    mkdir(dir, 0755);  // no-op if it already exists; the first line must land
    snprintf(path, sizeof path, "%s/claude_touch_fix.log", dir);
    pthread_mutex_lock(&ctf_logLock);
    if (FILE *f = fopen(path, "a")) {
        fprintf(f, "[%ld] %s\n", (long)time(nullptr), msg);
        fclose(f);
    }
    pthread_mutex_unlock(&ctf_logLock);
}

static BOOL ctf_disabled(const char *name) {
    const char *value = getenv(name);
    return value && *value && strcmp(value, "0") != 0;
}

// YES if cls implements sel itself (not inherited) — the case class_addMethod refuses,
// e.g. the compat library got there first.
static BOOL ctf_classHasOwnMethod(Class cls, SEL sel) {
    unsigned count = 0;
    Method *methods = class_copyMethodList(cls, &count);
    BOOL found = NO;
    for (unsigned i = 0; i < count; i++)
        if (method_getName(methods[i]) == sel) { found = YES; break; }
    free(methods);
    return found;
}

#pragma mark - ControlTaps (EL/shims/mobile/ControlTaps.m)

static BOOL ctf_hasAction(UIControl *control) {
    if (!control.enabled) return NO;
    if ([control respondsToSelector:@selector(enumerateEventHandlers:)]) {
        __block BOOL found = NO;
        [control enumerateEventHandlers:^(UIAction *action, id target, SEL selector, UIControlEvents events, BOOL *stop) {
            found = *stop = YES;
        }];
        return found;
    }
    return control.allControlEvents != 0;  // pre-iOS 15 fallback, see adaptation 4
}

static BOOL ctf_endsOnControl(UIGestureRecognizer *recognizer) {
    UIView *host = recognizer.view, *view = [host hitTest:[recognizer locationInView:host] withEvent:nil];
    for (; view && view != host; view = view.superview)
        if ([view isKindOfClass:UIControl.class] && ctf_hasAction((UIControl *)view)) return YES;
    return NO;
}

static void ctf_controlTapSetState(UIGestureRecognizer *self, SEL command, UIGestureRecognizerState state) {
    BOOL tap = state == UIGestureRecognizerStateEnded && self.state == UIGestureRecognizerStatePossible;
    if (tap || state == UIGestureRecognizerStateBegan) self.cancelsTouchesInView = !(tap && ctf_endsOnControl(self));
    struct objc_super parent = {self, class_getSuperclass(objc_getClass("SwiftUI.UIKitGestureRecognizer"))};
    ((void (*)(struct objc_super *, SEL, UIGestureRecognizerState))objc_msgSendSuper)(&parent, command, state);
}

// Returns YES when settled (installed, already present, or disabled); NO to retry later.
static BOOL ctf_installControlTaps(void) {
    if (ctf_disabled("CLAUDE_TOUCH_FIX_DISABLE_CONTROLTAPS")) {
        ctf_log("ControlTaps: disabled by CLAUDE_TOUCH_FIX_DISABLE_CONTROLTAPS");
        return YES;
    }
    Class recognizer = objc_getClass("SwiftUI.UIKitGestureRecognizer");
    if (!recognizer) {
        ctf_log("ControlTaps: SwiftUI.UIKitGestureRecognizer not loaded yet, will retry");
        return NO;
    }
    SEL command = @selector(setState:);
    if (ctf_classHasOwnMethod(recognizer, command)) {
        ctf_log("ControlTaps: setState: already present on SwiftUI.UIKitGestureRecognizer, not overriding");
        return YES;
    }
    Method inherited = class_getInstanceMethod(recognizer, command);
    if (!inherited) {
        ctf_log("ControlTaps: no inherited setState: found, will retry");
        return NO;
    }
    BOOL added = class_addMethod(recognizer, command, (IMP)ctf_controlTapSetState, method_getTypeEncoding(inherited));
    ctf_log("ControlTaps: %s", added ? "installed setState: on SwiftUI.UIKitGestureRecognizer"
                                      : "class_addMethod failed, not overriding");
    return YES;
}

#pragma mark - HostHitTest (EL/shims/mobile/HostHitTest.m)

static UIView *ctf_hostHitTest(UIView *self, SEL command, CGPoint point, UIEvent *event) {
    struct objc_super parent = {self, class_getSuperclass(objc_getClass("_UIConstraintBasedLayoutHostingView"))};
    UIView *hit = ((UIView *(*)(struct objc_super *, SEL, CGPoint, UIEvent *))objc_msgSendSuper)(&parent, command, point, event);
    if (hit != self || !strstr(object_getClassName(self), "PlatformViewHost")) return hit;
    BOOL declined = NO;
    for (UIView *view in self.subviews) {
        if (view.hidden || view.alpha < 0.01 || !view.userInteractionEnabled) continue;
        if ([view pointInside:[self convertPoint:point toView:view] withEvent:event]) declined = YES;
    }
    if (!declined) return hit;        // the view was asked just now and returned nil, or `hit` would not be self
    // SwiftUI then looks for the touched view in its own tree, where the wrapper counts as long as it is interactive.
    // It does so while this event is delivered.
    self.userInteractionEnabled = NO;
    dispatch_async(dispatch_get_main_queue(), ^{ self.userInteractionEnabled = YES; });
    return nil;
}

// Returns YES when settled (installed, already present, or disabled); NO to retry later.
static BOOL ctf_installHostHitTest(void) {
    if (ctf_disabled("CLAUDE_TOUCH_FIX_DISABLE_HOSTHITTEST")) {
        ctf_log("HostHitTest: disabled by CLAUDE_TOUCH_FIX_DISABLE_HOSTHITTEST");
        return YES;
    }
    Class host = objc_getClass("_UIConstraintBasedLayoutHostingView");
    if (!host) {
        ctf_log("HostHitTest: _UIConstraintBasedLayoutHostingView not loaded yet, will retry");
        return NO;
    }
    SEL command = @selector(hitTest:withEvent:);
    if (ctf_classHasOwnMethod(host, command)) {
        ctf_log("HostHitTest: hitTest:withEvent: already present on _UIConstraintBasedLayoutHostingView, not overriding");
        return YES;
    }
    Method inherited = class_getInstanceMethod(host, command);
    if (!inherited) {
        ctf_log("HostHitTest: no inherited hitTest:withEvent: found, will retry");
        return NO;
    }
    BOOL added = class_addMethod(host, command, (IMP)ctf_hostHitTest, method_getTypeEncoding(inherited));
    ctf_log("HostHitTest: %s", added ? "installed hitTest:withEvent: on _UIConstraintBasedLayoutHostingView"
                                      : "class_addMethod failed, not overriding");
    return YES;
}

#pragma mark - HostingNudge (EL/shims/mobile/HostingNudge.m)

// A window can become visible before its scene is listed in connectedScenes.
// Track these weakly so a detached host never keeps its controller alive.
static NSHashTable<UIWindow *> *ctf_visibleWindows;

static int ctf_markHostingViews(UIView *view, int depth) {
    if (depth > 64) return 0;
    int marked = 0;
    const char *name = object_getClassName(view);
    if (strstr(name, "HostingView")) {
        [view setNeedsLayout];
        marked++;
    }
    for (UIView *child in view.subviews) marked += ctf_markHostingViews(child, depth + 1);
    return marked;
}

static int ctf_nudgeAll(void) {
    NSMutableSet<UIWindow *> *windows = [NSMutableSet set];
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        if ([scene isKindOfClass:UIWindowScene.class])
            [windows addObjectsFromArray:((UIWindowScene *)scene).windows];
    }
    if (ctf_visibleWindows) [windows addObjectsFromArray:ctf_visibleWindows.allObjects];
    int marked = 0;
    for (UIWindow *window in windows) {
        if (!window.isHidden) marked += ctf_markHostingViews(window, 0);
    }
    return marked;
}

// The graph bridge calls this on the main thread. Keep at most one pending
// traversal per delay, even if many readers change on successive run loops.
// A new change still gets a prompt pass while older retries are outstanding.
static void ctf_schedulePass(unsigned slot, int milliseconds) {
    static unsigned pending;
    unsigned bit = 1u << slot;
    if (pending & bit) return;
    pending |= bit;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, milliseconds * NSEC_PER_MSEC),
                   dispatch_get_main_queue(), ^{
        pending &= ~bit;
        ctf_nudgeAll();
    });
}

extern "C" void encoreNudgeHostingViews(void) {
    static const int delays[] = {0, 80, 160, 320, 640};
    for (unsigned slot = 0; slot < sizeof(delays) / sizeof(delays[0]); ++slot)
        ctf_schedulePass(slot, delays[slot]);
}

// Adaptation 3: standalone triggers, since BaseEnv has no Graph.c caller.
static void ctf_installHostingNudge(void) {
    if (ctf_disabled("CLAUDE_TOUCH_FIX_DISABLE_HOSTINGNUDGE")) {
        ctf_log("HostingNudge: disabled by CLAUDE_TOUCH_FIX_DISABLE_HOSTINGNUDGE");
        return;
    }
    [NSNotificationCenter.defaultCenter addObserverForName:UIWindowDidBecomeVisibleNotification
        object:nil queue:nil usingBlock:^(NSNotification *note) {
            if (![NSThread isMainThread] || ![note.object isKindOfClass:UIWindow.class]) return;
            if (!ctf_visibleWindows) ctf_visibleWindows = NSHashTable.weakObjectsHashTable;
            [ctf_visibleWindows addObject:note.object];
            encoreNudgeHostingViews();
        }];
    [NSNotificationCenter.defaultCenter addObserverForName:UIApplicationDidBecomeActiveNotification
        object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification *note) {
            ctf_log("HostingNudge: app became active, nudging (marked=%d)", ctf_nudgeAll());
            encoreNudgeHostingViews();
        }];
    if (ctf_disabled("CLAUDE_TOUCH_FIX_NO_NUDGE_TIMER")) {
        ctf_log("HostingNudge: observers installed, timer disabled by CLAUDE_TOUCH_FIX_NO_NUDGE_TIMER");
        return;
    }
    static dispatch_source_t timer;
    timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_main_queue());
    dispatch_source_set_timer(timer,
                              dispatch_time(DISPATCH_TIME_NOW, 500 * NSEC_PER_MSEC),
                              500 * NSEC_PER_MSEC, 100 * NSEC_PER_MSEC);
    dispatch_source_set_event_handler(timer, ^{
        if (UIApplication.sharedApplication.applicationState != UIApplicationStateActive) return;
        static long passes;
        int marked = ctf_nudgeAll();
        passes++;
        if (passes == 1 || passes % 200 == 0)
            ctf_log("HostingNudge: timer pass %ld, hosting views marked=%d", passes, marked);
    });
    dispatch_resume(timer);
    ctf_log("HostingNudge: observers + 0.5s active-only timer installed");
}

#pragma mark - Entry

static BOOL ctf_controlTapsSettled, ctf_hostHitTestSettled;

static void ctf_attemptInstalls(BOOL finalAttempt) {
    if (!ctf_controlTapsSettled) ctf_controlTapsSettled = ctf_installControlTaps();
    if (!ctf_hostHitTestSettled) ctf_hostHitTestSettled = ctf_installHostHitTest();
    if (finalAttempt && (!ctf_controlTapsSettled || !ctf_hostHitTestSettled))
        ctf_log("giving up retries: ControlTaps %s, HostHitTest %s",
                ctf_controlTapsSettled ? "settled" : "NOT installed",
                ctf_hostHitTestSettled ? "settled" : "NOT installed");
}

__attribute__((constructor(102)))  // after PackSideTable (101), before default-priority constructors
static void ctf_entry(void) {
    ctf_log("ClaudeTouchFix constructor entered");
    if (ctf_disabled("CLAUDE_TOUCH_FIX_DISABLE")) {
        ctf_log("disabled by CLAUDE_TOUCH_FIX_DISABLE");
        return;
    }
    // HostHitTest upstream installs immediately in its constructor (UIKit class, already
    // loaded); ControlTaps upstream defers to the main queue (SwiftUI may load later).
    ctf_hostHitTestSettled = ctf_installHostHitTest();
    ctf_installHostingNudge();
    dispatch_async(dispatch_get_main_queue(), ^{ ctf_attemptInstalls(NO); });
    static const int retryDelaysMs[] = {500, 2000, 5000, 10000};
    for (unsigned i = 0; i < sizeof(retryDelaysMs) / sizeof(retryDelaysMs[0]); i++) {
        BOOL last = i == sizeof(retryDelaysMs) / sizeof(retryDelaysMs[0]) - 1;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, retryDelaysMs[i] * NSEC_PER_MSEC),
                       dispatch_get_main_queue(), ^{
            if (!ctf_controlTapsSettled || !ctf_hostHitTestSettled) ctf_attemptInstalls(last);
        });
    }
}

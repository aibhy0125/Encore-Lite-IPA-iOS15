#import "TraceLog.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <fcntl.h>
#include <unistd.h>
#include <signal.h>
#include <execinfo.h>
#include <dlfcn.h>
#include <pthread.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <mach/mach.h>

static FILE *gFp = NULL;
static int gRawFd = -1;
static pthread_mutex_t gLock = PTHREAD_MUTEX_INITIALIZER;
static char gStageBuf[512] = "startup";
static size_t gStageLen = 7;
static NSString *gLogPath = nil;

NSString *TraceLogPath(void) {
    if (!gLogPath) {
        NSArray *dirs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
        NSString *base = dirs.firstObject ?: NSTemporaryDirectory();
        gLogPath = [base stringByAppendingPathComponent:@"encore_debug.log"];
    }
    return gLogPath;
}

static double rssMB(void) {
    mach_task_basic_info_data_t info;
    mach_msg_type_number_t count = MACH_TASK_BASIC_INFO_COUNT;
    if (task_info(mach_task_self(), MACH_TASK_BASIC_INFO, (task_info_t)&info, &count) == KERN_SUCCESS)
        return (double)info.resident_size / (1024.0 * 1024.0);
    return 0;
}

static void setStageLocked(const char *s) {
    if (!s) s = "(null)";
    size_t n = strlen(s);
    if (n > sizeof(gStageBuf) - 1) n = sizeof(gStageBuf) - 1;
    memcpy(gStageBuf, s, n);
    gStageBuf[n] = 0;
    gStageLen = n;
}

void TraceStage(NSString *stage) {
    @try {
        pthread_mutex_lock(&gLock);
        setStageLocked((stage ?: @"(null)").UTF8String);
        pthread_mutex_unlock(&gLock);
    } @catch (...) {}
}

void TraceLog(NSString *fmt, ...) {
    @try {
        va_list args;
        va_start(args, fmt);
        NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:args];
        va_end(args);
        if (!msg) return;

        struct timeval tv;
        gettimeofday(&tv, NULL);
        struct tm tmv;
        localtime_r(&tv.tv_sec, &tmv);
        double mem = rssMB();
        char stamp[64];
        snprintf(stamp, sizeof(stamp), "[%02d:%02d:%02d.%03d] [RSS %.0fMB] ",
                          tmv.tm_hour, tmv.tm_min, tmv.tm_sec, (int)(tv.tv_usec / 1000), mem);
        const char *body = msg.UTF8String ?: "(utf8)";

        pthread_mutex_lock(&gLock);
        setStageLocked(body);
        if (!gFp && gLogPath) {
            gFp = fopen(gLogPath.UTF8String, "a");
            if (gFp) {
                struct timeval now = tv;
                (void)now;
            }
        }
        if (gFp) {
            fprintf(gFp, "%s%s\n", stamp, body);
            fflush(gFp);
        }
        pthread_mutex_unlock(&gLock);
    } @catch (...) {}
}

static void onSignal(int sig, siginfo_t *info, void *ucontext) {
    (void)ucontext;
    if (gRawFd >= 0) {
        char hdr[256];
        int n = snprintf(hdr, sizeof(hdr), "\n>>> SIGNAL_CRASH sig=%d code=%d addr=%p stage=", sig, info ? info->si_code : 0, info ? info->si_addr : NULL);
        if (n > 0) { ssize_t r = write(gRawFd, hdr, (size_t)n); (void)r; }
        if (gStageLen > 0) { ssize_t r = write(gRawFd, gStageBuf, gStageLen); (void)r; }
        const char *nl = "\nBACKTRACE:\n";
        { ssize_t r = write(gRawFd, nl, strlen(nl)); (void)r; }
        void *bt[64];
        int count = backtrace(bt, 64);
        for (int i = 0; i < count; i++) {
            Dl_info di;
            if (dladdr(bt[i], &di) && di.dli_sname) {
                char line[512];
                int m = snprintf(line, sizeof(line), "  #%d %s + %lu\n", i, di.dli_sname, di.dli_saddr ? (unsigned long)((char *)bt[i] - (char *)di.dli_saddr) : 0UL);
                if (m > 0) { ssize_t r = write(gRawFd, line, (size_t)m); (void)r; }
            }
        }
        backtrace_symbols_fd(bt, count, gRawFd);
        fsync(gRawFd);
    }
    signal(sig, SIG_DFL);
    raise(sig);
}

static void onUncaughtException(NSException *exception) {
    @try {
        NSString *text = [NSString stringWithFormat:@"\n>>> UNCAUGHT_EXCEPTION name=%@ reason=%@\n%@\n",
                          exception.name, exception.reason, [exception.callStackSymbols componentsJoinedByString:@"\n"]];
        const char *s = text.UTF8String;
        pthread_mutex_lock(&gLock);
        if (gFp) {
            fprintf(gFp, "%s", s);
            fflush(gFp);
            fsync(fileno(gFp));
        }
        if (gRawFd >= 0) { ssize_t r = write(gRawFd, s, strlen(s)); (void)r; fsync(gRawFd); }
        pthread_mutex_unlock(&gLock);
    } @catch (...) {}
}

void TraceSetup(void) {
    NSString *path = TraceLogPath();
    const char *cpath = path.UTF8String;
    if (gRawFd < 0) gRawFd = open(cpath, O_WRONLY | O_CREAT | O_APPEND, 0644);
    pthread_mutex_lock(&gLock);
    if (!gLogPath) TraceLogPath();
    pthread_mutex_unlock(&gLock);
    TraceLog(@"=== App 启动 ===");

    NSSetUncaughtExceptionHandler(&onUncaughtException);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = onSignal;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    int sigs[] = {SIGSEGV, SIGABRT, SIGBUS, SIGILL, SIGFPE, SIGTRAP};
    for (size_t i = 0; i < sizeof(sigs)/sizeof(sigs[0]); i++) sigaction(sigs[i], &sa, NULL);
}

void TraceBeginRun(void) {
    TraceLog(@"=== RUN_START ===");
}

void TraceEndRun(BOOL ok) {
    TraceLog(@"%@", ok ? @"=== RUN_END_OK ===" : @"=== RUN_END_FAIL ===");
}

static NSData *TraceDataTail(NSUInteger maxBytes) {
    NSString *path = TraceLogPath();
    NSFileHandle *fh = [NSFileHandle fileHandleForReadingAtPath:path];
    if (!fh) return nil;
    unsigned long long size = [fh seekToEndOfFile];
    if (size > maxBytes) [fh seekToFileOffset:size - maxBytes];
    else [fh seekToFileOffset:0];
    NSData *d = [fh readDataToEndOfFile];
    [fh closeFile];
    return d;
}

BOOL TraceDetectsLastCrash(NSString **summaryOut) {
    NSData *tail = TraceDataTail(80000);
    if (!tail) return NO;
    NSString *txt = [[NSString alloc] initWithData:tail encoding:NSUTF8StringEncoding];
    if (!txt) return NO;
    NSRange rStart = [txt rangeOfString:@"=== RUN_START ===" options:NSBackwardsSearch];
    NSString *sinceStart = (rStart.location != NSNotFound) ? [txt substringFromIndex:rStart.location] : txt;
    BOOL hasStart = rStart.location != NSNotFound;
    BOOL finished = [sinceStart containsString:@"=== RUN_END_OK ==="] || [sinceStart containsString:@"=== RUN_END_FAIL ==="];
    BOOL crash = (hasStart && !finished) || (!hasStart && ([txt containsString:@"SIGNAL_CRASH"] || [txt containsString:@"UNCAUGHT_EXCEPTION"]));
    if (crash && summaryOut) {
        NSString *sub = sinceStart.length > 3500 ? [sinceStart substringFromIndex:sinceStart.length - 3500] : sinceStart;
        *summaryOut = sub;
    }
    return crash;
}

NSString *TraceReadLogTail(NSUInteger maxBytes) {
    NSData *d = TraceDataTail(maxBytes);
    if (!d) return @"暂无日志";
    NSString *s = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
    if (s) return s;
    return [[NSString alloc] initWithData:d encoding:NSISOLatin1StringEncoding] ?: @"日志编码读取失败";
}

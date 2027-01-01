#import "ComponentUpdater.h"
#import "TraceLog.h"
#include "ZipIO.h"
#include <CommonCrypto/CommonDigest.h>
#include <compression.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>
#include <algorithm>

// === EU_CORE_BEGIN (pure C++ helpers, unit-testable on Linux) ===
namespace eu {

static std::vector<long long> versionParts(const std::string &v) {
    std::vector<long long> out;
    std::stringstream ss(v);
    std::string part;
    while (std::getline(ss, part, '.')) {
        size_t i = 0;
        while (i < part.size() && part[i] == ' ') i++;
        long long n = 0;
        while (i < part.size() && part[i] >= '0' && part[i] <= '9') {
            n = n * 10 + (part[i] - '0');
            if (n > 1000000000LL) { n = 1000000000LL; break; }
            i++;
        }
        out.push_back(n);
    }
    return out;
}

// Returns <0, 0, >0.
int compareVersions(const std::string &a, const std::string &b) {
    auto pa = versionParts(a), pb = versionParts(b);
    size_t n = std::max(pa.size(), pb.size());
    pa.resize(n, 0);
    pb.resize(n, 0);
    for (size_t i = 0; i < n; i++) {
        if (pa[i] < pb[i]) return -1;
        if (pa[i] > pb[i]) return 1;
    }
    return 0;
}

static bool safeNameNoSlash(const std::string &s) {
    return !s.empty() && s != "." && s != ".." &&
           s.find('/') == std::string::npos && s.find('\\') == std::string::npos &&
           s.find('\0') == std::string::npos;
}

static std::string trimField(const char *p, size_t n) {
    size_t b = 0, e = n;
    while (b < e && (p[b] == ' ' || p[b] == '\t')) b++;
    while (e > b && (p[e - 1] == ' ' || p[e - 1] == '\t' || p[e - 1] == '\0' || p[e - 1] == '\n' || p[e - 1] == '\r')) e--;
    return std::string(p + b, p + e);
}

// Extract one member from a Unix `ar` archive to outPath (streaming, bounded).
bool extractArMember(const std::string &debPath, const std::string &wantedName,
                     const std::string &outPath, std::string &err) {
    FILE *in = fopen(debPath.c_str(), "rb");
    if (!in) { err = "无法打开 deb 文件"; return false; }
    char globalHdr[8];
    if (fread(globalHdr, 1, 8, in) != 8 || memcmp(globalHdr, "!<arch>\n", 8) != 0) {
        fclose(in); err = "deb ar 文件头无效"; return false;
    }
    bool found = false;
    std::string lastErr;
    for (int idx = 0; idx < 2000; idx++) {
        char hdr[60];
        size_t r = fread(hdr, 1, 60, in);
        if (r == 0) break;
        if (r != 60) { lastErr = "deb ar 成员头不完整"; break; }
        if (hdr[58] != '`' || hdr[59] != '\n') { lastErr = "deb ar 成员头结束标记无效"; break; }
        std::string name = trimField(hdr, 16);
        if (!name.empty() && name.back() == '/') name.pop_back();
        std::string szStr = trimField(hdr + 48, 10);
        if (szStr.empty()) { lastErr = "deb ar 成员大小为空"; break; }
        char *endp = nullptr;
        unsigned long long sz = strtoull(szStr.c_str(), &endp, 10);
        if (!endp || *endp != '\0' || sz > 1024ULL * 1024ULL * 1024ULL) {
            lastErr = "deb ar 成员大小异常"; break;
        }
        if (name == wantedName || name == wantedName + "/") {
            FILE *out = fopen(outPath.c_str(), "wb");
            if (!out) { fclose(in); err = "无法创建临时 data.tar 文件"; return false; }
            unsigned long long left = sz;
            char buf[65536];
            bool ok = true;
            while (left > 0) {
                size_t chunk = left > sizeof(buf) ? sizeof(buf) : (size_t)left;
                if (fread(buf, 1, chunk, in) != chunk) { ok = false; break; }
                if (fwrite(buf, 1, chunk, out) != chunk) { ok = false; break; }
                left -= chunk;
            }
            fclose(out);
            if (!ok) { fclose(in); err = "读取 deb 内组件数据失败"; return false; }
            if (sz % 2 == 1) fseek(in, 1, SEEK_CUR);
            found = true;
            break;
        }
        // Skip this member (and pad byte if odd).
        unsigned long long skip = sz + (sz % 2);
        if (fseek(in, (long)skip, SEEK_CUR) != 0) { lastErr = "跳过 deb 成员失败"; break; }
    }
    fclose(in);
    if (!found) { err = "deb 中未找到 " + wantedName + "（" + lastErr + "）"; return false; }
    return true;
}

static std::set<std::string> libLeafWhitelist() {
    return {
        "EncoreApps16.dylib", "libswiftObservation.dylib", "libswiftSynchronization.dylib",
        "libswift_errno.dylib", "libswift_signal.dylib", "libswift_stdio.dylib",
        "ImagePlayground", "ContactProvider"
    };
}
static std::set<std::string> configLeafWhitelist() {
    return { "catalog.tsv", "forced.txt", "split-overlays.txt" };
}

static std::string normalizeTarPath(const std::string &raw) {
    std::string p = raw;
    while (p.rfind("./", 0) == 0) p = p.substr(2);
    while (!p.empty() && p.front() == '/') p = p.substr(1);
    return p;
}

static bool safeRelativePath(const std::string &rel) {
    if (rel.empty() || rel[0] == '/') return false;
    if (rel.find('\\') != std::string::npos || rel.find('\0') != std::string::npos) return false;
    std::stringstream ss(rel);
    std::string seg;
    while (std::getline(ss, seg, '/')) {
        if (seg == "..") return false;
    }
    return true;
}

static bool writeOneFileFromTar(FILE *in, const std::string &outFile, unsigned long long sz, std::string &err) {
    // Enforce single-file cap to prevent malformed tar memory/disk abuse.
    if (sz > 256ULL * 1024ULL * 1024ULL) { err = "tar 单文件超出大小上限"; return false; }
    std::string parent = outFile.substr(0, outFile.find_last_of('/'));
    // Create parent directories with POSIX mkdir recursively.
    {
        std::string cur;
        for (size_t i = 0; i < parent.size(); i++) {
            cur += parent[i];
            if (parent[i] == '/' && cur.size() > 1) mkdir(cur.c_str(), 0755);
        }
        mkdir(parent.c_str(), 0755);
    }
    FILE *out = fopen(outFile.c_str(), "wb");
    if (!out) { err = "无法写入提取文件 " + outFile; return false; }
    unsigned long long left = sz;
    char buf[65536];
    bool ok = true;
    while (left > 0) {
        size_t chunk = left > sizeof(buf) ? sizeof(buf) : (size_t)left;
        size_t r = fread(buf, 1, chunk, in);
        if (r == 0) { ok = false; break; }
        if (fwrite(buf, 1, r, out) != r) { ok = false; break; }
        left -= r;
    }
    fclose(out);
    if (!ok) { err = "tar 文件数据提前结束"; return false; }
    return true;
}

static bool skipTarBytes(FILE *in, unsigned long long sz, std::string &err) {
    unsigned long long left = sz;
    char buf[16384];
    while (left > 0) {
        size_t chunk = left > sizeof(buf) ? sizeof(buf) : (size_t)left;
        if (fread(buf, 1, chunk, in) != chunk) { err = "tar 跳过数据时遇到 EOF"; return false; }
        left -= chunk;
    }
    return true;
}

// Extracts only `<key>` libraries and config from an official data.tar (ustar).
// Produces `<outStageDir>/<key>/libraries/...` and `<outStageDir>/<key>/config/...`.
bool extractOfficialTar(const std::string &tarPath, const std::string &key,
                        const std::string &outStageDir, std::string &err) {
    FILE *in = fopen(tarPath.c_str(), "rb");
    if (!in) { err = "无法打开解压后的 data.tar"; return false; }

    const std::string suffix = (key == "16") ? "" : (key + "/");
    const std::string libPrefix = "var/jb/usr/lib/encore-lite/" + suffix;
    const std::string sharePrefix = "var/jb/usr/share/encore-lite/" + suffix;
    const auto libSet = libLeafWhitelist();
    const auto cfgSet = configLeafWhitelist();

    std::string pendingLongName;
    bool ok = true;
    for (int entries = 0; entries < 200000; entries++) {
        char hdr[512];
        size_t r = fread(hdr, 1, 512, in);
        if (r == 0) break;
        if (r != 512) { err = "tar 块不完整"; ok = false; break; }
        bool allZero = true;
        for (int i = 0; i < 512; i++) if (hdr[i] != 0) { allZero = false; break; }
        if (allZero) break;

        // Verify ustar checksum: sum with chksum field (148..156) treated as spaces.
        unsigned long long sum = 0;
        for (int i = 0; i < 512; i++) {
            unsigned char b = (i >= 148 && i < 156) ? (unsigned char)' ' : (unsigned char)hdr[i];
            sum += b;
        }
        std::string chkStr = trimField(hdr + 148, 8);
        unsigned long long chkVal = strtoull(chkStr.c_str(), nullptr, 8);
        if (sum != chkVal) { err = "tar 头部校验和不匹配"; ok = false; break; }

        std::string szStr = trimField(hdr + 124, 12);
        unsigned long long sz = strtoull(szStr.c_str(), nullptr, 8);
        char typeflag = hdr[156];

        std::string namePart = trimField(hdr, 100);
        std::string prefixPart = trimField(hdr + 345, 155);
        std::string entryName = prefixPart.empty() ? namePart : (prefixPart + "/" + namePart);

        if (typeflag == 'L') {
            // GNU long name: next entry uses this name.
            pendingLongName.clear();
            if (sz > 0 && sz < 65536) {
                std::vector<char> tmp((size_t)sz);
                if (fread(tmp.data(), 1, (size_t)sz, in) != (size_t)sz) { err = "读取 GNU 长文件名失败"; ok = false; break; }
                size_t len = (size_t)sz;
                while (len > 0 && (tmp[len - 1] == '\0' || tmp[len - 1] == '\n')) len--;
                pendingLongName.assign(tmp.data(), len);
            }
            unsigned long long pad = (512 - (sz % 512)) % 512;
            if (!skipTarBytes(in, pad, err)) { ok = false; break; }
            continue;
        }

        std::string rawName = pendingLongName.empty() ? entryName : pendingLongName;
        pendingLongName.clear();
        unsigned long long pad = (512 - (sz % 512)) % 512;

        std::string norm = normalizeTarPath(rawName);
        if (typeflag == '0' || typeflag == '\0') {
            std::string targetSub; // "libraries" or "config" or empty
            std::string leaf;
            if (norm.rfind(libPrefix, 0) == 0) {
                leaf = norm.substr(libPrefix.size());
                if (safeNameNoSlash(leaf) && libSet.count(leaf)) targetSub = "libraries";
            } else if (norm.rfind(sharePrefix, 0) == 0) {
                leaf = norm.substr(sharePrefix.size());
                if (safeNameNoSlash(leaf) && cfgSet.count(leaf)) targetSub = "config";
            } else if (key == "16" && norm == "var/jb/Library/MobileSubstrate/DynamicLibraries/EncoreUIKit16.dylib") {
                // MobileSubstrate-injected UIKit bridge library also mapped to 16/libraries by prepare_assets.py
                targetSub = "libraries";
                leaf = "EncoreUIKit16.dylib";
            }
            if (!targetSub.empty()) {
                std::string outFile = outStageDir + "/" + key + "/" + targetSub + "/" + leaf;
                if (!writeOneFileFromTar(in, outFile, sz, err)) { ok = false; break; }
                if (!skipTarBytes(in, pad, err)) { ok = false; break; }
                continue;
            }
        }
        if (!skipTarBytes(in, sz + pad, err)) { ok = false; break; }
    }
    fclose(in);
    if (!ok) return false;

    // Required file checks.
    std::string dylib = outStageDir + "/" + key + "/libraries/EncoreApps16.dylib";
    struct stat st{};
    if (stat(dylib.c_str(), &st) != 0 || st.st_size < 1000000) {
        err = "提取结果缺少有效的 EncoreApps16.dylib"; return false;
    }
    FILE *f = fopen(dylib.c_str(), "rb");
    if (!f) { err = "无法读取 EncoreApps16.dylib"; return false; }
    unsigned char magic[4] = {};
    size_t mr = fread(magic, 1, 4, f);
    fclose(f);
    if (mr != 4 || !((magic[0] == 0xcf && magic[1] == 0xfa && magic[2] == 0xed && magic[3] == 0xfe) ||
                     (magic[0] == 0xca && magic[1] == 0xfe && magic[2] == 0xba && magic[3] == 0xbe))) {
        err = "EncoreApps16.dylib 不是有效的 Mach-O"; return false;
    }
    const char *cfgNames[] = { "forced.txt", "split-overlays.txt", "catalog.tsv" };
    for (const char *cn : cfgNames) {
        std::string cp = outStageDir + "/" + key + "/config/" + cn;
        if (stat(cp.c_str(), &st) != 0) { err = std::string("提取结果缺少配置 ") + cn; return false; }
        if (std::string(cn) == "forced.txt" && st.st_size == 0) { err = "forced.txt 为空"; return false; }
    }
    return true;
}

} // namespace eu
// === EU_CORE_END ===

// --- Streaming deb downloader delegates (0.3.9: real-time progress + stall watchdog + parallel ranges) ---

@interface EUPartState : NSObject <NSURLSessionDataDelegate>
@property (nonatomic, strong) NSMutableData *buf;
@property (nonatomic, strong) NSError *err;
@property (nonatomic, assign) NSInteger statusCode;
@property (nonatomic, assign) int64_t rangeTotal;
@property (nonatomic, assign) BOOL finished;
@property (nonatomic, assign) BOOL probeOnly;
@property (nonatomic, copy) void (^onData)(NSUInteger n);
@end

@implementation EUPartState
- (instancetype)init {
    self = [super init];
    if (self) {
        _buf = [NSMutableData data];
        _rangeTotal = 0;
        _statusCode = 0;
        _finished = NO;
        _probeOnly = NO;
        _err = nil;
    }
    return self;
}

- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task didReceiveResponse:(NSURLResponse *)response completionHandler:(void (^)(NSURLSessionResponseDisposition))completionHandler {
    int64_t total = 0;
    NSInteger sc = 0;
    if ([response isKindOfClass:[NSHTTPURLResponse class]]) {
        NSHTTPURLResponse *hr = (NSHTTPURLResponse *)response;
        sc = hr.statusCode;
        NSString *cr = hr.allHeaderFields[@"Content-Range"] ?: hr.allHeaderFields[@"content-range"];
        if (cr.length) {
            NSRange r = [cr rangeOfString:@"/"];
            if (r.location != NSNotFound) {
                total = [[cr substringFromIndex:r.location + 1] longLongValue];
            }
        }
        if (total <= 0 && response.expectedContentLength > 0) total = response.expectedContentLength;
    } else if (response.expectedContentLength > 0) {
        total = response.expectedContentLength;
    }
    @synchronized (self) {
        self.statusCode = sc;
        if (total > 0) self.rangeTotal = total;
        if (self.probeOnly) {
            self.finished = YES;
        }
    }
    if (self.probeOnly) {
        completionHandler(NSURLSessionResponseCancel);
        return;
    }
    completionHandler(NSURLSessionResponseAllow);
}

- (void)URLSession:(NSURLSession *)session dataTask:(NSURLSessionDataTask *)dataTask didReceiveData:(NSData *)data {
    if (data.length == 0) return;
    @synchronized (self) {
        if (self.finished) return;
        [self.buf appendData:data];
    }
    if (self.onData) self.onData(data.length);
}

- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task didCompleteWithError:(NSError *)error {
    @synchronized (self) {
        if (!self.finished) {
            self.finished = YES;
            self.err = error;
        }
    }
}
@end

@interface EUDLBox : NSObject {
@public
    uint64_t received;
    double lastMs;
    double startMs;
}
@end

@implementation EUDLBox
@end

namespace {

static double monotonicMs(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1000000.0;
}

static void throwComp(NSString *msg) {
    TraceLog(@"[ComponentUpdater] [ERROR] %@", msg);
    @throw [NSException exceptionWithName:@"ComponentUpdateError" reason:msg userInfo:nil];
}

static BOOL tryDecodeXZ(NSString *src, NSString *dst, uint64_t maxBytes, NSString **errOut) {
    FILE *in = fopen(src.UTF8String, "rb");
    if (!in) { if (errOut) *errOut = @"无法读取待解压组件文件"; return NO; }
    if (access(dst.UTF8String, F_OK) == 0) unlink(dst.UTF8String);
    FILE *out = fopen(dst.UTF8String, "wb");
    if (!out) { fclose(in); if (errOut) *errOut = @"无法创建临时解压文件"; return NO; }

    compression_stream stream{};
    if (compression_stream_init(&stream, COMPRESSION_STREAM_DECODE, COMPRESSION_LZMA) != COMPRESSION_STATUS_OK) {
        fclose(in); fclose(out);
        if (errOut) *errOut = @"无法初始化 LZMA 解码器";
        return NO;
    }
    const size_t cap = 256 << 10;
    uint8_t *inBuf = (uint8_t *)malloc(cap);
    uint8_t *outBuf = (uint8_t *)malloc(cap);
    uint64_t total = 0;
    bool eof = false;
    NSString *errMsg = nil;

    while (true) {
        if (stream.src_size == 0 && !eof) {
            size_t r = fread(inBuf, 1, cap, in);
            if (r == 0) {
                if (ferror(in)) { errMsg = @"读取压缩组件失败"; break; }
                eof = true;
            } else {
                stream.src_ptr = inBuf;
                stream.src_size = (uint32_t)r;
            }
        }
        stream.dst_ptr = outBuf;
        stream.dst_size = (uint32_t)cap;
        int flags = eof ? COMPRESSION_STREAM_FINALIZE : 0;
        int st = compression_stream_process(&stream, flags);
        if (st == COMPRESSION_STATUS_ERROR) { errMsg = @"组件 LZMA 解压损坏"; break; }
        size_t written = cap - stream.dst_size;
        if (written) {
            if (fwrite(outBuf, 1, written, out) != written) { errMsg = @"写入解压文件失败"; break; }
            total += written;
            if (total > maxBytes) { errMsg = @"解压数据超出安全大小上限"; break; }
        }
        if (st == COMPRESSION_STATUS_END) break;
        if (eof && stream.src_size == 0 && st == COMPRESSION_STATUS_OK) break;
    }
    compression_stream_destroy(&stream);
    free(inBuf); free(outBuf);
    fclose(in); fclose(out);
    if (errMsg) {
        if (errOut) *errOut = errMsg;
        return NO;
    }
    return YES;
}

static NSString *sha256Data(NSData *data) {
    unsigned char h[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(data.bytes, (CC_LONG)data.length, h);
    NSMutableString *s = [NSMutableString stringWithCapacity:64];
    for (int i = 0; i < 32; i++) [s appendFormat:@"%02x", h[i]];
    return s;
}

static NSData *httpGetData(NSString *urlString, NSTimeInterval timeout, NSString **errOut) {
    NSURL *url = [NSURL URLWithString:urlString];
    if (!url) { if (errOut) *errOut = @"下载地址无效"; return nil; }
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url
                                                       cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                   timeoutInterval:timeout];
    [req setValue:@"EncoreIPA-ComponentUpdater" forHTTPHeaderField:@"User-Agent"];

    NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    cfg.timeoutIntervalForRequest = timeout;
    cfg.timeoutIntervalForResource = timeout + 20;
    NSOperationQueue *q = [[NSOperationQueue alloc] init];
    q.maxConcurrentOperationCount = 2;
    NSURLSession *session = [NSURLSession sessionWithConfiguration:cfg delegate:nil delegateQueue:q];

    __block NSData *outData = nil;
    __block NSInteger statusCode = 0;
    __block NSError *taskErr = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    NSURLSessionDataTask *task = [session dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        outData = data;
        if ([resp isKindOfClass:[NSHTTPURLResponse class]]) statusCode = ((NSHTTPURLResponse *)resp).statusCode;
        taskErr = err;
        dispatch_semaphore_signal(sem);
    }];
    [task resume];
    long timedOut = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)((timeout + 10) * NSEC_PER_SEC)));
    [session invalidateAndCancel];
    [task cancel];

    if (timedOut != 0) {
        if (errOut) *errOut = [NSString stringWithFormat:@"请求超时（%@）", urlString.lastPathComponent];
        return nil;
    }
    if (taskErr || statusCode != 200 || !outData.length) {
        if (errOut) *errOut = taskErr ? [taskErr localizedDescription] : [NSString stringWithFormat:@"HTTP %ld", (long)statusCode];
        return nil;
    }
    return outData;
}

// Runs one or more NSURLSessionDataTask requests concurrently, streaming into each EUPartState buffer.
// Exits early when: all finished, total elapsed > maxTotalSec, or no bytes arrived for stallSec seconds.
// Returns YES only when all tasks finished cleanly (or finished via server end) without timeout/stall/network error.
static BOOL runStreamingBatch(NSURL *url, NSArray<NSURLRequest *> *reqs, NSArray<EUPartState *> *recvs,
    double expectedTotal, double maxTotalSec, double stallSec, BOOL expect206,
    void (^onProgress)(double gotBytes, double totalBytes, double speedBps), NSString **errOut) {
    EUDLBox *box = [[EUDLBox alloc] init];
    box->received = 0;
    box->lastMs = monotonicMs();
    box->startMs = box->lastMs;

    for (EUPartState *r in recvs) {
        r.onData = ^(NSUInteger n) {
            @synchronized (box) {
                box->received += (uint64_t)n;
                box->lastMs = monotonicMs();
            }
        };
    }

    NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    cfg.timeoutIntervalForRequest = stallSec + 8.0;
    cfg.timeoutIntervalForResource = maxTotalSec + 15.0;
    cfg.HTTPMaximumConnectionsPerHost = 8;
    // Each part gets its own NSURLSession so its delegate streams bytes into that part's own buffer.
    NSMutableArray<NSURLSession *> *sessions = [NSMutableArray array];
    NSMutableArray<NSURLSessionDataTask *> *tasks = [NSMutableArray array];
    for (NSUInteger i = 0; i < reqs.count; i++) {
        NSOperationQueue *pq = [[NSOperationQueue alloc] init];
        pq.maxConcurrentOperationCount = 2;
        NSURLSession *s = [NSURLSession sessionWithConfiguration:cfg delegate:recvs[i] delegateQueue:pq];
        [sessions addObject:s];
        NSURLSessionDataTask *t = [s dataTaskWithRequest:reqs[i]];
        [tasks addObject:t];
    }
    for (NSURLSessionDataTask *t in tasks) [t resume];

    BOOL allDone = NO;
    NSString *failMsg = nil;

    while (true) {
        usleep(250 * 1000); // 0.25s tick
        double now = monotonicMs();
        uint64_t got = 0;
        double last = now;
        double start = now;
        @synchronized (box) {
            got = box->received;
            last = box->lastMs;
            start = box->startMs;
        }
        double elapsed = (now - start) / 1000.0;
        double speed = elapsed > 0.25 ? ((double)got / elapsed) : 0.0;
        if (onProgress) onProgress((double)got, expectedTotal, speed);

        NSUInteger doneCount = 0;
        for (EUPartState *r in recvs) {
            @synchronized (r) {
                if (r.finished) doneCount++;
            }
        }
        if (doneCount == recvs.count) { allDone = YES; break; }

        if ((now - start) > maxTotalSec * 1000.0) {
            failMsg = [NSString stringWithFormat:@"下载超过 %.0f 秒上限", maxTotalSec];
            break;
        }
        if ((now - last) > stallSec * 1000.0) {
            failMsg = [NSString stringWithFormat:@"网络超过 %.0f 秒无新数据", stallSec];
            break;
        }
    }

    if (onProgress) {
        uint64_t got = 0; double start = 0;
        @synchronized (box) { got = box->received; start = box->startMs; }
        double elapsed = (monotonicMs() - start) / 1000.0;
        onProgress((double)got, expectedTotal, elapsed > 0.05 ? ((double)got / elapsed) : 0.0);
    }

    for (NSURLSession *s in sessions) [s invalidateAndCancel];
    for (EUPartState *r in recvs) { @synchronized (r) { r.onData = nil; } }

    if (!allDone) {
        if (errOut) *errOut = failMsg ?: @"下载未完成";
        return NO;
    }

    // All tasks finished; validate status codes and errors.
    for (NSUInteger i = 0; i < recvs.count; i++) {
        EUPartState *r = recvs[i];
        NSInteger sc = 0; NSError *e = nil; NSUInteger blen = 0;
        @synchronized (r) { sc = r.statusCode; e = r.err; blen = r.buf.length; }
        if (expect206 && sc != 206) {
            if (errOut) *errOut = [NSString stringWithFormat:@"服务器未按分段返回（HTTP %ld）", (long)sc];
            return NO;
        }
        if (!expect206 && sc != 200 && sc != 206) {
            if (errOut) *errOut = [NSString stringWithFormat:@"HTTP %ld", (long)sc];
            return NO;
        }
        if (e && e.code != NSURLErrorCancelled) {
            if (errOut) *errOut = [e localizedDescription] ?: @"网络连接错误";
            return NO;
        }
        if (blen == 0) {
            if (errOut) *errOut = @"下载内容为空";
            return NO;
        }
    }
    return YES;
}

static NSData *httpDownloadWithProgress(NSString *urlString, double maxTotalSec, double stallSec,
    void (^onProgress)(double gotBytes, double totalBytes, double speedBps), NSString **errOut) {
    double overallStart = monotonicMs();
    NSURL *url = [NSURL URLWithString:urlString];
    if (!url) { if (errOut) *errOut = @"下载地址无效"; return nil; }

    // Phase A: tiny Range probe (bytes=0-0) to learn total size and Range support quickly.
    NSMutableURLRequest *preq = [NSMutableURLRequest requestWithURL:url
                                                       cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                   timeoutInterval:10.0];
    [preq setValue:@"bytes=0-0" forHTTPHeaderField:@"Range"];
    [preq setValue:@"EncoreIPA-ComponentUpdater" forHTTPHeaderField:@"User-Agent"];

    EUPartState *precv = [[EUPartState alloc] init];
    precv.probeOnly = YES;
    NSURLSessionConfiguration *pcfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    pcfg.timeoutIntervalForRequest = 10.0;
    pcfg.timeoutIntervalForResource = 12.0;
    NSOperationQueue *pq = [[NSOperationQueue alloc] init];
    pq.maxConcurrentOperationCount = 2;
    NSURLSession *psession = [NSURLSession sessionWithConfiguration:pcfg delegate:precv delegateQueue:pq];
    [[psession dataTaskWithRequest:preq] resume];

    double ps = monotonicMs();
    while (monotonicMs() - ps < 12000.0) {
        @synchronized (precv) { if (precv.finished) break; }
        usleep(80 * 1000);
    }
    [psession invalidateAndCancel];

    int64_t total = 0;
    BOOL rangeOK = NO;
    @synchronized (precv) {
        total = precv.rangeTotal;
        rangeOK = (precv.statusCode == 206 && total > 0);
    }
    double expectedTotal = total > 0 ? (double)total : 0.0;

    // Phase B1: parallel range download when server supports byte ranges.
    if (rangeOK && total > 0) {
        NSUInteger nSeg = 4;
        if (total < (2LL << 20)) nSeg = 2;
        if (total < (512LL << 10)) nSeg = 1;
        if (nSeg > 1) {
            NSMutableArray<NSURLRequest *> *reqs = [NSMutableArray array];
            NSMutableArray<EUPartState *> *recvs = [NSMutableArray array];
            for (NSUInteger i = 0; i < nSeg; i++) {
                int64_t start = (int64_t)((__int128)total * (__int128)i / (__int128)nSeg);
                int64_t end = (int64_t)((__int128)total * (__int128)(i + 1) / (__int128)nSeg) - 1;
                NSMutableURLRequest *r = [NSMutableURLRequest requestWithURL:url
                                                                 cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                             timeoutInterval:stallSec + 8.0];
                [r setValue:[NSString stringWithFormat:@"bytes=%lld-%lld", start, end] forHTTPHeaderField:@"Range"];
                [r setValue:@"EncoreIPA-ComponentUpdater" forHTTPHeaderField:@"User-Agent"];
                [reqs addObject:r];
                [recvs addObject:[[EUPartState alloc] init]];
            }
            NSString *bErr = nil;
            double remB1 = maxTotalSec - (monotonicMs() - overallStart) / 1000.0;
            if (remB1 < 5.0) remB1 = 5.0;
            BOOL ok = runStreamingBatch(url, reqs, recvs, expectedTotal, remB1, stallSec, YES, onProgress, &bErr);
            if (ok) {
                NSMutableData *merged = [NSMutableData data];
                BOOL lenOk = YES;
                for (NSUInteger i = 0; i < recvs.count; i++) {
                    int64_t start = (int64_t)((__int128)total * (__int128)i / (__int128)nSeg);
                    int64_t end = (int64_t)((__int128)total * (__int128)(i + 1) / (__int128)nSeg) - 1;
                    NSUInteger expectLen = (NSUInteger)(end - start + 1);
                    NSData *part = nil;
                    @synchronized (recvs[i]) { part = [NSData dataWithData:recvs[i].buf]; }
                    if (part.length != expectLen) lenOk = NO;
                    [merged appendData:part];
                }
                if (lenOk && (int64_t)merged.length == total) {
                    TraceLog(@"分段并发下载完成：%ld 字节（%lu 段）", (long)total, (unsigned long)nSeg);
                    return merged;
                }
            }
            TraceLog(@"分段并发下载未完成（%@），检查剩余预算决定是否改用单连接", bErr ?: @"分段长度校验不符");
        }
    }

    // Phase B2: single connection streaming fallback, bounded by the remaining shared time budget.
    double remS = maxTotalSec - (monotonicMs() - overallStart) / 1000.0;
    if (remS < 6.0) {
        if (errOut) *errOut = @"下载总耗时已达上限，自动使用本机组件";
        return nil;
    }
    NSMutableURLRequest *sreq = [NSMutableURLRequest requestWithURL:url
                                                       cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                   timeoutInterval:stallSec + 8.0];
    [sreq setValue:@"EncoreIPA-ComponentUpdater" forHTTPHeaderField:@"User-Agent"];
    EUPartState *srecv = [[EUPartState alloc] init];
    NSString *sErr = nil;
    BOOL okS = runStreamingBatch(url, @[sreq], @[srecv], expectedTotal, remS, stallSec, NO, onProgress, &sErr);
    if (!okS) {
        if (errOut) *errOut = sErr ?: @"下载失败";
        return nil;
    }
    NSData *out = nil;
    @synchronized (srecv) { out = [NSData dataWithData:srecv.buf]; }
    if (out.length == 0) { if (errOut) *errOut = @"下载结果为空"; return nil; }
    return out;
}

struct OnlineEntry {
    std::string version;
    std::string filename;
    std::string sha256;
};

static std::vector<OnlineEntry> parsePackages(NSString *text) {
    std::vector<OnlineEntry> result;
    if (!text) return result;
    std::string t = text.UTF8String ? text.UTF8String : "";
    // Normalize CRLF.
    std::string norm;
    norm.reserve(t.size());
    for (size_t i = 0; i < t.size(); i++) if (t[i] != '\r') norm.push_back(t[i]);

    std::vector<std::string> blocks;
    size_t pos = 0;
    while (pos < norm.size()) {
        size_t nl = norm.find("\n\n", pos);
        std::string b = (nl == std::string::npos) ? norm.substr(pos) : norm.substr(pos, nl - pos);
        blocks.push_back(b);
        if (nl == std::string::npos) break;
        pos = nl + 2;
    }
    for (const auto &b : blocks) {
        if (b.empty()) continue;
        std::map<std::string, std::string> kv;
        std::stringstream ss(b);
        std::string line;
        while (std::getline(ss, line)) {
            size_t colon = line.find(':');
            if (colon == std::string::npos) continue;
            std::string k = line.substr(0, colon);
            std::string v = line.substr(colon + 1);
            while (!v.empty() && (v[0] == ' ' || v[0] == '\t')) v.erase(v.begin());
            kv[k] = v;
        }
        if (kv["Package"] != "dev.px86.encore-lite") continue;
        if (kv["Architecture"] != "iphoneos-arm64") continue;
        if (kv["Version"].empty() || kv["Filename"].empty() || kv["SHA256"].empty()) continue;
        const std::string &fn = kv["Filename"];
        if (fn.rfind("debs/", 0) != 0 || fn.find("..") != std::string::npos) continue;
        OnlineEntry e;
        e.version = kv["Version"];
        e.filename = fn;
        e.sha256 = kv["SHA256"];
        result.push_back(e);
    }
    return result;
}

static BOOL fileExists(NSString *p) {
    return [[NSFileManager defaultManager] fileExistsAtPath:p];
}

static BOOL isValidLibraryDir(NSString *assetsDir) {
    NSString *dylib = [assetsDir stringByAppendingPathComponent:@"libraries/EncoreApps16.dylib"];
    NSString *forced = [assetsDir stringByAppendingPathComponent:@"config/forced.txt"];
    NSDictionary *attr = [[NSFileManager defaultManager] attributesOfItemAtPath:dylib error:nil];
    if (!attr || [attr[NSFileSize] unsignedLongLongValue] < 1000000) return NO;
    return fileExists(forced);
}

} // namespace

NSDictionary<NSString *, NSString *> *EUResolveComponentAssets(NSString *key,
    void (^progress)(NSString *step, double fraction)) {
    NSFileManager *fm = NSFileManager.defaultManager;
    if (!key.length) throwComp(@"组件目录名为空");

    // 1. Built-in baseline.
    NSString *jsonPath = [[NSBundle mainBundle] pathForResource:@"Components" ofType:@"json"];
    NSString *xzPath = [[NSBundle mainBundle] pathForResource:@"Components" ofType:@"xz"];
    if (!jsonPath || !xzPath) throwComp(@"应用缺少内置兼容组件文件");
    NSDictionary *manifest = [NSJSONSerialization JSONObjectWithData:[NSData dataWithContentsOfFile:jsonPath] options:0 error:nil];
    if (!manifest) throwComp(@"内置兼容组件清单损坏");
    NSString *builtinVer = [manifest[@"package_version"] description] ?: @"0.0.0";
    NSString *expectedHash = [manifest[@"components_hash"] description] ?: @"";
    uint64_t archiveSize = [manifest[@"archive_size"] unsignedLongLongValue];

    // 2. Persistent component store.
    NSString *appSupport = [NSSearchPathForDirectoriesInDomains(NSApplicationSupportDirectory, NSUserDomainMask, YES) firstObject];
    NSString *rootDir = [appSupport stringByAppendingPathComponent:@"EncoreComponents"];
    if (![fm createDirectoryAtPath:rootDir withIntermediateDirectories:YES attributes:nil error:nil])
        throwComp(@"无法创建组件缓存目录");

    // Verify built-in Components.xz integrity once per app launch (cheap, sha256 of 78MB ~0.2s).
    std::string xzHash = zipio::sha256Hex(xzPath.UTF8String);
    if (expectedHash.length && xzHash != expectedHash.UTF8String)
        throwComp(@"内置兼容组件包校验失败（文件不完整）");

    // Unpack built-in <key> once and reuse.
    NSString *builtinRoot = [rootDir stringByAppendingPathComponent:[NSString stringWithFormat:@"builtin_%@", builtinVer]];
    NSString *builtinAssets = [builtinRoot stringByAppendingPathComponent:key];
    if (!isValidLibraryDir(builtinAssets)) {
        progress ? progress([NSString stringWithFormat:@"首次解压内置官方组件 %@…", builtinVer], 0.04) : (void)0;
        TraceLog(@"首次解压内置组件 version=%@ key=%@", builtinVer, key);
        NSString *tmpRoot = [rootDir stringByAppendingPathComponent:[NSString stringWithFormat:@"tmp_builtin_%@", NSUUID.UUID.UUIDString]];
        [fm createDirectoryAtPath:tmpRoot withIntermediateDirectories:YES attributes:nil error:nil];
        NSString *zipTmp = [tmpRoot stringByAppendingPathComponent:@"c.zip"];
        NSString *xzErr = nil;
        BOOL okXZ = tryDecodeXZ(xzPath, zipTmp, archiveSize > 0 ? archiveSize : (256ULL << 20), &xzErr);
        if (!okXZ) { [fm removeItemAtPath:tmpRoot error:nil]; throwComp(xzErr ?: @"内置组件解压失败"); }
        std::string unpackErr;
        try {
            zipio::extractPrefix(zipTmp.UTF8String, [key stringByAppendingString:@"/"].UTF8String, tmpRoot.UTF8String);
        } catch (const std::exception &e) {
            unpackErr = e.what();
        } catch (...) {
            unpackErr = "unknown zip extract error";
        }
        [fm removeItemAtPath:zipTmp error:nil];
        if (!unpackErr.empty() || !isValidLibraryDir([tmpRoot stringByAppendingPathComponent:key])) {
            [fm removeItemAtPath:tmpRoot error:nil];
            throwComp([NSString stringWithFormat:@"内置组件解包失败: %s", unpackErr.c_str()]);
        }
        [fm removeItemAtPath:builtinRoot error:nil];
        if (![fm moveItemAtPath:tmpRoot toPath:builtinRoot error:nil]) {
            [fm removeItemAtPath:tmpRoot error:nil];
            throwComp(@"保存内置组件缓存失败");
        }
    }

    // Online component update check disabled (fixed offline build): always use verified built-in components,
    // never contact repo.px86.dev and never pick cached online v* directories over the verified built-in set.
    if (YES) {
        TraceLog(@"在线组件更新检测已关闭，固定使用内置官方组件 %@，目录 %@", builtinVer, builtinAssets);
        progress ? progress([NSString stringWithFormat:@"使用内置官方组件 %@（已关闭在线更新）", builtinVer], 0.07) : (void)0;
        return @{
            @"assets": builtinAssets,
            @"version": builtinVer,
            @"source": @"内置官方组件（离线固定）",
            @"builtinVersion": builtinVer,
        };
    }

    // 3. Collect all locally available versions (built-in + previously downloaded online versions).
    struct LocalCand { std::string ver; NSString *dir; NSString *assets; std::string source; };
    std::vector<LocalCand> cands;
    cands.push_back({ builtinVer.UTF8String, builtinRoot, builtinAssets, "内置官方组件" });

    NSArray<NSString *> *subs = [fm contentsOfDirectoryAtPath:rootDir error:nil];
    for (NSString *name in subs) {
        if (![name hasPrefix:@"v"]) continue;
        NSString *ver = [name substringFromIndex:1];
        NSString *dir = [rootDir stringByAppendingPathComponent:name];
        NSString *assets = [dir stringByAppendingPathComponent:key];
        if (isValidLibraryDir(assets)) {
            cands.push_back({ ver.UTF8String, dir, assets, "本机已存最新组件" });
        }
    }
    size_t bestIdx = 0;
    for (size_t i = 1; i < cands.size(); i++) {
        if (eu::compareVersions(cands[i].ver, cands[bestIdx].ver) > 0) bestIdx = i;
    }
    LocalCand chosen = cands[bestIdx];
    std::string usedSource = chosen.source;
    NSString *onlineNote = nil;

    // 4. Online check against official repo (non-blocking on failure).
    progress ? progress([NSString stringWithFormat:@"检查官方组件更新（当前本机最新 %s）…", chosen.ver.c_str()], 0.05) : (void)0;
    TraceLog(@"在线检查官方组件源 https://repo.px86.dev/Packages （本地最佳版本 %s）", chosen.ver.c_str());
    @try {
        NSString *netErr = nil;
        NSData *pkgData = httpGetData(@"https://repo.px86.dev/Packages", 12.0, &netErr);
        if (!pkgData) {
            TraceLog(@"在线检查官方源未完成：%@，继续使用本机最新组件 %s", netErr ?: @"未知错误", chosen.ver.c_str());
            onlineNote = netErr ?: @"网络连接失败";
        } else {
            NSString *text = [[NSString alloc] initWithData:pkgData encoding:NSUTF8StringEncoding];
            auto entries = parsePackages(text);
            OnlineEntry bestOnline{};
            bool hasOnline = false;
            for (const auto &e : entries) {
                if (!hasOnline || eu::compareVersions(e.version, bestOnline.version) > 0) {
                    bestOnline = e; hasOnline = true;
                }
            }
            if (!hasOnline) {
                TraceLog(@"Packages 列表未解析到官方组件包，继续使用本机最新组件");
                onlineNote = @"源列表解析为空";
            } else {
                TraceLog(@"官方源最新版本=%s，本机最佳版本=%s", bestOnline.version.c_str(), chosen.ver.c_str());
                if (eu::compareVersions(bestOnline.version, chosen.ver) <= 0) {
                    progress ? progress([NSString stringWithFormat:@"官方组件已是最新（%s）", chosen.ver.c_str()], 0.07) : (void)0;
                } else {
                    NSString *verNS = @(bestOnline.version.c_str());
                    progress ? progress([NSString stringWithFormat:@"发现官方最新组件 %@，正在下载（慢网将自动回退）…", verNS], 0.06) : (void)0;
                    NSString *dlUrl = [@"https://repo.px86.dev/" stringByAppendingString:@(bestOnline.filename.c_str())];
                    TraceLog(@"开始下载官方组件 deb（4段并发Range + 15秒无数据自动跳过 + 90秒总上限）：%@", dlUrl);
                    __block double lastDlLogSec = -10.0;
                    double dlStartWall = [[NSDate date] timeIntervalSince1970];
                    NSData *debData = httpDownloadWithProgress(dlUrl, 90.0, 15.0, ^(double gotBytes, double totalBytes, double speedBps) {
                        double elapsed = [[NSDate date] timeIntervalSince1970] - dlStartWall;
                        double gMB = gotBytes / (1024.0 * 1024.0);
                        double tMB = (totalBytes > 0 ? totalBytes : 10978316.0) / (1024.0 * 1024.0);
                        double kbs = speedBps / 1024.0;
                        NSString *stepMsg = totalBytes > 0
                            ? [NSString stringWithFormat:@"下载官方组件 %@：%.2f / %.2f MB（%.0f KB/s）", verNS, gMB, tMB, kbs]
                            : [NSString stringWithFormat:@"下载官方组件 %@：已收 %.2f MB（%.0f KB/s）", verNS, gMB, kbs];
                        double frac = totalBytes > 0 ? (0.06 + 0.02 * MIN(1.0, gotBytes / totalBytes)) : 0.065;
                        progress ? progress(stepMsg, frac) : (void)0;
                        if (elapsed - lastDlLogSec >= 3.0 || gotBytes >= totalBytes) {
                            lastDlLogSec = elapsed;
                            TraceLog(@"组件下载进度：%.2f/%.2f MB，均速 %.0f KB/s，已用时 %.1f 秒", gMB, tMB, kbs, elapsed);
                        }
                    }, &netErr);
                    if (!debData) {
                        TraceLog(@"下载官方新版组件未完成：%@，自动回退本机最新组件 %s 继续转换（不阻断）", netErr ?: @"未知原因", chosen.ver.c_str());
                        progress ? progress([NSString stringWithFormat:@"已自动跳过在线更新，使用本机最新组件 %s 继续…", chosen.ver.c_str()], 0.08) : (void)0;
                        onlineNote = netErr ?: @"下载超时，已回退";
                    } else {
                        NSString *actualSha = sha256Data(debData);
                        BOOL shaOk = ([actualSha compare:@(bestOnline.sha256.c_str()) options:NSCaseInsensitiveSearch] == NSOrderedSame);
                        if (!shaOk) {
                            TraceLog(@"新版组件 SHA256 校验不一致（实际 %@，期望 %s），放弃本次更新", actualSha, bestOnline.sha256.c_str());
                            onlineNote = @"下载包哈希校验不一致";
                        } else {
                            NSString *workTmp = [rootDir stringByAppendingPathComponent:[NSString stringWithFormat:@"dl_%@", NSUUID.UUID.UUIDString]];
                            [fm createDirectoryAtPath:workTmp withIntermediateDirectories:YES attributes:nil error:nil];
                            NSString *debPath = [workTmp stringByAppendingPathComponent:@"pkg.deb"];
                            [debData writeToFile:debPath atomically:YES];
                            std::string errC;
                            bool okDeb = eu::extractArMember(debPath.UTF8String, "data.tar.xz",
                                [workTmp stringByAppendingPathComponent:@"data.tar.xz"].UTF8String, errC);
                            NSString *tarPath = [workTmp stringByAppendingPathComponent:@"data.tar"];
                            if (okDeb) {
                                NSString *xzErr2 = nil;
                                if (!tryDecodeXZ([workTmp stringByAppendingPathComponent:@"data.tar.xz"], tarPath, 768ULL << 20, &xzErr2)) {
                                    okDeb = false;
                                    errC = (xzErr2 ?: @"解压 data.tar.xz 失败").UTF8String;
                                }
                            }
                            NSString *stageDir = [workTmp stringByAppendingPathComponent:@"stage"];
                            [fm createDirectoryAtPath:stageDir withIntermediateDirectories:YES attributes:nil error:nil];
                            if (okDeb && !eu::extractOfficialTar(tarPath.UTF8String, key.UTF8String, stageDir.UTF8String, errC)) {
                                okDeb = false;
                            }
                            // Move stage into rootDir/v<version> atomically (clean target first).
                            NSString *finalRoot = [rootDir stringByAppendingPathComponent:[NSString stringWithFormat:@"v%@", verNS]];
                            NSString *finalAssets = [finalRoot stringByAppendingPathComponent:key];
                            BOOL usable = NO;
                            if (okDeb && isValidLibraryDir([stageDir stringByAppendingPathComponent:key])) {
                                [fm removeItemAtPath:finalRoot error:nil];
                                if ([fm moveItemAtPath:stageDir toPath:finalRoot error:nil] && isValidLibraryDir(finalAssets)) {
                                    usable = YES;
                                }
                            }
                            [fm removeItemAtPath:workTmp error:nil];

                            if (usable) {
                                chosen = { bestOnline.version, finalRoot, finalAssets, "在线更新官方组件" };
                                usedSource = chosen.source;
                                TraceLog(@"已下载并启用官方最新组件版本 %s，目录 %@", chosen.ver.c_str(), chosen.assets);
                                progress ? progress([NSString stringWithFormat:@"已启用官方最新组件 %@", verNS], 0.08) : (void)0;
                            } else {
                                TraceLog(@"新版官方组件提取/校验未通过（%s），继续使用本机最新组件 %s", errC.c_str(), chosen.ver.c_str());
                                onlineNote = [NSString stringWithFormat:@"新版解包校验未过：%s", errC.c_str()];
                            }
                        }
                    }
                }
            }
        }
    } @catch (NSException *ex) {
        TraceLog(@"在线组件更新出现异常（已回退本地最新组件）：%@", ex.reason);
    } @catch (...) {
        TraceLog(@"在线组件更新出现未知异常（已回退本地最新组件）");
    }

    // 5. Prune older online cache dirs (keep top 2 newest online versions and never delete chosen.dir).
    NSMutableArray<NSDictionary *> *onlineDirs = [NSMutableArray array];
    for (NSString *name in subs) {
        if (![name hasPrefix:@"v"] || [name hasPrefix:@"v_"]) continue;
        NSString *dir = [rootDir stringByAppendingPathComponent:name];
        BOOL isDir = NO;
        if ([fm fileExistsAtPath:dir isDirectory:&isDir] && isDir) {
            [onlineDirs addObject:@{@"name": name, @"dir": dir, @"ver": [name substringFromIndex:1]}];
        }
    }
    [onlineDirs sortUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
        int c = eu::compareVersions([a[@"ver"] UTF8String], [b[@"ver"] UTF8String]);
        return c > 0 ? NSOrderedAscending : (c < 0 ? NSOrderedDescending : NSOrderedSame);
    }];
    int kept = 0;
    for (NSDictionary *info in onlineDirs) {
        NSString *dir = info[@"dir"];
        if ([dir isEqualToString:chosen.dir]) continue;
        kept++;
        if (kept > 1) { // keep chosen + at most 1 fallback online cache dir
            [fm removeItemAtPath:dir error:nil];
            TraceLog(@"清理旧组件缓存目录 %@", dir.lastPathComponent);
        }
    }

    NSString *sourceLabel = @(usedSource.c_str());
    if (onlineNote) TraceLog(@"组件来源说明：使用 %@（%s），线上最新检查备注=%@", sourceLabel, chosen.ver.c_str(), onlineNote);
    return @{
        @"assets": chosen.assets,
        @"version": @(chosen.ver.c_str()),
        @"source": sourceLabel,
        @"builtinVersion": builtinVer,
    };
}

#import "JobRunner.h"
#import "ELBridge.h"
#import "TraceLog.h"
#import "ComponentUpdater.h"
#include "ZipIO.h"
#import "SignFix.h"
#include "Core/ipa.h"
#include "Core/rewrite.h"
#include <compression.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdlib.h>

namespace {
void fail(NSString *message) {
    NSString *m = message ?: @"处理失败";
    TraceLog(@"[ERROR] %@", m);
    @throw [NSException exceptionWithName:@"EncoreJobError" reason:m userInfo:nil];
}
// Embeds the official compatibility fix dylib (Keychain -34018 + AppGroup container + first-frame recovery)
// into the target app, and adds a strong LC_LOAD_DYLIB so it loads automatically at launch without TrollFools.
NSString *embedOfficialSideLoadFix(NSString *appDir, NSString *executable) {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *src = [[NSBundle mainBundle] pathForResource:@"EncoreSideLoadFix" ofType:@"dylib"];
    if (!src.length || ![fm fileExistsAtPath:src]) fail(@"转换工具内缺少正式修复库 EncoreSideLoadFix.dylib");

    NSString *dstDir = [appDir stringByAppendingPathComponent:@"Frameworks/e"];
    if (![fm createDirectoryAtPath:dstDir withIntermediateDirectories:YES attributes:nil error:nil])
        fail(@"创建 Frameworks/e 失败");
    NSString *dst = [dstDir stringByAppendingPathComponent:@"EncoreSideLoadFix.dylib"];
    [fm removeItemAtPath:dst error:nil];
    if (![fm copyItemAtPath:src toPath:dst error:nil]) fail(@"复制 EncoreSideLoadFix.dylib 到目标应用失败");
    chmod(dst.fileSystemRepresentation, 0755);

    // Enable Files app visibility of Documents/ so user can inspect Documents/EncoreFix/fix_log.txt if needed.
    NSString *plistPath = [appDir stringByAppendingPathComponent:@"Info.plist"];
    NSMutableDictionary *plist = [[NSMutableDictionary alloc] initWithContentsOfFile:plistPath];
    if (plist) {
        plist[@"UIFileSharingEnabled"] = @YES;
        plist[@"LSSupportsOpeningDocumentsInPlace"] = @YES;
        [plist writeToFile:plistPath atomically:YES];
    }

    // Ensure large Bytes allocations (>32MB) can map scratch files on this thread.
    NSString *scratchDir = [NSTemporaryDirectory() stringByAppendingPathComponent:@"EncoreFixScratch"];
    [fm createDirectoryAtPath:scratchDir withIntermediateDirectories:YES attributes:nil error:nil];
    encore_scratch = scratchDir.fileSystemRepresentation;

    NSString *exePath = [appDir stringByAppendingPathComponent:executable];
    NSData *raw = [NSData dataWithContentsOfFile:exePath];
    if (raw.length < 64) { encore_scratch.clear(); fail(@"主程序读取失败，无法写入修复库加载命令"); }

    std::string loadPath = "@loader_path/Frameworks/e/EncoreSideLoadFix.dylib";
    Bytes patched;
    try {
        Bytes input(raw.length);
        memcpy(input.data(), raw.bytes, raw.length);
        patched = ensureMainLoadDylib(std::move(input), loadPath);
    } catch (const std::exception &e) {
        encore_scratch.clear();
        fail([NSString stringWithFormat:@"向主程序写入修复库加载命令失败: %s", e.what()]);
    }
    encore_scratch.clear();

    NSData *outData = [NSData dataWithBytes:patched.data() length:patched.size()];
    if (![outData writeToFile:exePath atomically:YES]) {
        fail(@"写回主程序失败");
    }
    chmod(exePath.fileSystemRepresentation, 0755);

    // Verify LC_LOAD_DYLIB / LC_LOAD_WEAK_DYLIB entry exists in final bytes.
    const uint8_t *p = (const uint8_t *)outData.bytes;
    uint32_t ncmds = 0; memcpy(&ncmds, p + 16, 4);
    size_t off = 32; BOOL found = NO;
    for (uint32_t i = 0; i < ncmds && off + 24 <= outData.length; i++) {
        uint32_t cmd = 0, csz = 0; memcpy(&cmd, p + off, 4); memcpy(&csz, p + off + 4, 4);
        if (csz < 8 || (csz % 8) != 0 || off + csz > outData.length) break;
        if ((cmd == 0xC || cmd == 0x80000018) && csz >= 24) {
            uint32_t noff = 0; memcpy(&noff, p + off + 8, 4);
            if (noff >= 24 && noff < csz && loadPath == (const char *)(p + off + noff)) found = YES;
        }
        off += csz;
    }
    if (!found) fail(@"加载命令写入后校验未通过");
    TraceLog(@"已嵌入正式修复库 Frameworks/e/EncoreSideLoadFix.dylib 并写入强加载命令 (%@)", [NSString stringWithUTF8String:loadPath.c_str()]);
    return @"已内置正式兼容修复（Keychain -34018 / App Group 权限回退 / 首屏自动恢复），无诊断弹窗";
}
void checkOk(BOOL ok, NSError *error, NSString *fallback) {
    if (!ok) fail(error.localizedDescription ?: fallback);
}
bool safeComponent(NSString *name) {
    return name.length > 0 && ![name isEqualToString:@"."] && ![name isEqualToString:@".."] &&
        [name rangeOfString:@"/"].location == NSNotFound &&
        [name rangeOfString:@"\\"].location == NSNotFound;
}
void doZipExtract(const std::string &zipPath, const std::string &prefix, const std::string &dest) {
    TraceLog(@"解压 ZIP 开始");
    try {
        zipio::extractPrefix(zipPath, prefix, dest);
    } catch (const std::exception &e) {
        fail([NSString stringWithFormat:@"解压失败: %s", e.what()]);
    } catch (...) {
        fail(@"解压失败: 未知底层异常");
    }
    TraceLog(@"解压 ZIP 完成");
}
NSString *doSha256(const std::string &path) {
    try {
        return @(zipio::sha256Hex(path).c_str());
    } catch (const std::exception &e) {
        fail([NSString stringWithFormat:@"计算哈希失败: %s", e.what()]);
    } catch (...) {
        fail(@"计算哈希失败");
    }
    return @"";
}
void doVerifyIpa(const std::string &ipa, const std::string &app) {
    TraceLog(@"开始核对输出 IPA 文件清单与 CRC");
    try {
        zipio::verifyIpa(ipa, app);
    } catch (const std::exception &e) {
        fail([NSString stringWithFormat:@"输出包核对失败: %s", e.what()]);
    } catch (...) {
        fail(@"输出包核对失败");
    }
    TraceLog(@"输出 IPA 核对通过");
}

NSURL *scratchRoot() {
    return [[NSURL fileURLWithPath:NSTemporaryDirectory() isDirectory:YES] URLByAppendingPathComponent:@"EncoreJobs" isDirectory:YES];
}
NSURL *resultsRoot() {
    NSURL *caches = [[[NSFileManager defaultManager] URLsForDirectory:NSCachesDirectory inDomains:NSUserDomainMask] firstObject];
    return [caches URLByAppendingPathComponent:@"EncoreExports" isDirectory:YES];
}

void decodeXZ(NSString *src, NSString *dst, uint64_t expected) {
    TraceLog(@"decodeXZ 开始");
    FILE *in = fopen(src.UTF8String, "rb");
    if (!in) fail(@"无法读取内置兼容组件");
    if (access(dst.UTF8String, F_OK) == 0) unlink(dst.UTF8String);
    FILE *out = fopen(dst.UTF8String, "wb");
    if (!out) { fclose(in); fail(@"无法创建临时组件文件"); }

    compression_stream stream{};
    if (compression_stream_init(&stream, COMPRESSION_STREAM_DECODE, COMPRESSION_LZMA) != COMPRESSION_STATUS_OK) {
        fclose(in); fclose(out);
        fail(@"无法初始化 LZMA 解码器");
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
                if (ferror(in)) { errMsg = @"读取兼容组件失败"; break; }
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
        if (st == COMPRESSION_STATUS_ERROR) { errMsg = @"兼容组件 LZMA 解压损坏"; break; }
        size_t written = cap - stream.dst_size;
        if (written) {
            if (fwrite(outBuf, 1, written, out) != written) { errMsg = @"写入组件文件失败"; break; }
            total += written;
            if (total > expected) { errMsg = @"兼容组件解压超出预期大小"; break; }
        }
        if (st == COMPRESSION_STATUS_END) break;
        if (eof && stream.src_size == 0 && st == COMPRESSION_STATUS_OK) break;
    }

    free(inBuf); free(outBuf);
    fclose(in);
    if (errMsg || total != expected || fflush(out) != 0) {
        if (!errMsg) errMsg = [NSString stringWithFormat:@"兼容组件解压不完整 total=%llu", (unsigned long long)total];
        fclose(out);
        unlink(dst.UTF8String);
        compression_stream_destroy(&stream);
        fail(errMsg);
    }
    fclose(out);
    compression_stream_destroy(&stream);
    TraceLog(@"decodeXZ 完成，解压出 %llu 字节", (unsigned long long)total);
}

NSString *readBundleIdOrFail(NSString *app, NSDictionary<NSString *, id> **infoOut) {
    NSData *data = [NSData dataWithContentsOfFile:[app stringByAppendingPathComponent:@"Info.plist"]];
    NSDictionary *info = data ? [NSPropertyListSerialization propertyListWithData:data options:0 format:nil error:nil] : nil;
    if (![info isKindOfClass:NSDictionary.class]) fail([NSString stringWithFormat:@"无法读取 %@ 的 Info.plist", app.lastPathComponent]);
    if (infoOut) *infoOut = info;
    NSString *exe = info[@"CFBundleExecutable"], *bid = info[@"CFBundleIdentifier"];
    if (![exe isKindOfClass:NSString.class] || !safeComponent(exe) ||
        ![bid isKindOfClass:NSString.class] || bid.length == 0)
        fail(@"主程序或 Bundle ID 无效");
    return exe;
}

NSMutableDictionary *prepareApp(NSString *app, uint32_t targetVersion, NSString **exeOut, NSMutableSet<NSString *> *removedOut) {
    TraceLog(@"prepareApp 读取 Info.plist");
    NSDictionary *mainInfo = nil;
    NSString *exe = readBundleIdOrFail(app, &mainInfo);
    NSString *bid = mainInfo[@"CFBundleIdentifier"];
    TraceLog(@"主程序=%@ BundleID=%@", exe, bid);
    NSFileManager *fm = NSFileManager.defaultManager;
    for (NSString *item in @[@"Frameworks/e", @"Frameworks/encore-lite"]) {
        if ([fm fileExistsAtPath:[app stringByAppendingPathComponent:item]])
            fail([NSString stringWithFormat:@"应用已处理过或占用 %@，请使用未处理过的原始 IPA", item]);
    }
    for (NSString *name in @[@"Watch", @"WatchKitSupport2", @"com.apple.WatchPlaceholder"]) {
        NSString *p = [app stringByAppendingPathComponent:name];
        if ([fm fileExistsAtPath:p]) {
            if (![fm removeItemAtPath:p error:nil]) fail([NSString stringWithFormat:@"无法移除 %@", name]);
            [removedOut addObject:name];
        }
    }
    TraceLog(@"调用 ELBridge prepareBundles version=0x%x", targetVersion);
    NSMutableDictionary *details = nil;
    try {
        details = [[ELBridge prepareBundles:app version:targetVersion] mutableCopy];
    } catch (const std::exception &e) {
        fail([NSString stringWithFormat:@"prepareBundles 异常: %s", e.what()]);
    } catch (...) {
        fail(@"prepareBundles 发生未知底层异常");
    }
    if (!details) details = [NSMutableDictionary dictionary];
    TraceLog(@"prepareBundles 返回 error=%@", details[@"error"] ?: @"none");
    if (details[@"error"]) fail(details[@"error"]);
    for (NSString *r in details[@"removed"] ?: @[]) [removedOut addObject:r];

    TraceLog(@"清理签名与描述文件缓存");
    NSMutableArray<NSString *> *stale = [NSMutableArray array];
    NSArray<NSString *> *subs = [fm subpathsOfDirectoryAtPath:app error:nil] ?: @[];
    for (NSString *sub in subs) {
        NSString *leaf = sub.lastPathComponent;
        if ([leaf isEqualToString:@"_CodeSignature"] || [leaf isEqualToString:@"embedded.mobileprovision"] ||
            [leaf isEqualToString:@"SC_Info"] || ([leaf hasPrefix:@"."] && [ELBridge isRootHideMetadata:leaf]))
            [stale addObject:sub];
    }
    NSArray<NSString *> *sortedStale = [stale sortedArrayUsingComparator:^NSComparisonResult(NSString *a, NSString *b) {
        return a.length > b.length ? NSOrderedAscending : (a.length < b.length ? NSOrderedDescending : [a compare:b]);
    }];
    for (NSString *rel in sortedStale) {
        if (![fm removeItemAtPath:[app stringByAppendingPathComponent:rel] error:nil])
            fail([NSString stringWithFormat:@"无法清理 %@ 的签名缓存", rel]);
    }
    details[@"bundle_id"] = bid;
    details[@"removed"] = [removedOut.allObjects sortedArrayUsingSelector:@selector(compare:)];
    details[@"stale_metadata_removed"] = sortedStale;
    if (exeOut) *exeOut = exe;
    TraceLog(@"prepareApp 完成");
    return details;
}
} // namespace

@implementation JobRunner

+ (NSDictionary<NSString *, id> *)inspectDevice {
    return [ELBridge inspectDevice];
}

+ (nullable NSString *)supportedComponentKeyForVersion:(uint32_t)packed {
    return [ELBridge componentKey:packed];
}

+ (NSDictionary<NSString *, id> *)runWithInput:(NSString *)inputPath
                                               progress:(void (^)(NSString *, double))progress {
    @autoreleasepool {
        NSFileManager *fm = NSFileManager.defaultManager;
        NSString *work = [scratchRoot() URLByAppendingPathComponent:NSUUID.UUID.UUIDString].path;
        NSString *exportDir = [[resultsRoot() URLByAppendingPathComponent:NSUUID.UUID.UUIDString] path];
        __block BOOL completed = NO;
        TraceBeginRun();
        TraceLog(@"runWithInput 进入，inputPath=%@", inputPath);

        @try {
            NSError *err = nil;
            [fm createDirectoryAtPath:work withIntermediateDirectories:YES attributes:nil error:&err];
            checkOk(!err, err, @"无法创建处理目录");

            NSString *jsonPath = [[NSBundle mainBundle] pathForResource:@"Components" ofType:@"json"];
            NSString *xzPath = [[NSBundle mainBundle] pathForResource:@"Components" ofType:@"xz"];
            TraceLog(@"jsonPath=%@ xzPath=%@", jsonPath, xzPath);
            if (!jsonPath || !xzPath) fail(@"应用缺少内置兼容组件文件");
            NSDictionary *manifest = [NSJSONSerialization JSONObjectWithData:[NSData dataWithContentsOfFile:jsonPath] options:0 error:&err];
            if (!manifest) fail(@"兼容组件清单损坏");
            NSString *expectedHash = manifest[@"components_hash"];
            uint64_t archiveSize = [manifest[@"archive_size"] unsignedLongLongValue];
            NSArray<NSString *> *componentKeys = manifest[@"component_keys"];
            TraceLog(@"manifest package_version=%@ archiveSize=%llu", manifest[@"package_version"], (unsigned long long)archiveSize);
            if (archiveSize == 0 || archiveSize > (512ULL << 20)) fail([NSString stringWithFormat:@"兼容组件清单大小无效: %llu", (unsigned long long)archiveSize]);

            progress(@"检查本机系统与符号表", 0.02);
            TraceLog(@"开始 inspectDevice (后台线程)");
            NSDictionary *deviceProbe = [ELBridge inspectDevice];
            TraceLog(@"inspectDevice 完成 available=%@", deviceProbe[@"available"]);
            if (![deviceProbe[@"available"] boolValue]) fail(deviceProbe[@"reason"] ?: @"无法读取本机系统符号");
            NSString *version = deviceProbe[@"target"];
            NSString *device = deviceProbe[@"machine"];
            NSString *build = deviceProbe[@"build"];
            uint32_t packed = [ELBridge versionNumber:version];
            TraceLog(@"target version=%@ packed=0x%x", version, packed);
            if (!packed || ![version containsString:@"."]) fail([NSString stringWithFormat:@"无法识别系统版本 %@", version]);
            NSString *key = [ELBridge componentKey:packed];
            if (!key || ![componentKeys containsObject:key])
                fail([NSString stringWithFormat:@"独立 IPA 导出不支持 iOS %@（支持 15.x、16.x 与 17.0～17.3.x）", version]);

            progress([NSString stringWithFormat:@"准备官方兼容组件（组件 %@）", key], 0.05);
            NSDictionary *compInfo = EUResolveComponentAssets(key, ^(NSString *step, double frac) {
                progress(step, frac);
            });
            NSString *assets = compInfo[@"assets"];
            NSString *usedCompVersion = compInfo[@"version"] ?: @"unknown";
            NSString *usedCompSource = compInfo[@"source"] ?: @"内置官方组件";
            struct stat st{};
            if (!assets.length || stat(assets.UTF8String, &st) != 0 || !S_ISDIR(st.st_mode)) fail(@"兼容组件目录不可用");
            TraceLog(@"组件目录就绪 assets=%@ 版本=%@ 来源=%@", assets, usedCompVersion, usedCompSource);

            progress(@"复制所选 IPA", 0.12);
            NSString *inputCopy = [work stringByAppendingPathComponent:@"input.ipa"];
            TraceLog(@"开始复制输入 IPA 到临时目录");
            if (![fm copyItemAtPath:inputPath toPath:inputCopy error:&err]) fail(err.localizedDescription ?: @"无法复制输入 IPA（请确认文件已下载到本机）");
            TraceLog(@"输入 IPA 复制完成，计算 SHA256");
            NSString *inputHash = doSha256(inputCopy.UTF8String);

            progress(@"解压并检查应用目录", 0.18);
            NSString *unpackDir = [work stringByAppendingPathComponent:@"Unpacked"];
            doZipExtract(inputCopy.UTF8String, "Payload/", unpackDir.UTF8String);
            [fm removeItemAtPath:inputCopy error:nil];
            NSString *payloadDir = [unpackDir stringByAppendingPathComponent:@"Payload"];
            NSArray<NSString *> *payloadItems = [fm contentsOfDirectoryAtPath:payloadDir error:&err];
            NSMutableArray<NSString *> *apps = [NSMutableArray array];
            for (NSString *name in payloadItems) if ([name.pathExtension isEqualToString:@"app"]) [apps addObject:name];
            TraceLog(@"Payload 中 .app 数量=%lu", (unsigned long)apps.count);
            if (apps.count != 1) fail(@"需要且仅允许一个 Payload/*.app 应用");

            NSString *appDir = [payloadDir stringByAppendingPathComponent:apps[0]];
            progress(@"检查并调整应用最低系统版本", 0.22);
            NSDictionary<NSString *, NSData *> *origEntMap = collectOriginalEntitlementsWithMobileProvision(appDir);
            TraceLog(@"prepareApp 前已收集/补齐原始 entitlements 文件数=%lu", (unsigned long)origEntMap.count);
            {
                NSDictionary *pi = [NSDictionary dictionaryWithContentsOfFile:[appDir stringByAppendingPathComponent:@"Info.plist"]];
                NSString *mn = pi[@"CFBundleExecutable"];
                NSData *me = origEntMap[mn];
                NSDictionary *md = me ? [NSPropertyListSerialization propertyListWithData:me options:0 format:nil error:nil] : nil;
                TraceLog(@"主程序 entitlements 应用标识 application-identifier=%@ team=%@", md[@"application-identifier"] ?: @"nil", md[@"com.apple.developer.team-identifier"] ?: @"nil");
            }
            NSMutableSet<NSString *> *removed = [NSMutableSet set];
            NSString *executable = nil;
            NSMutableDictionary *appDetails = prepareApp(appDir, packed, &executable, removed);
            appDetails[@"removed"] = removed.allObjects;

            [fm createDirectoryAtPath:exportDir withIntermediateDirectories:YES attributes:nil error:&err];
            checkOk(!err, err, @"无法创建导出目录");
            NSString *inputName = [[inputPath lastPathComponent] stringByDeletingPathExtension];
            NSString *stem = [NSString stringWithFormat:@"%@-Encore-%@", inputName.length > 40 ? [inputName substringToIndex:40] : inputName, version];
            NSString *ipaOut = [exportDir stringByAppendingPathComponent:[stem stringByAppendingString:@".ipa"]];
            NSString *reportOut = [exportDir stringByAppendingPathComponent:[stem stringByAppendingString:@".report.json"]];

            TraceLog(@"重签前 entitlements 映射文件数=%lu", (unsigned long)origEntMap.count);
            TraceLog(@"准备调用 ELBridge processApp，开始重写 Mach-O 与嵌入兼容库");
            __block double lastFrac = 0;
            __block int lastLoggedPct = -1;
            NSDictionary *details = nil;
            try {
            details = [ELBridge processApp:appDir
                                              executable:executable
                                                  assets:assets
                                                 version:packed
                                                  output:ipaOut
                                                progress:^(NSString *step, double fraction) {
                                                    int pct = (int)(fraction * 100);
                                                    if (pct != lastLoggedPct) {
                                                        lastLoggedPct = pct;
                                                        TraceLog(@"[processApp] %d%% %@", pct, step);
                                                    }
                                                    double mapped = 0.23 + fraction * 0.62;
                                                    if (mapped >= lastFrac || mapped >= 0.85) {
                                                        lastFrac = mapped;
                                                        progress(step, mapped);
                                                    }
                                                }];
            } catch (const std::exception &e) {
                fail([NSString stringWithFormat:@"processApp 异常: %s", e.what()]);
            } catch (...) {
                fail(@"processApp 发生未知底层异常");
            }
            TraceLog(@"processApp 返回，error=%@", details[@"error"] ?: @"none");
            if (details[@"error"]) fail(details[@"error"]);

            progress(@"嵌入正式兼容修复（非诊断插件）", 0.86);
            NSString *fixNote = embedOfficialSideLoadFix(appDir, executable);
            NSMutableDictionary *detailsMut = [details mutableCopy];
            detailsMut[@"diag_monitor"] = @"未嵌入任何抓日志诊断插件";
            detailsMut[@"side_load_fix"] = fixNote;
            details = detailsMut;

            progress(@"重建代码签名并重新打包", 0.87);
            NSString *signSummary = nil;
            BOOL signOK = SignFixMachOFilesInDirectory(appDir, origEntMap, &signSummary);
            TraceLog(@"%@", signSummary ?: @"签名重建完成");
            if (!signOK) fail(signSummary ?: @"部分二进制签名重建失败");
            {
                NSString *repacked = [exportDir stringByAppendingPathComponent:@"repacked.ipa"];
                try {
                    encore_write_ipa(appDir.fileSystemRepresentation, repacked.UTF8String);
                } catch (const std::exception &e) {
                    fail([NSString stringWithFormat:@"重打包 IPA 失败: %s", e.what()]);
                }
                [fm removeItemAtPath:ipaOut error:nil];
                if (![fm moveItemAtPath:repacked toPath:ipaOut error:nil]) fail(@"替换最终 IPA 失败");
            }
            progress(@"核对输出文件与 CRC", 0.90);
            doVerifyIpa(ipaOut.UTF8String, appDir.UTF8String);
            TraceLog(@"计算输出 IPA SHA256");
            NSString *outHash = doSha256(ipaOut.UTF8String);

            NSMutableDictionary *report = [details mutableCopy];
            report[@"input"] = [inputPath lastPathComponent];
            report[@"input_sha256"] = inputHash;
            report[@"output_sha256"] = outHash;
            report[@"target"] = version;
            report[@"build"] = build;
            report[@"device"] = device;
            report[@"package_version"] = usedCompVersion;
            report[@"component_source"] = usedCompSource;
            report[@"tool_version"] = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"CFBundleShortVersionString"] ?: @"0.2.1";
            report[@"reference"] = @"device";
            report[@"probe"] = deviceProbe;
            report[@"application"] = appDetails;
            report[@"signing"] = @"requires_resigning";
            report[@"verification"] = @"file list and CRC, no launch or signature validation";
            TraceLog(@"写入 JSON 报告");
            NSData *json = [NSJSONSerialization dataWithJSONObject:report options:NSJSONWritingPrettyPrinted | NSJSONWritingSortedKeys error:&err];
            NSString *tmpReport = [reportOut stringByAppendingPathExtension:@"tmp"];
            if (!json || ![json writeToFile:tmpReport atomically:YES]) fail(@"无法写入检查报告");
            [fm moveItemAtPath:tmpReport toPath:reportOut error:nil];

            completed = YES;
            progress(@"导出完成", 1.0);
            TraceEndRun(YES);
            TraceLog(@"runWithInput 成功结束");
            NSString *sumText = [NSString stringWithFormat:@"%@\n【模式】%@", details[@"summary"] ?: @"已生成 IPA 和检查报告", fixNote];
            return @{@"ipa":ipaOut, @"report":reportOut, @"summary":sumText, @"diag_monitor":details[@"diag_monitor"] ?: @"未嵌入诊断插件", @"side_load_fix":fixNote};
        } @catch (NSException *ex) {
            TraceLog(@"捕获 NSException: %@ - %@", ex.name, ex.reason);
            TraceEndRun(NO);
            return @{@"errorMessage": ex.reason ?: ex.name ?: @"处理失败"};
        } @finally {
            [fm removeItemAtPath:work error:nil];
            if (!completed) [fm removeItemAtPath:exportDir error:nil];
            TraceLog(@"清理临时目录结束 completed=%d", completed);
        }
        return @{@"errorMessage":@"处理未正常结束"};
    }
}

+ (BOOL)cleanCache {
    NSError *err1 = nil, *err2 = nil;
    if ([NSFileManager.defaultManager fileExistsAtPath:scratchRoot().path])
        [NSFileManager.defaultManager removeItemAtURL:scratchRoot() error:&err1];
    if ([NSFileManager.defaultManager fileExistsAtPath:resultsRoot().path])
        [NSFileManager.defaultManager removeItemAtURL:resultsRoot() error:&err2];
    return err1 == nil && err2 == nil;
}
@end

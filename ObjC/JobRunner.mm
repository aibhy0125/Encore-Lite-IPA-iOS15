#import "JobRunner.h"
#import "ELBridge.h"
#import "TraceLog.h"
#import "ComponentUpdater.h"
#import "SignFix.h"
#import "CarBake.h"  // GPT logo fix
#include "ZipIO.h"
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
void checkOk(BOOL ok, NSError *error, NSString *fallback) {
    if (!ok) fail(error.localizedDescription ?: fallback);
}
bool safeComponent(NSString *name) {
    if (![name isKindOfClass:[NSString class]]) return false;
    return name.length > 0 && ![name isEqualToString:@"."] && ![name isEqualToString:@".."] &&
        [name rangeOfString:@"/"].location == NSNotFound &&
        [name rangeOfString:@"\\"].location == NSNotFound &&
        [name rangeOfString:@"\0"].location == NSNotFound;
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

NSString *readBundleIdOrFail(NSString *app, NSDictionary<NSString *, id> **infoOut) {
    NSData *data = [NSData dataWithContentsOfFile:[app stringByAppendingPathComponent:@"Info.plist"]];
    NSDictionary *info = data ? [NSPropertyListSerialization propertyListWithData:data options:0 format:nil error:nil] : nil;
    if (![info isKindOfClass:NSDictionary.class]) fail([NSString stringWithFormat:@"无法读取 %@ 的 Info.plist", app.lastPathComponent]);
    if (infoOut) *infoOut = info;
    NSString *exe = info[@"CFBundleExecutable"], *bid = info[@"CFBundleIdentifier"];
    if (!safeComponent(exe) || ![bid isKindOfClass:NSString.class] || bid.length == 0)
        fail(@"主程序或 Bundle ID 无效");
    return exe;
}

// Mirrors nildeveloper App/IPAJob.swift expandTables(in:) verbatim for iOS 15 .loctable resources.
NSInteger expandTablesInApp(NSString *app) {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSError *err = nil;
    NSArray<NSString *> *all = [fm subpathsOfDirectoryAtPath:app error:&err];
    NSInteger count = 0;
    for (NSString *rel in all) @autoreleasepool {
        if (![rel.pathExtension isEqualToString:@"loctable"]) continue;
        NSString *file = [app stringByAppendingPathComponent:rel];
        NSDictionary *table = [NSDictionary dictionaryWithContentsOfURL:[NSURL fileURLWithPath:file]];
        if (![table isKindOfClass:[NSDictionary class]]) continue;
        NSString *name = [[file.lastPathComponent stringByDeletingPathExtension] copy];
        if (!name.length) continue;
        NSString *parentDir = file.stringByDeletingLastPathComponent;

        for (NSString *language in table) @autoreleasepool {
            if (![language isKindOfClass:[NSString class]]) continue;
            if ([language isEqualToString:@"LocProvenance"] || !safeComponent(language)) continue;
            if ([language rangeOfCharacterFromSet:[NSCharacterSet controlCharacterSet]].location != NSNotFound) continue;
            NSDictionary *strings = table[language];
            if (![strings isKindOfClass:[NSDictionary class]]) continue;

            NSMutableDictionary *strOnly = [NSMutableDictionary dictionary];
            NSMutableDictionary *dictOnly = [NSMutableDictionary dictionary];
            for (id k in strings) {
                if (![k isKindOfClass:[NSString class]]) continue;
                id v = strings[k];
                if ([v isKindOfClass:[NSString class]]) strOnly[k] = v;
                else if ([v isKindOfClass:[NSDictionary class]]) dictOnly[k] = v;
            }

            NSString *folder = [parentDir stringByAppendingPathComponent:[language stringByAppendingString:@".lproj"]];
            NSArray *pairs = @[ @[@"strings", strOnly], @[@"stringsdict", dictOnly] ];
            for (NSArray *pair in pairs) {
                NSString *ext = pair[0];
                NSDictionary *values = pair[1];
                if (values.count == 0) continue;
                NSString *out = [folder stringByAppendingPathComponent:[NSString stringWithFormat:@"%@.%@", name, ext]];
                if ([fm fileExistsAtPath:out]) continue;
                if (![fm createDirectoryAtPath:folder withIntermediateDirectories:YES attributes:nil error:&err]) continue;
                NSData *plistData = [NSPropertyListSerialization dataWithPropertyList:values format:NSPropertyListBinaryFormat_v1_0 options:0 error:nil];
                if (!plistData) continue;
                NSError *werr = nil;
                BOOL ok = [plistData writeToFile:out options:NSDataWritingWithoutOverwriting error:&werr];
                if (ok) count++;
            }
        }
    }
    return count;
}

// Mirrors nildeveloper App/IPAJob.swift prepare(_:target:) step by step.
NSMutableDictionary *prepareApp(NSString *app, uint32_t targetVersion, NSString **exeOut, NSMutableSet<NSString *> *removedOut) {
    (void)removedOut;
    NSFileManager *fm = NSFileManager.defaultManager;
    NSMutableArray<NSString *> *removed = [NSMutableArray array];
    NSDictionary *mainInfo = nil;
    NSString *exe = readBundleIdOrFail(app, &mainInfo);
    NSString *bid = mainInfo[@"CFBundleIdentifier"];

    for (NSString *item in @[@"Frameworks/e", @"Frameworks/encore-lite"]) {
        if ([fm fileExistsAtPath:[app stringByAppendingPathComponent:item]])
            fail([NSString stringWithFormat:@"应用已处理过或占用 %@，请使用原始 IPA", item]);
    }
    for (NSString *name in @[@"Watch", @"WatchKitSupport2", @"com.apple.WatchPlaceholder"]) {
        NSString *item = [app stringByAppendingPathComponent:name];
        if ([fm fileExistsAtPath:item]) {
            NSError *err = nil;
            if (![fm removeItemAtPath:item error:&err]) fail([NSString stringWithFormat:@"无法移除 %@: %@", name, err.localizedDescription]);
            [removed addObject:name];
        }
    }

    NSDictionary *detailsRaw = [ELBridge prepareBundles:app version:targetVersion];
    if (detailsRaw[@"error"]) fail(detailsRaw[@"error"]);
    NSMutableDictionary *details = [detailsRaw mutableCopy] ?: [NSMutableDictionary dictionary];
    for (id r in details[@"removed"] ?: @[]) {
        if ([r isKindOfClass:[NSString class]]) [removed addObject:r];
    }

    // Remove stale signatures & provisioning profiles across nested bundles (identical to nildeveloper IPAJob).
    NSString *absRoot = app;
    NSArray<NSString *> *subpaths = [fm subpathsOfDirectoryAtPath:app error:nil];
    NSMutableArray<NSString *> *stale = [NSMutableArray array];
    for (NSString *rel in subpaths) {
        NSString *name = [rel lastPathComponent];
        if (!name.length) continue;
        BOOL hit = ([name isEqualToString:@"_CodeSignature"] || [name isEqualToString:@"embedded.mobileprovision"] ||
                    [name isEqualToString:@"SC_Info"] || ([name hasPrefix:@"."] && [ELBridge isRootHideMetadata:name]));
        if (hit) [stale addObject:[absRoot stringByAppendingPathComponent:rel]];
    }
    [stale sortUsingComparator:^NSComparisonResult(NSString *a, NSString *b) {
        if (a.length > b.length) return NSOrderedAscending;
        if (a.length < b.length) return NSOrderedDescending;
        return [a compare:b];
    }];
    NSMutableArray<NSString *> *removedRel = [NSMutableArray array];
    for (NSString *full in stale) {
        NSError *err = nil;
        if ([fm fileExistsAtPath:full]) {
            if (![fm removeItemAtPath:full error:&err]) fail([NSString stringWithFormat:@"无法移除旧签名/元数据 %@: %@", full.lastPathComponent, err.localizedDescription]);
            NSString *rel = [full substringFromIndex:absRoot.length + 1];
            [removedRel addObject:rel];
        }
    }

    if (exeOut) *exeOut = exe;
    details[@"bundle_id"] = bid;
    NSString *key = [ELBridge componentKey:targetVersion];
    if ([key isEqualToString:@"15"]) {
        details[@"localized_files_added"] = @(expandTablesInApp(app));
    }
    details[@"removed"] = removed;
    details[@"stale_metadata_removed"] = removedRel;
    TraceLog(@"prepareApp（16巨魔版底座预处理）完成：removed=%lu stale=%lu localized=%@", (unsigned long)removed.count, (unsigned long)removedRel.count, details[@"localized_files_added"]);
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
        TraceLog(@"runWithInput 进入（v0.5.1 16巨魔版底座 + 0.6.12官方组件 + 0.3.11已验证补丁/签名权限 + 精简基础环境），inputPath=%@", inputPath);

        @try {
            NSError *err = nil;
            [fm createDirectoryAtPath:work withIntermediateDirectories:YES attributes:nil error:&err];
            checkOk(!err, err, @"无法创建处理目录");

            progress(@"检查本机系统与符号表", 0.02);
            NSDictionary *deviceProbe = [ELBridge inspectDevice];
            if (![deviceProbe[@"available"] boolValue]) fail(deviceProbe[@"reason"] ?: @"无法读取本机系统符号");
            NSString *version = deviceProbe[@"target"];
            NSString *device = deviceProbe[@"machine"];
            NSString *build = deviceProbe[@"build"];
            uint32_t packed = [ELBridge versionNumber:version];
            if (!packed || ![version containsString:@"."]) fail([NSString stringWithFormat:@"无法识别系统版本 %@", version]);
            NSString *key = [ELBridge componentKey:packed];
            if (!key || !([key isEqualToString:@"15"] || [key isEqualToString:@"16"] || [key isEqualToString:@"17"]))
                fail([NSString stringWithFormat:@"不支持当前系统版本 %@", version]);

            progress([NSString stringWithFormat:@"准备官方 0.6.12 兼容组件（组件 %@）", key], 0.05);
            NSDictionary *compInfo = EUResolveComponentAssets(key, ^(NSString *step, double frac) {
                progress(step, frac);
            });
            NSString *assets = compInfo[@"assets"];
            NSString *usedCompVersion = compInfo[@"version"] ?: @"0.6.12";
            NSString *usedCompSource = compInfo[@"source"] ?: @"内置官方组件";
            struct stat st{};
            if (!assets.length || stat(assets.UTF8String, &st) != 0 || !S_ISDIR(st.st_mode)) fail(@"兼容组件目录不可用");
            TraceLog(@"组件目录就绪 assets=%@ 版本=%@ 来源=%@", assets, usedCompVersion, usedCompSource);

            progress(@"复制所选 IPA", 0.12);
            NSString *inputCopy = [work stringByAppendingPathComponent:@"input.ipa"];
            if (![fm copyItemAtPath:inputPath toPath:inputCopy error:&err]) fail(err.localizedDescription ?: @"无法复制输入 IPA（请确认文件已下载到本机）");
            NSString *inputHash = doSha256(inputCopy.UTF8String);

            progress(@"解压并检查应用目录", 0.18);
            NSString *unpackDir = [work stringByAppendingPathComponent:@"Unpacked"];
            doZipExtract(inputCopy.UTF8String, "Payload/", unpackDir.UTF8String);
            [fm removeItemAtPath:inputCopy error:nil];
            NSString *payloadDir = [unpackDir stringByAppendingPathComponent:@"Payload"];
            NSArray<NSString *> *payloadItems = [fm contentsOfDirectoryAtPath:payloadDir error:&err];
            NSMutableArray<NSString *> *apps = [NSMutableArray array];
            for (NSString *name in payloadItems) if ([name.pathExtension isEqualToString:@"app"]) [apps addObject:name];
            if (apps.count != 1) fail(@"需要且仅允许一个 Payload/*.app 应用");

            NSString *appDir = [payloadDir stringByAppendingPathComponent:apps[0]];
            progress(@"应用预处理（扩展裁剪 / 最低系统版本 / 多语言展开）", 0.20);
            NSMutableSet<NSString *> *removed = [NSMutableSet set];
            NSString *executable = nil;
            // CRITICAL: collect original entitlements (Mach-O + embedded.mobileprovision) BEFORE prepareApp deletes mobileprovision.
            NSDictionary<NSString *, NSData *> *origEntMap = collectOriginalEntitlementsWithMobileProvision(appDir);
            TraceLog(@"prepareApp 前已合并收集原始 entitlements（含 mobileprovision）：%lu 个文件", (unsigned long)origEntMap.count);
            [ELBridge setOriginalEntitlements:origEntMap];

            NSMutableDictionary *appDetails = prepareApp(appDir, packed, &executable, removed);

            // GPT logo fix: bake Assets.car SVG transforms at conversion time
            // (main bundle + Frameworks/*.framework/*.bundle), before
            // processApp packages the IPA. ChatGPT ONLY: gated on the exact
            // bundle ID com.openai.chat; every other app is left untouched
            // (no Assets.car is even opened). Non-fatal: per-file/per-slot
            // failures are skipped inside BakeAssetsCarsInApp. Baked glyphs
            // have no <g transform> left, so runtime OfficialVisualFix will
            // not bake them again (no double-bake conflict).
            NSString *targetBundleId = appDetails[@"bundle_id"];
            NSString *carBakeSummary = nil;
            if ([targetBundleId isEqualToString:@"com.openai.chat"]) {
                progress(@"GPT logo fix：烘焙 Assets.car 图标", 0.22);
                carBakeSummary = @"GPT logo fix: 未执行";
                @try {
                    carBakeSummary = BakeAssetsCarsInApp(appDir) ?: carBakeSummary;
                } @catch (NSException *ex) {
                    carBakeSummary = [NSString stringWithFormat:@"GPT logo fix: 烘焙异常已跳过 (%@)", ex.reason ?: ex.name];
                }
            } else {
                carBakeSummary = [NSString stringWithFormat:@"GPT logo fix: 非 ChatGPT（bundle=%@），已跳过 Assets.car 烘焙",
                                  targetBundleId.length ? targetBundleId : @"<unknown>"];
            }
            TraceLog(@"[GPT logo fix] car_bake: %@", carBakeSummary);

            [fm createDirectoryAtPath:exportDir withIntermediateDirectories:YES attributes:nil error:&err];
            checkOk(!err, err, @"无法创建导出目录");
            NSString *inputName = [[inputPath lastPathComponent] stringByDeletingPathExtension];
            NSString *stem = [NSString stringWithFormat:@"%@-Encore-%@", inputName.length > 40 ? [inputName substringToIndex:40] : inputName, version];
            NSString *ipaOut = [exportDir stringByAppendingPathComponent:[stem stringByAppendingString:@".ipa"]];
            NSString *reportOut = [exportDir stringByAppendingPathComponent:[stem stringByAppendingString:@".report.json"]];

            TraceLog(@"调用 ELBridge processApp（16巨魔版 Reference 静态路由 + 官方 EA15 自激活）");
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
                                          double mapped = 0.23 + fraction * 0.64;
                                          if (mapped >= lastFrac || mapped >= 0.87) {
                                              lastFrac = mapped;
                                              progress(step, mapped);
                                          }
                                      }];
            } catch (const std::exception &e) {
                fail([NSString stringWithFormat:@"processApp 异常: %s", e.what()]);
            } catch (...) {
                fail(@"processApp 发生未知底层异常");
            }
            if (details[@"error"]) fail(details[@"error"]);

            progress(@"校验导出产物（上游 codepages.h 逐页自验）", 0.90);
            doVerifyIpa(ipaOut.UTF8String, appDir.UTF8String);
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
            report[@"tool_version"] = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"CFBundleShortVersionString"] ?: @"0.5.7";
            report[@"tool_build"] = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"CFBundleVersion"] ?: @"57";
            report[@"reference"] = @"device";
            report[@"probe"] = deviceProbe;
            report[@"application"] = appDetails;
            report[@"car_bake"] = carBakeSummary;  // GPT logo fix
            report[@"gpt_logo_fix"] = carBakeSummary;  // GPT logo fix marker
            report[@"pipeline"] = @"nildeveloper v0.1.3 offline Reference rewrite + 0.3.11 verified patches (Ma exclusion, /usr/lib/swift missing redirect, bundledLibraries) + upstream 0.6.12 EA15 auto-init + Keychain/AppGroup/firstFrame BaseEnv + GPT logo fix Assets.car baking";
            report[@"verification"] = @"Every Mach-O signed by 0.3.11 SignFix (original entitlements + mobileprovision merged, missing system libs weakened, ldid v0x20400 layout); IPA list, sizes and CRC checked";
            NSData *json = [NSJSONSerialization dataWithJSONObject:report options:NSJSONWritingPrettyPrinted | NSJSONWritingSortedKeys error:&err];
            NSString *tmpReport = [reportOut stringByAppendingPathExtension:@"tmp"];
            if (!json || ![json writeToFile:tmpReport atomically:YES]) fail(@"无法写入检查报告");
            [fm moveItemAtPath:tmpReport toPath:reportOut error:nil];

            completed = YES;
            progress(@"导出完成", 1.0);
            TraceEndRun(YES);
            NSString *baseSummary = [details[@"summary"] isKindOfClass:[NSString class]] ? details[@"summary"] : @"已生成可安装 IPA 和检查报告";
            NSString *sumText = baseSummary;
            return @{@"ipa":ipaOut, @"report":reportOut, @"summary":sumText,
                     @"diag_monitor":@"仅钥匙串/AppGroup/官方首屏唤醒（无UI/hitTest/导航栏/SVG/Graph/版本伪装）",
                     @"side_load_fix":details[@"base_env"] ?: @"基础环境（钥匙串/AppGroup/官方首屏唤醒）"};
        } @catch (NSException *ex) {
            TraceLog(@"捕获 NSException: %@ - %@", ex.name, ex.reason);
            TraceEndRun(NO);
            return @{@"errorMessage": ex.reason ?: ex.name ?: @"处理失败"};
        } @finally {
            [fm removeItemAtPath:work error:nil];
            if (!completed) [fm removeItemAtPath:exportDir error:nil];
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

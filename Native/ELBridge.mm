// Standalone exporter derived from Encore-Lite/tweak/patcher/main.mm.
// All paths are private staging paths supplied by IPAJob. No subprocesses.
#import "ELBridge.h"
#include <CommonCrypto/CommonDigest.h>
#include "Review.h"
#include "Bundle.h"
#include "Core/ipa.h"
#include "Core/metallib.h"
#include "Core/rewrite.h"
#include "Image.h"
#import "../ObjC/SignFix.h"

static NSDictionary<NSString *, NSData *> *g_originalEntitlementsMap = nil;
#include <stdexcept>

namespace {
using namespace target;

using reporting::Review;
using reporting::text;

struct Scratch {
    explicit Scratch(NSString *directory) { encore_scratch = directory.fileSystemRepresentation; }
    ~Scratch() { encore_scratch.clear(); }
};

// A diagnostic fingerprint only. Different devices need not share an image list.
NSString *inventoryHash(const Reference &reference) {
    std::string list;
    for (const auto &path : reference.images) list += path + "\n";
    unsigned char hash[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(list.data(), (CC_LONG)list.size(), hash);
    NSMutableString *hex = [NSMutableString stringWithCapacity:sizeof(hash) * 2];
    for (auto byte : hash) [hex appendFormat:@"%02x", byte];
    return hex;
}

static void metal(NSString *path, int major, NSMutableArray *items) {
    NSData *file = [NSData dataWithContentsOfFile:path options:NSDataReadingMappedIfSafe error:nil];
    if (!file.length) return;
    const auto *p = (const uint8_t *)file.bytes;
    auto result = encore_retarget_metallib({p, p + file.length}, major);
    if (!result.data.empty()) {
        auto bytes = [NSData dataWithBytesNoCopy:result.data.data() length:result.data.size() freeWhenDone:NO];
        if (![bytes writeToFile:path atomically:YES]) throw std::runtime_error("无法写入 Metal 库");
    }
    [items addObject:@{@"file":path.lastPathComponent, @"converted":@(result.converted), @"failed":@(result.failed)}];
}


// Add a single LC_LOAD_DYLIB to the main executable after Encore rewriting finishes.
// Never weakens existing libraries, never merges provisioning profiles, and shrinks only
// non-essential header commands (LC_SOURCE_VERSION / LC_DATA_IN_CODE / empty LC_ENCRYPTION_INFO)
// via Encore's own encore_shorten_header when extra header room is needed.
Bytes addBaseEnvLoadCommand(Bytes data, const std::string &path) {
    if (!encore_is_macho(data)) throw std::runtime_error("主程序不是 arm64 Mach-O");
    uint32_t count = 0, all = 0;
    memcpy(&count, data.data() + 16, 4);
    memcpy(&all, data.data() + 20, 4);
    bool found = false;
    uint64_t off = 32, end = 32ULL + all;
    if (end > data.size()) throw std::runtime_error("主程序 load commands 越界");
    for (uint32_t i = 0; i < count && off + 8 <= end; i++) {
        uint32_t cmd = 0, csz = 0;
        memcpy(&cmd, data.data() + off, 4);
        memcpy(&csz, data.data() + off + 4, 4);
        if (csz < 8 || off + csz > data.size()) throw std::runtime_error("主程序 load command 损坏");
        if ((cmd == 0xC || cmd == 0x80000018 || cmd == 0x8000001C) && csz >= 24) {
            uint32_t noff = 0;
            memcpy(&noff, data.data() + off + 8, 4);
            if (noff >= 24 && noff < csz && memchr(data.data() + off + noff, 0, csz - noff)) {
                const char *s = (const char *)data.data() + off + noff;
                if (path == s) found = true;
            }
        }
        off += csz;
    }
    if (found) return data;

    const uint32_t cmdSize = (uint32_t)((24 + path.size() + 1 + 7) & ~7ULL);
    uint64_t room = encore_header_room(data);
    uint64_t curEnd = 32ULL + all;
    if (curEnd + cmdSize > room) {
        uint64_t need = (curEnd + cmdSize > room) ? (curEnd + cmdSize - room + 64) : 0;
        data = encore_shorten_header(std::move(data), need);
        memcpy(&all, data.data() + 20, 4);
        room = encore_header_room(data);
        curEnd = 32ULL + all;
    }
    if (curEnd + cmdSize > room || curEnd + cmdSize > data.size())
        throw std::runtime_error("主程序头部空间不足，无法加入基础环境支持库");

    Bytes lc(cmdSize, 0);
    uint32_t c = 0xC; memcpy(lc.data(), &c, 4);
    c = cmdSize; memcpy(lc.data() + 4, &c, 4);
    c = 24; memcpy(lc.data() + 8, &c, 4);
    c = 0x10000; memcpy(lc.data() + 16, &c, 4);
    c = 0x10000; memcpy(lc.data() + 20, &c, 4);
    memcpy(lc.data() + 24, path.data(), path.size());
    memcpy(data.data() + curEnd, lc.data(), cmdSize);
    count += 1;
    all += cmdSize;
    memcpy(data.data() + 16, &count, 4);
    memcpy(data.data() + 20, &all, 4);
    return data;
}


// Set LC_MAIN.stacksize on the main executable (entry_point_command.stacksize at command offset +16).
// XNU mach_loader.c load_main() honors a non-zero stacksize for the main thread's initial stack.
// iOS defaults main thread stack to ~1 MB, which overflows on deep recursive SwiftUI PropertyList.Element.deinit
// (upstream PR #308 documents the same failure). We only increase stacksize, never touch entryoff (+8).
Bytes setMainStackSize(Bytes data, uint64_t stackSize) {
    if (!encore_is_macho(data) || !encore_is_executable(data)) return data;
    uint32_t ncmds = 0, sizeofcmds = 0;
    memcpy(&ncmds, data.data() + 16, 4);
    memcpy(&sizeofcmds, data.data() + 20, 4);
    if (32ULL + sizeofcmds > data.size()) throw std::runtime_error("LC_MAIN stacksize: sizeofcmds 越界");
    uint64_t off = 32, end = 32ULL + sizeofcmds;
    for (uint32_t i = 0; i < ncmds && off + 8 <= end; i++) {
        uint32_t cmd = 0, csz = 0;
        memcpy(&cmd, data.data() + off, 4);
        memcpy(&csz, data.data() + off + 4, 4);
        if (csz < 8 || off + csz > data.size()) throw std::runtime_error("LC_MAIN stacksize: load command 损坏");
        if (cmd == 0x80000028 && csz >= 24) {  // LC_MAIN
            uint64_t cur = 0;
            memcpy(&cur, data.data() + off + 16, 8);
            if (cur < stackSize) {
                memcpy(data.data() + off + 16, &stackSize, 8);
            }
        }
        off += csz;
    }
    return data;
}


NSDictionary *extractEntitlementsFromMachO(const Bytes &d) {
    if (d.size() < 32) return nil;
    uint32_t ncmds = 0, sizeofcmds = 0;
    memcpy(&ncmds, d.data() + 16, 4);
    memcpy(&sizeofcmds, d.data() + 20, 4);
    if (32ULL + sizeofcmds > d.size() || ncmds > 8192) return nil;
    uint64_t off = 32, end = 32ULL + sizeofcmds;
    for (uint32_t i = 0; i < ncmds && off + 16 <= end; i++) {
        uint32_t cmd = 0, csz = 0;
        memcpy(&cmd, d.data() + off, 4);
        memcpy(&csz, d.data() + off + 4, 4);
        if (csz < 8 || off + csz > d.size()) break;
        if (cmd == 0x1D && csz >= 16) {
            uint32_t doff = 0, dsz = 0;
            memcpy(&doff, d.data() + off + 8, 4);
            memcpy(&dsz, d.data() + off + 12, 4);
            if (!doff || (uint64_t)doff + dsz > d.size() || dsz < 12) return nil;
            const uint8_t *sb = d.data() + doff;
            auto be32 = [](const uint8_t *p) -> uint32_t { return __builtin_bswap32(*(const uint32_t *)p); };
            if (be32(sb) != 0xFADE0CC0) return nil;
            uint32_t cnt = be32(sb + 8);
            if (cnt > 64 || 12ULL + cnt * 8ULL > dsz) return nil;
            for (uint32_t j = 0; j < cnt; j++) {
                uint32_t type = be32(sb + 12 + j * 8);
                uint32_t boff = be32(sb + 16 + j * 8);
                if (type == 5 && boff + 8 <= dsz) {
                    uint32_t blen = be32(sb + boff + 4);
                    if (be32(sb + boff) == 0xFADE7171 && blen >= 8 && (uint64_t)boff + blen <= dsz) {
                        NSData *xml = [NSData dataWithBytes:sb + boff + 8 length:blen - 8];
                        id pl = [NSPropertyListSerialization propertyListWithData:xml options:0 format:nil error:nil];
                        if ([pl isKindOfClass:[NSDictionary class]]) return pl;
                    }
                }
            }
            return nil;
        }
        off += csz;
    }
    return nil;
}


// Embed ONLY the minimal base-environment support dylib (Keychain -34018 + AppGroup + first-frame encoreWindowChange)
// and sign via 0.3.11-verified SignFix with original entitlements and missing-library weakening.
void embedBaseEnvAndSign(NSString *app, NSString *executable, NSMutableDictionary *outInfo) {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *tpl = [[NSBundle mainBundle] pathForResource:@"libEncoreBaseEnv" ofType:@"dylib"];
    if (!tpl.length || ![fm fileExistsAtPath:tpl])
        tpl = [[NSBundle mainBundle] pathForResource:@"libEncoreBaseEnv" ofType:@"dylib" inDirectory:@"Frameworks"];
    if (!tpl.length || ![fm fileExistsAtPath:tpl])
        throw std::runtime_error("工具包缺少内置基础环境支持库 libEncoreBaseEnv.dylib");

    NSString *fwDir = [app stringByAppendingPathComponent:@"Frameworks"];
    [fm createDirectoryAtPath:fwDir withIntermediateDirectories:YES attributes:nil error:nil];
    NSString *dstLib = [fwDir stringByAppendingPathComponent:@"libEncoreBaseEnv.dylib"];
    if ([fm fileExistsAtPath:dstLib]) [fm removeItemAtPath:dstLib error:nil];
    if (![fm copyItemAtPath:tpl toPath:dstLib error:nil])
        throw std::runtime_error("复制基础环境支持库失败");
    chmod(dstLib.fileSystemRepresentation, 0755);

    // Add LC_LOAD_DYLIB to main executable BEFORE code signing.
    NSString *mainPath = [app stringByAppendingPathComponent:executable];
    {
        ipa::Image mainImage(mainPath.fileSystemRepresentation);
        if (!encore_is_executable(mainImage.data)) throw std::runtime_error("主程序不是可执行 Mach-O");
        mainImage.data = addBaseEnvLoadCommand(std::move(mainImage.data), "@executable_path/Frameworks/libEncoreBaseEnv.dylib");
        mainImage.data = setMainStackSize(std::move(mainImage.data), 32ULL * 1024ULL * 1024ULL);
        mainImage.save(mainPath.fileSystemRepresentation);
    }

    // Sign every arm64 Mach-O using the exact 0.3.11-verified SignFix pipeline:
    // - weakens genuinely missing system libraries (access + dlopen both fail, shared-cache safe)
    // - writes original entitlements merged with embedded.mobileprovision (collected before prepareApp)
    // - updates only __LINKEDIT vmsize(+32)/filesize(+48), NEVER vmaddr(+24)
    // - hashes complete entitlements blob (0xFADE7171 header included) at special slot 5
    NSString *signSummary = nil;
    NSDictionary *entMap = g_originalEntitlementsMap ?: @{};
    if (!SignFixMachOFilesInDirectory(app, entMap, &signSummary)) {
        throw std::runtime_error([NSString stringWithFormat:@"统一签名失败: %@", signSummary ?: @"unknown"].UTF8String);
    }
    outInfo[@"base_env"] = @"libEncoreBaseEnv.dylib (Keychain -34018 + AppGroup fallback + encoreWindowChange first-frame kick only)";
    outInfo[@"signing_summary"] = signSummary ?: @"";
    outInfo[@"entitlements_merged_files"] = @(entMap.count);
    outInfo[@"main_stack_size_mb"] = @32;
    outInfo[@"signing"] = @"0.3.11 SignFix: missing system libs weakened, original+mobileprovision entitlements preserved, ldid v0x20400 layout";
}

void embed(NSString *app, const std::string &assets, std::set<std::string> &used,
           Review &review, ExportSource &source, const RewriteSettings &settings) {
    auto destination = [app stringByAppendingPathComponent:@"Frameworks/e"];
    if (![NSFileManager.defaultManager createDirectoryAtPath:destination withIntermediateDirectories:YES
                                                attributes:nil error:nil]) throw std::runtime_error("无法创建兼容库目录");
    std::map<std::string, std::string> beside;
    for (const auto &path : review.system.libraries) beside[path] = "@loader_path/" + filename(path);
    used.insert(compat);
    std::set<std::string> done;
    while (done.size() < used.size()) {
        for (const auto &path : std::set<std::string>(used)) {
            if (!done.insert(path).second) continue;
            ipa::Image image(assets + "/libraries/" + filename(path));
            image.data = encore_move_libraries(std::move(image.data), beside, used);
            if (path == compat && encore_has_classic_fixups(image.data))
                image.data = encore_chain_fixups(std::move(image.data));
            if (review.system.packs) image.data = encore_redirect_runtime(std::move(image.data), path == compat);
            image.inspect();
            NSString *rel = [@"Frameworks/e" stringByAppendingPathComponent:text(filename(path))];
            image.save([app stringByAppendingPathComponent:rel].fileSystemRepresentation);
            review.audit(rel, image, image.imports(), source, settings);
        }
    }
    if (review.system.uikit) {
        NSString *rel = @"Frameworks/e/EncoreUIKit16.dylib";
        ipa::Image ui(assets + "/libraries/EncoreUIKit16.dylib");
        ui.save([app stringByAppendingPathComponent:rel].fileSystemRepresentation);
        review.audit(rel, ui, ui.imports(), source, settings);
    }
}
}

@implementation ELBridge
+ (void)setOriginalEntitlements:(NSDictionary<NSString *, NSData *> *)map {
    g_originalEntitlementsMap = map;
}
+ (BOOL)isRootHideMetadata:(NSString *)name { return bundle::isRootHides(name); }

+ (NSDictionary<NSString *, id> *)prepareBundles:(NSString *)app version:(uint32_t)version {
    try {
        target::System system(version);
        return bundle::prepare(app, system.version);
    } catch (const std::exception &error) {
        return @{@"error":text(error.what())};
    }
}


+ (uint32_t)versionNumber:(NSString *)version { return ELVersionNumber(version); }

+ (NSString * _Nullable)componentKey:(uint32_t)version {
    try { return text(target::System(version).key); }
    catch (const std::exception &) { return nil; }
}

+ (NSDictionary<NSString *, id> *)inspectDevice {
    const auto os = NSProcessInfo.processInfo.operatingSystemVersion;
    NSString *version = [NSString stringWithFormat:@"%ld.%ld.%ld", (long)os.majorVersion,
                         (long)os.minorVersion, (long)os.patchVersion];
    NSMutableDictionary<NSString *, id> *details =
        [@{@"machine":text(machine()), @"build":text(build()), @"target":version} mutableCopy];
    try {
        target::System system((uint32_t)(os.majorVersion << 16 | os.minorVersion << 8 | os.patchVersion));
        details[@"component_key"] = text(system.key);
        Reference target;
        details[@"inventory_hash"] = inventoryHash(target);
        details[@"available"] = @YES;
        details[@"images"] = @(target.images.size());
        details[@"checks"] = @(target.checks);
    } catch (const std::exception &e) {
        details[@"available"] = @NO;
        details[@"reason"] = text(e.what());
    }
    return details;
}

+ (NSDictionary<NSString *, id> *)processApp:(NSString *)app executable:(NSString *)executable
                                     assets:(NSString *)assets
                                    version:(uint32_t)version
                                     output:(NSString *)output progress:(void (^)(NSString *, double))progress {
    NSString *current = @"系统参考";
    try {
        Scratch scratch(assets.stringByDeletingLastPathComponent);
        target::System system(version);
        if (![assets.lastPathComponent isEqualToString:text(system.key)])
            throw std::runtime_error("目标系统与兼容组件不匹配");
        Reference ref;
        auto settings = ipa::settings(assets.fileSystemRepresentation, system);
        const auto cpu = target::processor();
        auto &source = *ref.source;
        Review review(system, assets.fileSystemRepresentation);
        auto paths = bundle::filesBelow(app);
        auto widgetFolders = bundle::widgetExtensions(app);
        auto binaries = [NSMutableArray<NSString *> array];
        settings.lacksSpan = true;
        progress(@"检查架构、加密状态和导入表", 0.02);
        for (NSString *rel in paths) @autoreleasepool {
            current = rel;
            NSString *path = [app stringByAppendingPathComponent:rel];
            if ([rel.pathExtension isEqualToString:@"metallib"]) {
                metal(path, system.version >> 16, review.shaders);
                continue;
            }
            ipa::Image image(path.fileSystemRepresentation);
            if (image.data.empty()) continue;
            if ([rel isEqualToString:executable] && !encore_is_executable(image.data))
                throw std::runtime_error("主程序类型无效");
            // Resolve the app's own libraries before rewriting any client, regardless of file order.
            if ([rel.lastPathComponent isEqualToString:@(kSpanLibrary)]) settings.lacksSpan = false;
            auto table = image.imports();
            if ([rel containsString:@"Frameworks/"] && !encore_is_executable(image.data)) {
                for (const auto &entry : table.entries) {
                    if (entry.format != 4 || !systemPath(entry.library)) continue;
                    settings.passedOn[encore_library_leaf(rel.UTF8String)][entry.name] =
                        encore_present_path(entry.library, source);
                }
            }
            ref.collect(table, image.required);
            [binaries addObject:rel];
        }
        if (![binaries containsObject:executable]) throw std::runtime_error("未找到有效的 arm64 主程序");
        current = @"跨框架符号";
        progress(@"匹配系统框架与 Swift 导出", 0.18);
        ref.resolve();
        std::set<std::string> used;
        unsigned index = 0;
        for (NSString *rel in binaries) @autoreleasepool {
            current = rel;
            progress([@"处理 " stringByAppendingString:rel.lastPathComponent], 0.32 + 0.43 * index++ / binaries.count);
            NSString *path = [app stringByAppendingPathComponent:rel];
            ipa::Image image(path.fileSystemRepresentation);
            bool present = false;
            image.data = encore_present_libraries(std::move(image.data), source, present);
            bool missingLoad = false;
            for (const auto &path : image.required)
                if (ref.absent(encore_present_path(path, source))) missingLoad = true;
            const bool rewrite = image.hasFixups &&
                (!encore_has_classic_fixups(image.data) || encore_is_executable(image.data) || missingLoad ||
                 encore_needs_rewrite(image.data, settings, ref.findings, source));
            // Normalize before comparing slots. Classic imports have a different order.
            if (rewrite && encore_has_classic_fixups(image.data))
                image.data = encore_chain_fixups(std::move(image.data));
            auto before = image.imports();
            if (rewrite) {
                bool widget = false;
                for (NSString *folder in widgetFolders) if ([rel hasPrefix:folder]) widget = true;
                RewriteReport stats;
                stats.collectStandIns = true;
                image.data = encore_rewrite_macho(std::move(image.data), settings, ref.findings, source, widget, stats);
                review.recordSymbols(rel, stats);
            } else if (settings.preferHostProviders && !encore_is_encrypted(image.data)) {
                encore_give_caches(image.data);
            }
            if (size_t count = encore_name_fields(image.data)) review.swiftFieldsNamed[rel] = @(count);
            image.data = ipa::embedPaths(std::move(image.data), rel.UTF8String, used, system);
            if (system.packs && rewrite) image.data = encore_redirect_runtime(std::move(image.data), false);
            // Finalize load commands before using spare __TEXT space on arm64e devices.
            review.recordInstructions(rel, encore_fit_processor(image.data, cpu));
            // Straighten pack conformances in the file + __enc_pack side table, so the compat
            // library never rewrites descriptor pages at runtime (Claude crash). The main
            // executable still needs header room for the BaseEnv load command added below.
            {
                auto pack = encore_straighten_pack_conformances(
                    image.data, [rel isEqualToString:executable] ? 96 : 0);
                if (pack.straightened || pack.skipped)
                    review.packStraightened[rel] = @{@"straightened":@(pack.straightened),
                                                     @"skipped":@(pack.skipped),
                                                     @"side_table_bytes":@(pack.sideTableBytes)};
                auto typeFlags = encore_staticize_pack_type_flags(image.data);
                if (typeFlags.packTypes || typeFlags.skipped)
                    review.packTypeFlags[rel] = @{@"pack_types":@(typeFlags.packTypes),
                                                  @"trailing_set":@(typeFlags.trailingSet),
                                                  @"trailing_already":@(typeFlags.trailingAlready),
                                                  @"method_table_classes":@(typeFlags.methodTableClasses),
                                                  @"skipped":@(typeFlags.skipped)};
            }
            image.inspect();
            auto after = image.imports();
            review.compare(rel, before, after, encore_plain_arm64(image.data));
            review.audit(rel, image, after, source, settings);
            image.save(path.fileSystemRepresentation);
        }
        current = @"兼容库";
        progress(@"嵌入兼容库并检查其依赖", 0.77);
        embed(app, assets.fileSystemRepresentation, used, review, source, settings);
        review.verifyFiles(app);
        current = @"基础环境与签名";
        progress(@"嵌入基础环境支持并签名", 0.82);
        NSMutableDictionary *signInfo = [NSMutableDictionary dictionary];
        embedBaseEnvAndSign(app, executable, signInfo);
        current = @"IPA";
        progress(@"打包 IPA", 0.88);
        encore_write_ipa(app.fileSystemRepresentation, output.fileSystemRepresentation);
        NSMutableDictionary *result = [review.json() mutableCopy];
        [result addEntriesFromDictionary:signInfo];
        return result;
    } catch (const std::exception &error) {
        return @{@"error":[NSString stringWithFormat:@"%@ · %@", current, text(error.what())]};
    } catch (...) {
        return @{@"error":@"处理失败，未生成可用结果"};
    }
}
@end

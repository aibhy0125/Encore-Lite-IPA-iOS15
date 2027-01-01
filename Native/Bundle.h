// Adapters for the file-only helpers in the upstream standalone exporter.
// This code only runs against the private, already extracted staging directory.
#pragma once
#import "Official/SystemVersion.h"
#import <objc/runtime.h>
#include <dlfcn.h>
#include <sys/stat.h>
#include <stdexcept>

#if TARGET_OS_IOS
@interface NSObject (ELRegistry)
- (instancetype)initWithIdentifier:(NSString *)identifier platform:(int)platform error:(NSError **)error;
@end
#endif

namespace bundle {
[[noreturn]] static void fail(NSString *format, NSString *path) {
    throw std::runtime_error([NSString stringWithFormat:format, path.lastPathComponent].UTF8String);
}
static void writeFile(NSString *path, const void *bytes, size_t length, const struct stat *) {
    if (![[NSData dataWithBytes:bytes length:length] writeToFile:path atomically:YES])
        fail(@"无法写入 %@", path);
}

#include "Official/Bundle.inc"

// Like knownKind in exportApp. An inaccessible registry is not proof that the
// extension kind is missing.
enum class Kind { supported, unsupported, unknown };

static Kind extensionKind(NSString *kind) {
    if (!kind.length || [kind isEqual:@"com.apple.financekit.background-delivery"]) return Kind::unsupported;
#if TARGET_OS_IOS
    @try {
        static Class points;
        static dispatch_once_t once;
        dispatch_once(&once, ^{
            dlopen("/System/Library/Frameworks/CoreServices.framework/CoreServices", RTLD_LAZY | RTLD_LOCAL);
            Class cls = objc_getClass("LSExtensionPointRecord");
            if ([cls instancesRespondToSelector:@selector(initWithIdentifier:platform:error:)] &&
                [[cls alloc] initWithIdentifier:@"com.apple.share-services" platform:2 error:nil])
                points = cls;
        });
        if (points) {
            NSError *error = nil;
            if ([[points alloc] initWithIdentifier:kind platform:2 error:&error]) return Kind::supported;
            // Distinguish "no such extension point" from a sandbox or registry error.
            if (!error) return Kind::unsupported;
            NSError *absent = nil;
            id found = [[points alloc] initWithIdentifier:@"local.encorelite.nonexistent-extension-point"
                                               platform:2 error:&absent];
            if (!found && [error.domain isEqual:absent.domain] && error.code == absent.code)
                return Kind::unsupported;
        }
    } @catch (NSException *) { return Kind::unknown; }
#endif
    return Kind::unknown;
}

// iOS 15 cannot read Localizable.loctable; write legacy .strings / .stringsdict files next to it.
static NSInteger writeOlderTexts15(NSString *app) {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSInteger written = 0;
    for (NSString *rel in filesBelow(app)) @autoreleasepool {
        if (![rel.pathExtension isEqualToString:@"loctable"]) continue;
        if ([rel hasPrefix:@"Frameworks/e/"] || [rel hasPrefix:@"Frameworks/encore-lite/"]) continue;
        NSDictionary *all = [NSDictionary dictionaryWithContentsOfFile:[app stringByAppendingPathComponent:rel]];
        if (![all isKindOfClass:NSDictionary.class]) continue;
        NSString *folder = rel.stringByDeletingLastPathComponent, *name = rel.lastPathComponent.stringByDeletingPathExtension;
        for (NSString *language in all) {
            NSDictionary *texts = all[language];
            if ([language isEqualToString:@"LocProvenance"] || [language containsString:@"/"] || ![texts isKindOfClass:NSDictionary.class]) continue;
            NSMutableDictionary *plain = [NSMutableDictionary dictionary], *counted = [NSMutableDictionary dictionary];
            for (id key in texts) {
                id val = texts[key];
                if ([val isKindOfClass:NSString.class]) plain[key] = val;
                else if ([val isKindOfClass:NSDictionary.class]) counted[key] = val;
            }
            NSString *base = [folder stringByAppendingPathComponent:[language stringByAppendingPathExtension:@"lproj"]];
            NSArray *candidates = @[];
            NSMutableArray *items = [NSMutableArray array];
            if (plain.count) [items addObject:@[ [base stringByAppendingPathComponent:[name stringByAppendingPathExtension:@"strings"]], plain ]];
            if (counted.count) [items addObject:@[ [base stringByAppendingPathComponent:[name stringByAppendingPathExtension:@"stringsdict"]], counted ]];
            candidates = items;
            for (NSArray *pair in candidates) {
                NSString *targetRel = pair[0];
                NSDictionary *contents = pair[1];
                NSString *full = [app stringByAppendingPathComponent:targetRel];
                struct stat st;
                if (lstat(full.fileSystemRepresentation, &st) == 0) continue; // never overwrite native texts
                NSData *data = [NSPropertyListSerialization dataWithPropertyList:contents format:NSPropertyListBinaryFormat_v1_0 options:0 error:nil];
                if (!data) continue;
                [fm createDirectoryAtPath:full.stringByDeletingLastPathComponent withIntermediateDirectories:YES attributes:nil error:nil];
                if ([data writeToFile:full atomically:YES]) {
                    chmod(full.fileSystemRepresentation, 0644);
                    written++;
                }
            }
        }
    }
    return written;
}

static NSDictionary *prepare(NSString *app, uint32_t version) {
    // exportApp passes major.minor to makeStandalone, while lookup uses the full build.
    NSString *minimum = [NSString stringWithFormat:@"%u.%u", version >> 16, (version >> 8) & 255];
    auto original = [NSMutableDictionary dictionary];
    auto removed = [NSMutableArray array];
    auto restrictions = [NSMutableArray array];
    auto statuses = [NSMutableDictionary dictionary];
    for (NSString *rel in [@[@"."] arrayByAddingObjectsFromArray:[extensionsOf(app) sortedArrayUsingSelector:@selector(compare:)]]) {
        const bool main = [rel isEqual:@"."];
        NSString *path = main ? app : [app stringByAppendingPathComponent:rel];
        NSDictionary *info = infoOf(path);
        if (!info) fail(@"无法读取 %@ 的 Info.plist", path);
        if (!main) {
            id old = info[@"NSExtension"], modern = info[@"EXAppExtensionAttributes"];
            NSString *kind = text([old isKindOfClass:NSDictionary.class] ? old[@"NSExtensionPointIdentifier"] : nil);
            if (!kind.length && [modern isKindOfClass:NSDictionary.class]) kind = text(modern[@"EXExtensionPointIdentifier"]);
            Kind state = extensionKind(kind);
            statuses[rel] = @{@"kind":kind, @"status":state == Kind::unsupported ? @"removed" :
                                            state == Kind::supported ? @"supported" : @"unverified"};
            if (state == Kind::unsupported) {
                if (![NSFileManager.defaultManager removeItemAtPath:path error:nil]) fail(@"无法移除不支持的扩展 %@", path);
                [removed addObject:rel];
                continue;
            }
        }
        if (info[@"UISupportedDevices"]) [restrictions addObject:rel];
        if (info[@"MinimumOSVersion"]) {
            if (!ELVersionNumber(info[@"MinimumOSVersion"])) fail(@"%@ 的 MinimumOSVersion 无效", path);
            original[rel] = info[@"MinimumOSVersion"];
        }
        lowerMinimum(path, minimum);
        NSDictionary *final = infoOf(path);
        if (!final || final[@"UISupportedDevices"] || ELVersionNumber(final[@"MinimumOSVersion"]) > ELVersionNumber(minimum))
            fail(@"无法核对 %@ 的系统要求", path);
    }
    NSInteger textsWritten = (version >> 16) == 15 ? writeOlderTexts15(app) : 0;
    return @{@"original_minimums":original, @"minimum_target":minimum, @"removed":removed,
             @"device_restrictions_removed":restrictions, @"extension_points":statuses,
             @"texts_written":@(textsWritten)};
}
} // namespace bundle

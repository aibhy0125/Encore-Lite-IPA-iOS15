// EncoreSideLoadFix.mm
// Official compatibility shim embedded by Encore-IPA converter into converted apps.
// NOT a diagnostic probe: no UI, no overlay, no buttons, no inline code patching.
// Uses only:
//   1) Data-section function pointer replacement (GOT / symbol ptr slots via vm_read_overwrite + vm_protect RW).
//   2) ObjC method_setImplementation swizzling for App Group container fallback.
//   3) Proven UIKit first-frame window kick (encoreWindowChange + makeKeyWindow), stops as soon as content renders.
//
// Keychain -34018 strategy (validated against WAImmortal v2027.1.8 & LiveContainer SecItem.m):
//   - Always call original function first with untouched parameters.
//   - Only when it returns errSecMissingEntitlement (-34018):
//     Retry A: remove kSecAttrAccessGroup (including nested private/public key attrs).
//     Retry B: also remove kSecAttrSynchronizable / kSecAttrSynchronizableAny.
//     Retry C: set kSecAttrAccessGroup to a runtime-probed accessible group from this process's entitlements.
// Never touches swift_demangle / swift_getTypeName, never suspends threads, never modifies executable pages.

#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#import <Security/Security.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach/mach.h>
#import <mach/vm_map.h>
#import <sys/mman.h>
#import <sys/stat.h>
#import <fcntl.h>
#import <unistd.h>
#import <dlfcn.h>
#import <stdint.h>
#import <string.h>
#include <atomic>
#include <string>
#import <vector>

#pragma mark - Minimal local file log (no UI)

static NSLock *g_logLock = nil;
static std::string g_logPath;
static std::atomic<int> g_errLogCount(0);
static std::atomic<int> g_okLogCount(0);
static std::atomic<int> g_kcRecoverCount(0);
static std::atomic<int> g_groupFallbackCount(0);

static NSString *encTimestamp(void) {
    NSDateFormatter *df = [[NSDateFormatter alloc] init];
    df.dateFormat = @"HH:mm:ss.SSS";
    return [df stringFromDate:[NSDate date]];
}

static void writeLogLine(NSString *line) {
    if (!line) return;
    @autoreleasepool {
        NSLock *lock = g_logLock;
        if (lock) [lock lock];
        @try {
            std::string p = g_logPath;
            if (p.empty()) {
                NSString *dir = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/EncoreFix"];
                [[NSFileManager defaultManager] createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
                g_logPath = [dir stringByAppendingPathComponent:@"fix_log.txt"].UTF8String;
                p = g_logPath;
            }
            NSString *entry = [NSString stringWithFormat:@"[%@] %@\n", encTimestamp(), line];
            int fd = open(p.c_str(), O_WRONLY | O_CREAT | O_APPEND, 0644);
            if (fd >= 0) {
                const char *s = entry.UTF8String;
                if (s) write(fd, s, strlen(s));
                close(fd);
            }
        } @catch (...) {}
        if (lock) [lock unlock];
    }
}

static void writeLogLineLimited(std::atomic<int> &counter, int maxCount, NSString *line) {
    int cur = counter.load();
    if (cur >= maxCount) return;
    if (counter.compare_exchange_strong(cur, cur + 1)) {
        writeLogLine([line stringByAppendingFormat:@" (log#%d)", cur + 1]);
    }
}

#pragma mark - Original Security.framework function pointers

static OSStatus (*g_orig_SecItemAdd)(CFDictionaryRef, CFTypeRef *) = NULL;
static OSStatus (*g_orig_SecItemCopyMatching)(CFDictionaryRef, CFTypeRef *) = NULL;
static OSStatus (*g_orig_SecItemUpdate)(CFDictionaryRef, CFDictionaryRef) = NULL;
static OSStatus (*g_orig_SecItemDelete)(CFDictionaryRef) = NULL;
static SecKeyRef (*g_orig_SecKeyCreateRandomKey)(CFDictionaryRef, CFErrorRef *) = NULL;
static SecKeyRef (*g_orig_SecKeyCreateWithData)(CFDataRef, CFDictionaryRef, CFErrorRef *) = NULL;
static OSStatus (*g_orig_SecKeyGeneratePair)(CFDictionaryRef, SecKeyRef *, SecKeyRef *) = NULL;

static CFStringRef g_usableAccessGroup = NULL;  // owned (+1 via CFBridgingRetain), never released

static NSString *describeSecDictBrief(CFDictionaryRef dict) {
    if (!dict) return @"(null dict)";
    @try {
        NSDictionary *d = (__bridge NSDictionary *)dict;
        id svc = d[(__bridge id)kSecAttrService];
        id acc = d[(__bridge id)kSecAttrAccount];
        id grp = d[(__bridge id)kSecAttrAccessGroup];
        NSMutableString *s = [NSMutableString string];
        if ([svc isKindOfClass:[NSString class]]) [s appendFormat:@"svc=%@ ", svc];
        if ([acc isKindOfClass:[NSString class]]) [s appendFormat:@"acct=%@ ", acc];
        if ([grp isKindOfClass:[NSString class]]) [s appendFormat:@"grp=%@", grp];
        if (s.length == 0) [s appendFormat:@"keys=%lu", (unsigned long)d.count];
        return s;
    } @catch (...) { return @"(unprintable dict)"; }
}

// Copy dictionary, optionally removing accessGroup / replacing accessGroup / removing synchronizable.
// Handles nested kSecPrivateKeyAttrs and kSecPublicKeyAttrs dictionaries.
// Returns NULL if nothing was changed (caller should reuse original dict).
static CFDictionaryRef copySanitizedSecDict(CFDictionaryRef dict, BOOL stripSync, BOOL stripGroup, CFStringRef replaceGroup, BOOL *outModified) {
    if (outModified) *outModified = NO;
    if (!dict || CFGetTypeID(dict) != CFDictionaryGetTypeID()) return NULL;

    @autoreleasepool {
        NSMutableDictionary *mut = [(__bridge NSDictionary *)dict mutableCopy];
        if (!mut) return NULL;
        BOOL changed = NO;

        CFStringRef groupKey = kSecAttrAccessGroup;
        id curGroup = (__bridge id)CFDictionaryGetValue(dict, groupKey);
        if (replaceGroup) {
            if (!curGroup || CFGetTypeID((CFTypeRef)curGroup) != CFStringGetTypeID() ||
                !CFEqual((CFTypeRef)curGroup, (CFTypeRef)replaceGroup)) {
                mut[(__bridge id)groupKey] = (__bridge id)replaceGroup;
                changed = YES;
            }
        } else if (stripGroup && curGroup != nil) {
            [mut removeObjectForKey:(__bridge id)groupKey];
            changed = YES;
        }

        if (stripSync) {
            if (CFDictionaryContainsKey(dict, kSecAttrSynchronizable)) {
                [mut removeObjectForKey:(__bridge id)kSecAttrSynchronizable];
                changed = YES;
            }
            CFTypeRef syncAny = (CFTypeRef)kSecAttrSynchronizableAny;
            if (syncAny && CFDictionaryContainsKey(dict, syncAny)) {
                [mut removeObjectForKey:(__bridge id)syncAny];
                changed = YES;
            }
        }

        // Nested private / public key attribute dictionaries (used by SecKeyGeneratePair / SecItemAdd keys).
        const CFStringRef nestedKeys[2] = { kSecPrivateKeyAttrs, kSecPublicKeyAttrs };
        for (int i = 0; i < 2; i++) {
            id sub = mut[(__bridge id)nestedKeys[i]];
            if (sub && [sub isKindOfClass:[NSDictionary class]]) {
                BOOL subMod = NO;
                CFDictionaryRef subCopy = copySanitizedSecDict((__bridge CFDictionaryRef)sub, stripSync, stripGroup, replaceGroup, &subMod);
                if (subMod && subCopy) {
                    mut[(__bridge id)nestedKeys[i]] = CFBridgingRelease(subCopy);
                    changed = YES;
                }
            }
        }

        if (!changed) return NULL;
        if (outModified) *outModified = YES;
        return (__bridge_retained CFDictionaryRef)mut;
    }
}

static const void *kSecAttrSyncAnyPtr(void) {
    return (const void *)kSecAttrSynchronizableAny;
}

#pragma mark - SecItem wrappers (only retry when original returns errSecMissingEntitlement = -34018)

static OSStatus hook_SecItemAdd(CFDictionaryRef attributes, CFTypeRef *result) {
    OSStatus (*fn)(CFDictionaryRef, CFTypeRef *) = g_orig_SecItemAdd ?: &SecItemAdd;
    OSStatus st = fn(attributes, result);
    if (st != errSecMissingEntitlement || !attributes) return st;

    writeLogLineLimited(g_errLogCount, 30, [NSString stringWithFormat:@"SecItemAdd -34018: %@", describeSecDictBrief(attributes)]);

    BOOL mod = NO;
    CFDictionaryRef s1 = copySanitizedSecDict(attributes, NO, YES, NULL, &mod);
    if (mod && s1) { st = fn(s1, result); CFRelease(s1); }
    if (st == errSecMissingEntitlement) {
        CFDictionaryRef s2 = copySanitizedSecDict(attributes, YES, YES, NULL, &mod);
        if (mod && s2) { st = fn(s2, result); CFRelease(s2); }
    }
    if (st == errSecMissingEntitlement && g_usableAccessGroup) {
        CFDictionaryRef s3 = copySanitizedSecDict(attributes, YES, NO, g_usableAccessGroup, &mod);
        if (mod && s3) { st = fn(s3, result); CFRelease(s3); }
    }
    if (st != errSecMissingEntitlement) {
        g_kcRecoverCount.fetch_add(1);
        writeLogLineLimited(g_okLogCount, 30, [NSString stringWithFormat:@"SecItemAdd recovered via fallback -> st=%d", (int)st]);
    }
    return st;
}

static OSStatus hook_SecItemCopyMatching(CFDictionaryRef query, CFTypeRef *result) {
    OSStatus (*fn)(CFDictionaryRef, CFTypeRef *) = g_orig_SecItemCopyMatching ?: &SecItemCopyMatching;
    OSStatus st = fn(query, result);
    if (st != errSecMissingEntitlement || !query) return st;

    writeLogLineLimited(g_errLogCount, 30, [NSString stringWithFormat:@"SecItemCopyMatching -34018: %@", describeSecDictBrief(query)]);

    BOOL mod = NO;
    CFDictionaryRef s1 = copySanitizedSecDict(query, NO, YES, NULL, &mod);
    if (mod && s1) { st = fn(s1, result); CFRelease(s1); }
    if (st == errSecMissingEntitlement) {
        CFDictionaryRef s2 = copySanitizedSecDict(query, YES, YES, NULL, &mod);
        if (mod && s2) { st = fn(s2, result); CFRelease(s2); }
    }
    if (st == errSecMissingEntitlement && g_usableAccessGroup) {
        CFDictionaryRef s3 = copySanitizedSecDict(query, YES, NO, g_usableAccessGroup, &mod);
        if (mod && s3) { st = fn(s3, result); CFRelease(s3); }
    }
    if (st != errSecMissingEntitlement) {
        g_kcRecoverCount.fetch_add(1);
        writeLogLineLimited(g_okLogCount, 30, [NSString stringWithFormat:@"SecItemCopyMatching recovered via fallback -> st=%d (errSecItemNotFound=-25300 is normal)", (int)st]);
    }
    return st;
}

static OSStatus hook_SecItemUpdate(CFDictionaryRef query, CFDictionaryRef attributesToUpdate) {
    OSStatus (*fn)(CFDictionaryRef, CFDictionaryRef) = g_orig_SecItemUpdate ?: &SecItemUpdate;
    OSStatus st = fn(query, attributesToUpdate);
    if (st != errSecMissingEntitlement) return st;

    writeLogLineLimited(g_errLogCount, 30, [NSString stringWithFormat:@"SecItemUpdate -34018: %@", describeSecDictBrief(query)]);

    BOOL qm = NO, am = NO;
    CFDictionaryRef q1 = copySanitizedSecDict(query, NO, YES, NULL, &qm);
    CFDictionaryRef a1 = copySanitizedSecDict(attributesToUpdate, NO, YES, NULL, &am);
    if (qm || am) st = fn(q1 ?: query, a1 ?: attributesToUpdate);
    if (q1) CFRelease(q1);
    if (a1) CFRelease(a1);

    if (st == errSecMissingEntitlement) {
        qm = NO; am = NO;
        CFDictionaryRef q2 = copySanitizedSecDict(query, YES, YES, NULL, &qm);
        CFDictionaryRef a2 = copySanitizedSecDict(attributesToUpdate, YES, YES, NULL, &am);
        if (qm || am) st = fn(q2 ?: query, a2 ?: attributesToUpdate);
        if (q2) CFRelease(q2);
        if (a2) CFRelease(a2);
    }
    if (st == errSecMissingEntitlement && g_usableAccessGroup) {
        qm = NO; am = NO;
        CFDictionaryRef q3 = copySanitizedSecDict(query, YES, NO, g_usableAccessGroup, &qm);
        CFDictionaryRef a3 = copySanitizedSecDict(attributesToUpdate, YES, NO, g_usableAccessGroup, &am);
        if (qm || am) st = fn(q3 ?: query, a3 ?: attributesToUpdate);
        if (q3) CFRelease(q3);
        if (a3) CFRelease(a3);
    }
    if (st != errSecMissingEntitlement) {
        g_kcRecoverCount.fetch_add(1);
        writeLogLineLimited(g_okLogCount, 30, [NSString stringWithFormat:@"SecItemUpdate recovered via fallback -> st=%d", (int)st]);
    }
    return st;
}

static OSStatus hook_SecItemDelete(CFDictionaryRef query) {
    OSStatus (*fn)(CFDictionaryRef) = g_orig_SecItemDelete ?: &SecItemDelete;
    OSStatus st = fn(query);
    if (st != errSecMissingEntitlement || !query) return st;

    writeLogLineLimited(g_errLogCount, 30, [NSString stringWithFormat:@"SecItemDelete -34018: %@", describeSecDictBrief(query)]);

    BOOL mod = NO;
    CFDictionaryRef s1 = copySanitizedSecDict(query, NO, YES, NULL, &mod);
    if (mod && s1) { st = fn(s1); CFRelease(s1); }
    if (st == errSecMissingEntitlement) {
        CFDictionaryRef s2 = copySanitizedSecDict(query, YES, YES, NULL, &mod);
        if (mod && s2) { st = fn(s2); CFRelease(s2); }
    }
    if (st == errSecMissingEntitlement && g_usableAccessGroup) {
        CFDictionaryRef s3 = copySanitizedSecDict(query, YES, NO, g_usableAccessGroup, &mod);
        if (mod && s3) { st = fn(s3); CFRelease(s3); }
    }
    if (st != errSecMissingEntitlement) {
        g_kcRecoverCount.fetch_add(1);
        writeLogLineLimited(g_okLogCount, 30, [NSString stringWithFormat:@"SecItemDelete recovered via fallback -> st=%d", (int)st]);
    }
    return st;
}

static inline BOOL isMissingEntErr(CFErrorRef err) {
    return err && CFErrorGetCode(err) == (CFIndex)errSecMissingEntitlement;
}

static SecKeyRef runSecKeyCreateAttempts(
    CFDictionaryRef parameters,
    CFErrorRef *outError,
    SecKeyRef (*fnOrig)(CFDictionaryRef, CFErrorRef *),
    const char *label) {
    CFErrorRef localErr = NULL;
    SecKeyRef key = fnOrig(parameters, &localErr);
    if (key || !parameters || !isMissingEntErr(localErr)) {
        if (outError) *outError = localErr; else if (localErr) CFRelease(localErr);
        return key;
    }

    writeLogLineLimited(g_errLogCount, 30, [NSString stringWithFormat:@"%@ -34018: %@", [NSString stringWithUTF8String:label], describeSecDictBrief(parameters)]);

    BOOL mod = NO;
    CFDictionaryRef s1 = copySanitizedSecDict(parameters, NO, YES, NULL, &mod);
    if (mod && s1) {
        if (localErr) { CFRelease(localErr); localErr = NULL; }
        key = fnOrig(s1, &localErr);
        CFRelease(s1);
    }
    if (!key && isMissingEntErr(localErr)) {
        CFDictionaryRef s2 = copySanitizedSecDict(parameters, YES, YES, NULL, &mod);
        if (mod && s2) {
            CFRelease(localErr); localErr = NULL;
            key = fnOrig(s2, &localErr);
            CFRelease(s2);
        }
    }
    if (!key && isMissingEntErr(localErr) && g_usableAccessGroup) {
        CFDictionaryRef s3 = copySanitizedSecDict(parameters, YES, NO, g_usableAccessGroup, &mod);
        if (mod && s3) {
            CFRelease(localErr); localErr = NULL;
            key = fnOrig(s3, &localErr);
            CFRelease(s3);
        }
    }
    if (key) {
        g_kcRecoverCount.fetch_add(1);
        writeLogLine([NSString stringWithFormat:@"%@ recovered via fallback", [NSString stringWithUTF8String:label]]);
    }
    if (outError) *outError = localErr; else if (localErr) CFRelease(localErr);
    return key;
}

static SecKeyRef hook_SecKeyCreateRandomKey(CFDictionaryRef parameters, CFErrorRef *error) {
    return runSecKeyCreateAttempts(parameters, error, g_orig_SecKeyCreateRandomKey ?: &SecKeyCreateRandomKey, "SecKeyCreateRandomKey");
}

static SecKeyRef runSecKeyCreateWithDataAttempts(CFDataRef keyData, CFDictionaryRef parameters, CFErrorRef *outError) {
    SecKeyRef (*fn)(CFDataRef, CFDictionaryRef, CFErrorRef *) = g_orig_SecKeyCreateWithData ?: &SecKeyCreateWithData;
    CFErrorRef localErr = NULL;
    SecKeyRef key = fn(keyData, parameters, &localErr);
    if (key || !parameters || !isMissingEntErr(localErr)) {
        if (outError) *outError = localErr; else if (localErr) CFRelease(localErr);
        return key;
    }
    writeLogLineLimited(g_errLogCount, 30, [NSString stringWithFormat:@"SecKeyCreateWithData -34018: %@", describeSecDictBrief(parameters)]);

    BOOL mod = NO;
    CFDictionaryRef s1 = copySanitizedSecDict(parameters, NO, YES, NULL, &mod);
    if (mod && s1) {
        if (localErr) { CFRelease(localErr); localErr = NULL; }
        key = fn(keyData, s1, &localErr);
        CFRelease(s1);
    }
    if (!key && isMissingEntErr(localErr)) {
        CFDictionaryRef s2 = copySanitizedSecDict(parameters, YES, YES, NULL, &mod);
        if (mod && s2) {
            CFRelease(localErr); localErr = NULL;
            key = fn(keyData, s2, &localErr);
            CFRelease(s2);
        }
    }
    if (!key && isMissingEntErr(localErr) && g_usableAccessGroup) {
        CFDictionaryRef s3 = copySanitizedSecDict(parameters, YES, NO, g_usableAccessGroup, &mod);
        if (mod && s3) {
            CFRelease(localErr); localErr = NULL;
            key = fn(keyData, s3, &localErr);
            CFRelease(s3);
        }
    }
    if (key) {
        g_kcRecoverCount.fetch_add(1);
        writeLogLine(@"SecKeyCreateWithData recovered via fallback");
    }
    if (outError) *outError = localErr; else if (localErr) CFRelease(localErr);
    return key;
}

static SecKeyRef hook_SecKeyCreateWithData(CFDataRef keyData, CFDictionaryRef parameters, CFErrorRef *error) {
    return runSecKeyCreateWithDataAttempts(keyData, parameters, error);
}

static OSStatus hook_SecKeyGeneratePair(CFDictionaryRef parameters, SecKeyRef *publicKey, SecKeyRef *privateKey) {
    OSStatus (*fn)(CFDictionaryRef, SecKeyRef *, SecKeyRef *) = g_orig_SecKeyGeneratePair ?: &SecKeyGeneratePair;
    OSStatus st = fn(parameters, publicKey, privateKey);
    if (st != errSecMissingEntitlement || !parameters) return st;

    writeLogLineLimited(g_errLogCount, 30, [NSString stringWithFormat:@"SecKeyGeneratePair -34018: %@", describeSecDictBrief(parameters)]);

    BOOL mod = NO;
    CFDictionaryRef s1 = copySanitizedSecDict(parameters, NO, YES, NULL, &mod);
    if (mod && s1) { st = fn(s1, publicKey, privateKey); CFRelease(s1); }
    if (st == errSecMissingEntitlement) {
        CFDictionaryRef s2 = copySanitizedSecDict(parameters, YES, YES, NULL, &mod);
        if (mod && s2) { st = fn(s2, publicKey, privateKey); CFRelease(s2); }
    }
    if (st == errSecMissingEntitlement && g_usableAccessGroup) {
        CFDictionaryRef s3 = copySanitizedSecDict(parameters, YES, NO, g_usableAccessGroup, &mod);
        if (mod && s3) { st = fn(s3, publicKey, privateKey); CFRelease(s3); }
    }
    if (st != errSecMissingEntitlement) {
        g_kcRecoverCount.fetch_add(1);
        writeLogLine([NSString stringWithFormat:@"SecKeyGeneratePair recovered via fallback -> st=%d", (int)st]);
    }
    return st;
}

#pragma mark - Read entitlements of main binary & probe usable keychain group

static uint32_t readBE32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static NSData *readMainEntitlementsData(void) {
    @autoreleasepool {
        NSString *exe = [[NSBundle mainBundle] executablePath];
        NSFileHandle *fh = [NSFileHandle fileHandleForReadingAtPath:exe];
        if (!fh) return nil;
        @try {
            NSData *head = [fh readDataOfLength:32];
            if (head.length < 32) { [fh closeFile]; return nil; }
            uint32_t magic = 0; memcpy(&magic, head.bytes, 4);
            if (magic != 0xfeedfacf) { [fh closeFile]; return nil; }
            uint32_t ncmds = 0; memcpy(&ncmds, (const uint8_t *)head.bytes + 16, 4);
            NSData *cmdData = [fh readDataOfLength:(ncmds * 64 > 65536 ? 65536 : ncmds * 64 + 64)];
            const uint8_t *p = (const uint8_t *)cmdData.bytes;
            size_t len = cmdData.length;
            size_t off = 0;
            for (uint32_t i = 0; i < ncmds && off + 8 <= len; i++) {
                uint32_t cmd = 0, sz = 0; memcpy(&cmd, p + off, 4); memcpy(&sz, p + off + 4, 4);
                if (sz < 8 || off + sz > len) break;
                if (cmd == 0x1D /*LC_CODE_SIGNATURE*/) {
                    uint32_t dataoff = 0, datasize = 0; memcpy(&dataoff, p + off + 8, 4); memcpy(&datasize, p + off + 12, 4);
                    if (dataoff && datasize >= 16 && datasize < (16 << 20)) {
                        [fh seekToFileOffset:dataoff];
                        NSData *cs = [fh readDataOfLength:datasize];
                        [fh closeFile];
                        const uint8_t *c = (const uint8_t *)cs.bytes;
                        if (cs.length >= 8) {
                            uint32_t cmagic = readBE32(c);
                            if (cmagic == 0xFADE7171) { // standalone entitlements blob
                                uint32_t blen = readBE32(c + 4);
                                if (blen >= 8 && blen <= cs.length) return [NSData dataWithBytes:c + 8 length:blen - 8];
                            } else if (cmagic == 0xFADE0CC0 && cs.length >= 12) { // superblob
                                uint32_t cnt = readBE32(c + 8);
                                for (uint32_t k = 0; k < cnt && (12 + 8 * (k + 1)) <= cs.length; k++) {
                                    uint32_t ctype = readBE32(c + 12 + 8 * k);
                                    uint32_t boff = readBE32(c + 16 + 8 * k);
                                    if ((ctype == 5 || ctype == 0xFADE7171) && boff + 8 <= cs.length) {
                                        const uint8_t *b = c + boff;
                                        if (readBE32(b) == 0xFADE7171) {
                                            uint32_t blen = readBE32(b + 4);
                                            if (blen >= 8 && boff + blen <= cs.length) return [NSData dataWithBytes:b + 8 length:blen - 8];
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                off += sz;
            }
            [fh closeFile];
        } @catch (...) { try { [fh closeFile]; } catch (...) {} }
        return nil;
    }
}

static void probeUsableAccessGroup(void) {
    OSStatus (*rawCopy)(CFDictionaryRef, CFTypeRef *) = g_orig_SecItemCopyMatching ?: &SecItemCopyMatching;

    // 1. Baseline: does default group (no explicit accessGroup) work?
    NSDictionary *baseQuery = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrAccount: @"__enc_fix_probe_acct__",
        (__bridge id)kSecAttrService: @"__enc_fix_probe_svc__",
        (__bridge id)kSecReturnData: @NO
    };
    OSStatus defSt = rawCopy((__bridge CFDictionaryRef)baseQuery, NULL);

    NSMutableArray<NSString *> *candidates = [NSMutableArray array];
    NSString *appId = nil;
    NSData *entData = readMainEntitlementsData();
    if (entData) {
        NSDictionary *ent = [NSPropertyListSerialization propertyListWithData:entData options:NSPropertyListImmutable format:NULL error:nil];
        if ([ent isKindOfClass:[NSDictionary class]]) {
            id ai = ent[@"application-identifier"];
            if ([ai isKindOfClass:[NSString class]] && [ai length]) appId = ai;
            id kag = ent[@"keychain-access-groups"];
            if ([kag isKindOfClass:[NSArray class]]) {
                for (id item in (NSArray *)kag) {
                    if ([item isKindOfClass:[NSString class]] && [item length] && [item rangeOfString:@"*"].location == NSNotFound) {
                        if (![candidates containsObject:item]) [candidates addObject:item];
                    }
                }
            }
            id ags = ent[@"com.apple.security.application-groups"];
            if ([ags isKindOfClass:[NSArray class]]) {
                for (id item in (NSArray *)ags) {
                    if ([item isKindOfClass:[NSString class]] && [item length]) {
                        if (![candidates containsObject:item]) [candidates addObject:item];
                    }
                }
            }
            writeLogLine([NSString stringWithFormat:@"Entitlements read OK: application-identifier=%@ keychain-access-groups=%@", appId ?: @"nil", kag ?: @"nil"]);
        }
    } else {
        writeLogLine(@"No LC_CODE_SIGNATURE entitlements found in main executable");
    }
    if (appId && ![candidates containsObject:appId]) [candidates insertObject:appId atIndex:0];

    writeLogLine([NSString stringWithFormat:@"Default keychain group probe status=%d (errSecItemNotFound=-25300 means usable)", (int)defSt]);

    int probedCount = 0;
    for (NSString *g in candidates) {
        if (++probedCount > 16) break;
        NSDictionary *q = @{
            (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
            (__bridge id)kSecAttrAccessGroup: g,
            (__bridge id)kSecAttrAccount: @"__enc_fix_probe_acct__",
            (__bridge id)kSecAttrService: @"__enc_fix_probe_svc__",
            (__bridge id)kSecReturnData: @NO
        };
        OSStatus st = rawCopy((__bridge CFDictionaryRef)q, NULL);
        writeLogLine([NSString stringWithFormat:@"Probe candidate group '%@' -> st=%d", g, (int)st]);
        if (st != errSecMissingEntitlement) {
            g_usableAccessGroup = (CFStringRef)CFBridgingRetain(g);
            writeLogLine([NSString stringWithFormat:@"Selected fallback access group: '%@'", g]);
            return;
        }
    }
    writeLogLine(@"No specific fallback access group passed probe; using strip-group / strip-sync fallback only.");
}

#pragma mark - Data-section function pointer rebinding (NO code page modification)

struct SlotTarget {
    const char *name;
    uint64_t origAddr;
    uint64_t replAddr;
    int count;
};

static vm_prot_t protectionOfPage(vm_address_t pageAddr, BOOL *outOk) {
    vm_address_t addr = pageAddr;
    vm_size_t size = 0;
    struct vm_region_basic_info_64 info;
    mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t obj = MACH_PORT_NULL;
    if (outOk) *outOk = NO;
    kern_return_t kr = vm_region_64(mach_task_self(), &addr, &size, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &cnt, &obj);
    if (kr != KERN_SUCCESS) return VM_PROT_READ;
    if (pageAddr < addr || pageAddr >= addr + size) return VM_PROT_READ;
    if (outOk) *outOk = YES;
    return info.protection;
}

static void rebindDataSectionPointers(const char *passLabel, SlotTarget *targets, size_t targetCount) {
    uint32_t imageCount = _dyld_image_count();
    for (uint32_t i = 0; i < imageCount; i++) {
        const struct mach_header_64 *mh = (const struct mach_header_64 *)_dyld_get_image_header(i);
        if (!mh) continue;
        // Skip ourselves so our own internal pointer tables stay untouched
        const char *imgName = _dyld_get_image_name(i);
        if (imgName && strstr(imgName, "EncoreSideLoadFix")) continue;
        if (mh->magic != MH_MAGIC_64) continue;

        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        size_t off = sizeof(struct mach_header_64);
        for (uint32_t c = 0; c < mh->ncmds; c++) {
            const struct load_command *lc = (const struct load_command *)((const uint8_t *)mh + off);
            if (!lc || lc->cmdsize < 8) break;
            if (lc->cmd == LC_SEGMENT_64) {
                const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
                bool isDataSeg = (strcmp(seg->segname, "__DATA") == 0 ||
                                  strcmp(seg->segname, "__DATA_CONST") == 0 ||
                                  strcmp(seg->segname, "__DATA_DIRTY") == 0);
                if (isDataSeg) {
                    unsigned long nsects = seg->nsects;
                    const struct section_64 *sects = (const struct section_64 *)(seg + 1);
                    for (unsigned long s = 0; s < nsects; s++) {
                        const char *sn = sects[s].sectname;
                        uint32_t sectType = (sects[s].flags & SECTION_TYPE);
                        // Scan all data sections (covers __got, __la_symbol_ptr, chained fixup slots, __data, __const),
                        // skip only literal string tables. Never touch __TEXT / code pages.
                        bool scanSect = (sectType != S_CSTRING_LITERALS);
                        if (!scanSect) continue;
                        uintptr_t secStart = (uintptr_t)slide + (uintptr_t)sects[s].addr;
                        uint64_t secSize = sects[s].size;
                        if (!secStart || secSize < 8 || secSize > (256ULL << 20)) continue;

                        const vm_size_t pageSize = 4096;
                        for (uintptr_t page = (secStart & ~(uintptr_t)(pageSize - 1)); page < secStart + secSize; page += pageSize) {
                            uintptr_t lo = (page > secStart) ? page : secStart;
                            uintptr_t hi = (page + pageSize < secStart + secSize) ? (page + pageSize) : (secStart + secSize);
                            lo &= ~(uintptr_t)7;
                            hi &= ~(uintptr_t)7;
                            if (hi <= lo) continue;

                            uint64_t buf[512];
                            memset(buf, 0, sizeof(buf));
                            vm_size_t outSize = 0;
                            vm_size_t want = (vm_size_t)(pageSize < hi - (page & ~(uintptr_t)(pageSize - 1)) ? pageSize : hi - (page & ~(uintptr_t)(pageSize - 1)));
                            kern_return_t kr = vm_read_overwrite(mach_task_self(), (vm_address_t)(page & ~(uintptr_t)(pageSize - 1)), want, (vm_offset_t)buf, &outSize);
                            if (kr != KERN_SUCCESS || outSize == 0) continue;

                            uintptr_t pageBase = page & ~(uintptr_t)(pageSize - 1);
                            for (uintptr_t p = lo; p + 8 <= hi; p += 8) {
                                size_t idx = (p - pageBase) / 8;
                                if (idx >= 512) continue;
                                uint64_t val = buf[idx];
                                if (!val) continue;
                                uint64_t clean = val & 0x0000FFFFFFFFFFFFULL;
                                for (size_t t = 0; t < targetCount; t++) {
                                    if (targets[t].origAddr == clean) {
                                        // Verify & write under temporary RW protection on just this data page
                                        BOOL ok = NO;
                                        vm_prot_t oldProt = protectionOfPage((vm_address_t)p, &ok);
                                        if (ok && (oldProt & VM_PROT_WRITE)) {
                                            // Already writable (__DATA): direct atomic store
                                            *(volatile uint64_t *)p = targets[t].replAddr;
                                            targets[t].count++;
                                        } else {
                                            kern_return_t pkr = vm_protect(mach_task_self(), (vm_address_t)pageBase, pageSize, FALSE, oldProt | VM_PROT_WRITE);
                                            if (pkr == KERN_SUCCESS) {
                                                *(volatile uint64_t *)p = targets[t].replAddr;
                                                targets[t].count++;
                                                vm_protect(mach_task_self(), (vm_address_t)pageBase, pageSize, FALSE, oldProt);
                                            }
                                        }
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            off += lc->cmdsize;
            if (off > mh->sizeofcmds) break;
        }
    }

    int sum = 0;
    NSMutableString *detail = [NSMutableString string];
    for (size_t t = 0; t < targetCount; t++) {
        if (targets[t].count > 0) [detail appendFormat:@"%s=%d ", targets[t].name, targets[t].count];
        sum += targets[t].count;
        targets[t].count = 0;
    }
    writeLogLine([NSString stringWithFormat:@"Pointer rebinding pass '%s' totalReplaced=%d %@",
                  [NSString stringWithUTF8String:passLabel].UTF8String, sum, detail]);
}

static void runAllRebindings(const char *passLabel) {
    @autoreleasepool {
        SlotTarget targets[] = {
            { "SecItemAdd", (uint64_t)(uintptr_t)g_orig_SecItemAdd, (uint64_t)(uintptr_t)&hook_SecItemAdd, 0 },
            { "SecItemCopyMatching", (uint64_t)(uintptr_t)g_orig_SecItemCopyMatching, (uint64_t)(uintptr_t)&hook_SecItemCopyMatching, 0 },
            { "SecItemUpdate", (uint64_t)(uintptr_t)g_orig_SecItemUpdate, (uint64_t)(uintptr_t)&hook_SecItemUpdate, 0 },
            { "SecItemDelete", (uint64_t)(uintptr_t)g_orig_SecItemDelete, (uint64_t)(uintptr_t)&hook_SecItemDelete, 0 },
            { "SecKeyCreateRandomKey", (uint64_t)(uintptr_t)g_orig_SecKeyCreateRandomKey, (uint64_t)(uintptr_t)&hook_SecKeyCreateRandomKey, 0 },
            { "SecKeyCreateWithData", (uint64_t)(uintptr_t)g_orig_SecKeyCreateWithData, (uint64_t)(uintptr_t)&hook_SecKeyCreateWithData, 0 },
            { "SecKeyGeneratePair", (uint64_t)(uintptr_t)g_orig_SecKeyGeneratePair, (uint64_t)(uintptr_t)&hook_SecKeyGeneratePair, 0 },
        };
        rebindDataSectionPointers(passLabel, targets, sizeof(targets) / sizeof(targets[0]));
    }
}

#pragma mark - App Group container fallback (ObjC method_setImplementation only)

static IMP g_origContainerURLIMP = NULL;
static NSMutableSet *g_loggedGroups = nil;

static NSURL *hook_containerURLForGroup(id self, SEL _cmd, NSString *groupID) {
    NSURL *url = nil;
    if (g_origContainerURLIMP) {
        @try {
            url = ((NSURL *(*)(id, SEL, NSString *))g_origContainerURLIMP)(self, _cmd, groupID);
        } @catch (...) { url = nil; }
    }
    if (url != nil) return url;

    if (![groupID isKindOfClass:[NSString class]] || groupID.length == 0 ||
        [groupID rangeOfString:@"/"].location != NSNotFound ||
        [groupID rangeOfString:@"\\"].location != NSNotFound ||
        [groupID rangeOfString:@".."].location != NSNotFound) {
        return nil;
    }

    @autoreleasepool {
        NSString *base = [NSSearchPathForDirectoriesInDomains(NSApplicationSupportDirectory, NSUserDomainMask, YES) firstObject];
        if (!base.length) return nil;
        NSString *dir = [[base stringByAppendingPathComponent:@"EncoreAppGroups"] stringByAppendingPathComponent:groupID];
        [[NSFileManager defaultManager] createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
        g_groupFallbackCount.fetch_add(1);
        [g_logLock lock];
        BOOL firstForGroup = (g_loggedGroups && ![g_loggedGroups containsObject:groupID]);
        if (g_loggedGroups) [g_loggedGroups addObject:groupID];
        [g_logLock unlock];
        if (firstForGroup) {
            writeLogLine([NSString stringWithFormat:@"App Group container returned nil for '%@'; fallback to sandbox dir %@", groupID, dir]);
        }
        return [NSURL fileURLWithPath:dir isDirectory:YES];
    }
}

static void installAppGroupHooks(void) {
    @try {
        Method m = class_getInstanceMethod([NSFileManager class], @selector(containerURLForSecurityApplicationGroupIdentifier:));
        if (m) {
            g_origContainerURLIMP = method_getImplementation(m);
            method_setImplementation(m, (IMP)hook_containerURLForGroup);
            writeLogLine(@"Installed NSFileManager containerURLForSecurityApplicationGroupIdentifier: fallback hook");
        }
    } @catch (NSException *e) {
        writeLogLine([NSString stringWithFormat:@"installAppGroupHooks exception: %@", e.description]);
    }
}

#pragma mark - First-frame white screen recovery (proven in 035 & 036)

static int countSubviewsDeep(UIView *v, int depth) {
    if (!v || depth > 5) return 0;
    int n = 1;
    for (UIView *sub in v.subviews) n += countSubviewsDeep(sub, depth + 1);
    return n;
}

static UIWindow *findMainChatWindow(void) {
    @try {
        UIApplication *app = UIApplication.sharedApplication;
        for (UIWindow *w in app.windows) {
            if (w.windowLevel == UIWindowLevelNormal && !w.hidden) return w;
        }
        for (UIWindow *w in app.windows) {
            if (!w.hidden && w.windowLevel < 1000.0) return w;
        }
    } @catch (...) {}
    return nil;
}

static void autoFirstFrameTick(int attemptIdx) {
    dispatch_async(dispatch_get_main_queue(), ^{
        @try {
            static BOOL stopped = NO;
            if (stopped) return;
            UIWindow *mw = findMainChatWindow();
            if (!mw || !mw.rootViewController || !mw.rootViewController.isViewLoaded) {
                writeLogLine([NSString stringWithFormat:@"[firstFrame #%d] main window/rootVC not ready yet", attemptIdx]);
                return;
            }
            UIView *rootV = mw.rootViewController.view;
            int totalViews = countSubviewsDeep(rootV, 0);
            if (totalViews <= 4) {
                writeLogLine([NSString stringWithFormat:@"[firstFrame #%d] blank (views=%d), kick encoreWindowChange", attemptIdx, totalViews]);
                if (!mw.isKeyWindow) [mw makeKeyWindow];
                mw.hidden = NO;
                [mw setNeedsLayout];
                [mw layoutIfNeeded];
                void (*encWinChange)(void) = (void(*)(void))dlsym(RTLD_DEFAULT, "encoreWindowChange");
                if (encWinChange) encWinChange();
            } else {
                writeLogLine([NSString stringWithFormat:@"[firstFrame #%d] content rendered (views=%d). Auto-wakeup permanently stopped.", attemptIdx, totalViews]);
                stopped = YES;
            }
        } @catch (...) {}
    });
}

#pragma mark - Entry

__attribute__((constructor))
static void encoreSideLoadFixEntry(void) {
    @autoreleasepool {
        g_logLock = [[NSLock alloc] init];
        g_loggedGroups = [NSMutableSet set];

        NSString *dir = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/EncoreFix"];
        [[NSFileManager defaultManager] createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
        NSString *logFile = [dir stringByAppendingPathComponent:@"fix_log.txt"];
        // Fresh log per launch so it never grows unbounded (small size only).
        [[NSData data] writeToFile:logFile atomically:YES];
        g_logPath = logFile.UTF8String;

        writeLogLine(@"=== EncoreSideLoadFix v1.0 loaded (Keychain -34018 + AppGroup + first-frame fix) ===");
        writeLogLine([NSString stringWithFormat:@"PID=%d bundleID=%@ home=%@", getpid(), NSBundle.mainBundle.bundleIdentifier ?: @"", NSHomeDirectory()]);

        // Ensure Security.framework is loaded and resolve original symbols once.
        void *secH = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_LAZY | RTLD_LOCAL);
        g_orig_SecItemAdd = (OSStatus (*)(CFDictionaryRef, CFTypeRef *))(secH ? dlsym(secH, "SecItemAdd") : dlsym(RTLD_DEFAULT, "SecItemAdd"));
        g_orig_SecItemCopyMatching = (OSStatus (*)(CFDictionaryRef, CFTypeRef *))(secH ? dlsym(secH, "SecItemCopyMatching") : dlsym(RTLD_DEFAULT, "SecItemCopyMatching"));
        g_orig_SecItemUpdate = (OSStatus (*)(CFDictionaryRef, CFDictionaryRef))(secH ? dlsym(secH, "SecItemUpdate") : dlsym(RTLD_DEFAULT, "SecItemUpdate"));
        g_orig_SecItemDelete = (OSStatus (*)(CFDictionaryRef))(secH ? dlsym(secH, "SecItemDelete") : dlsym(RTLD_DEFAULT, "SecItemDelete"));
        g_orig_SecKeyCreateRandomKey = (SecKeyRef (*)(CFDictionaryRef, CFErrorRef *))(secH ? dlsym(secH, "SecKeyCreateRandomKey") : dlsym(RTLD_DEFAULT, "SecKeyCreateRandomKey"));
        g_orig_SecKeyCreateWithData = (SecKeyRef (*)(CFDataRef, CFDictionaryRef, CFErrorRef *))(secH ? dlsym(secH, "SecKeyCreateWithData") : dlsym(RTLD_DEFAULT, "SecKeyCreateWithData"));
        g_orig_SecKeyGeneratePair = (OSStatus (*)(CFDictionaryRef, SecKeyRef *, SecKeyRef *))(secH ? dlsym(secH, "SecKeyGeneratePair") : dlsym(RTLD_DEFAULT, "SecKeyGeneratePair"));

        // Probe entitlements & usable access group (pure original calls).
        @try { probeUsableAccessGroup(); } @catch (NSException *e) { writeLogLine([NSString stringWithFormat:@"probe exception: %@", e.description]); }

        // Install App Group container fallback via ObjC runtime.
        installAppGroupHooks();

        // Immediate pointer rebinding pass + late passes on background thread (never block main).
        runAllRebindings("ctor");

        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            @autoreleasepool {
                [NSThread sleepForTimeInterval:0.6];
                runAllRebindings("late-0.6s");
                [NSThread sleepForTimeInterval:1.4];
                runAllRebindings("late-2.0s");
                [NSThread sleepForTimeInterval:3.0];
                runAllRebindings("late-5.0s");
            }
        });

        // First-frame wakeup: proven timings from 035/036.
        NSArray<NSNumber *> *delays = @[@0.8, @1.4, @2.2, @3.6, @6.0];
        for (NSUInteger i = 0; i < delays.count; i++) {
            double d = [delays[i] doubleValue];
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(d * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                autoFirstFrameTick((int)i + 1);
            });
        }
    }
}

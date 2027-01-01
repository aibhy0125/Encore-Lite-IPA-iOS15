// EncoreVisualFix.mm
// Standalone no-hooks visual & touch completions for Encore-converted apps on iOS 15.
// Pure data-section import pointer redirection (PAC-verified on __auth_got) and ObjC method swizzling.
// No diagnostic UI, no alert overlays, no code page writes, no MSHookFunction export, no login/keychain changes.

#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#import <CoreGraphics/CoreGraphics.h>
#import <QuartzCore/QuartzCore.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach/mach.h>
#import <mach/vm_prot.h>
#import <sys/stat.h>
#import <fcntl.h>
#import <unistd.h>
#import <dlfcn.h>
#import <stdint.h>
#import <string.h>
#import <string>
#import <ctype.h>
#import <math.h>
#import <stdlib.h>
#import <atomic>

#pragma mark - Small local log (visual_fix.txt, bounded)

static NSLock *g_vlogLock = nil;
static std::string g_vlogPath;
static std::atomic<int> g_vlogLines(0);

static NSString *evf_ts(void) {
    NSDateFormatter *df = [[NSDateFormatter alloc] init];
    df.dateFormat = @"HH:mm:ss.SSS";
    return [df stringFromDate:[NSDate date]];
}

static void evf_log(NSString *line) {
    if (!line) return;
    if (g_vlogLines.fetch_add(1) > 80) return;
    @autoreleasepool {
        NSLock *lk = g_vlogLock;
        if (lk) [lk lock];
        @try {
            if (g_vlogPath.empty()) {
                NSString *dir = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/EncoreFix"];
                [[NSFileManager defaultManager] createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
                g_vlogPath = [dir stringByAppendingPathComponent:@"visual_fix.txt"].UTF8String;
            }
            NSString *entry = [NSString stringWithFormat:@"[%@] %@\n", evf_ts(), line];
            int fd = open(g_vlogPath.c_str(), O_WRONLY | O_CREAT | O_APPEND, 0644);
            if (fd >= 0) {
                const char *s = entry.UTF8String;
                if (s) write(fd, s, strlen(s));
                close(fd);
            }
        } @catch (...) {}
        if (lk) [lk unlock];
    }
}

#pragma mark - ARMv8.3 PAC primitives (literal .word opcodes verified via capstone)

__attribute__((noinline)) static uint64_t evf_autia(uint64_t v, uint64_t m) {
    uint64_t out;
    __asm__ volatile("mov x0, %1\n\tmov x1, %2\n\t.word 0xdac11020\n\tmov %0, x0\n\t" : "=&r"(out) : "r"(v), "r"(m) : "x0", "x1", "memory");
    return out;
}
__attribute__((noinline)) static uint64_t evf_pacia(uint64_t v, uint64_t m) {
    uint64_t out;
    __asm__ volatile("mov x0, %1\n\tmov x1, %2\n\t.word 0xdac10020\n\tmov %0, x0\n\t" : "=&r"(out) : "r"(v), "r"(m) : "x0", "x1", "memory");
    return out;
}
__attribute__((noinline)) static uint64_t evf_autib(uint64_t v, uint64_t m) {
    uint64_t out;
    __asm__ volatile("mov x0, %1\n\tmov x1, %2\n\t.word 0xdac11420\n\tmov %0, x0\n\t" : "=&r"(out) : "r"(v), "r"(m) : "x0", "x1", "memory");
    return out;
}
__attribute__((noinline)) static uint64_t evf_pacib(uint64_t v, uint64_t m) {
    uint64_t out;
    __asm__ volatile("mov x0, %1\n\tmov x1, %2\n\t.word 0xdac10420\n\tmov %0, x0\n\t" : "=&r"(out) : "r"(v), "r"(m) : "x0", "x1", "memory");
    return out;
}

#pragma mark - Safe memory helpers and PAC-verified GOT / auth_got pointer rebinding

static BOOL evf_readMem(uintptr_t addr, void *dst, size_t len) {
    vm_size_t outSize = 0;
    kern_return_t kr = vm_read_overwrite(mach_task_self(), (vm_address_t)addr, (vm_size_t)len, (vm_offset_t)dst, &outSize);
    return (kr == KERN_SUCCESS && outSize == (vm_size_t)len);
}

static vm_prot_t evf_pageProt(vm_address_t pageAddr, BOOL *outOk) {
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

static BOOL evf_writeSlots(uintptr_t pageBase, uint64_t pageSize, const uint32_t *offs, const uint64_t *vals, size_t n) {
    if (!n) return NO;
    BOOL ok = NO;
    vm_prot_t oldProt = evf_pageProt((vm_address_t)pageBase, &ok);
    if (!ok) return NO;
    BOOL wasWritable = (oldProt & VM_PROT_WRITE) != 0;
    if (!wasWritable) {
        kern_return_t kr = vm_protect(mach_task_self(), (vm_address_t)pageBase, (vm_size_t)pageSize, FALSE, oldProt | VM_PROT_WRITE);
        if (kr != KERN_SUCCESS) {
            kr = vm_protect(mach_task_self(), (vm_address_t)pageBase, (vm_size_t)pageSize, FALSE, (oldProt & ~VM_PROT_COPY) | VM_PROT_WRITE | VM_PROT_COPY);
            if (kr != KERN_SUCCESS) return NO;
        }
    }
    for (size_t i = 0; i < n; i++) {
        __atomic_store_n((volatile uint64_t *)(pageBase + offs[i]), vals[i], __ATOMIC_RELEASE);
    }
    if (!wasWritable) {
        vm_prot_t restore = oldProt & ~VM_PROT_COPY;
        vm_protect(mach_task_self(), (vm_address_t)pageBase, (vm_size_t)pageSize, FALSE, restore);
    }
    return YES;
}

static int evf_rebindPointers(uint64_t target, uint64_t repl) {
    if (!target || !repl || target == repl) return 0;
    uintptr_t selfBase = 0;
    Dl_info selfInfo;
    if (dladdr((const void *)&evf_rebindPointers, &selfInfo) && selfInfo.dli_fbase) {
        selfBase = (uintptr_t)selfInfo.dli_fbase;
    }
    const uint64_t pageSize = (uint64_t)getpagesize();
    if (!pageSize || (pageSize & (pageSize - 1))) return 0;
    uint8_t *buf = (uint8_t *)malloc(pageSize);
    uint32_t *offs = (uint32_t *)malloc(pageSize / 4);
    uint64_t *vals = (uint64_t *)malloc(pageSize);
    if (!buf || !offs || !vals) {
        if (buf) free(buf);
        if (offs) free(offs);
        if (vals) free(vals);
        return 0;
    }
    const uint64_t low48Target = target & 0x0000FFFFFFFFFFFFULL;
    int total = 0;
    uint32_t imageCount = _dyld_image_count();
    for (uint32_t imgIdx = 0; imgIdx < imageCount; imgIdx++) {
        @autoreleasepool {
            const struct mach_header_64 *mh = (const struct mach_header_64 *)_dyld_get_image_header(imgIdx);
            if (!mh || (uintptr_t)mh == selfBase || mh->magic != MH_MAGIC_64) continue;
            const char *imgName = _dyld_get_image_name(imgIdx);
            if (imgName && strstr(imgName, "EncoreSideLoadFix")) continue;

            intptr_t slide = _dyld_get_image_vmaddr_slide(imgIdx);
            uint32_t ncmds = mh->ncmds;
            uint32_t sizeofcmds = mh->sizeofcmds;
            if (ncmds > 4096 || sizeofcmds > (16U << 20)) continue;
            size_t off = sizeof(struct mach_header_64);
            size_t maxOff = sizeof(struct mach_header_64) + (size_t)sizeofcmds;

            for (uint32_t c = 0; c < ncmds && off + sizeof(struct load_command) <= maxOff; c++) {
                struct load_command lc;
                if (!evf_readMem((uintptr_t)mh + off, &lc, sizeof(lc)) || lc.cmdsize < 8) break;
                if (off + lc.cmdsize > maxOff) break;

                if (lc.cmd == LC_SEGMENT_64 && lc.cmdsize >= sizeof(struct segment_command_64)) {
                    struct segment_command_64 seg;
                    if (evf_readMem((uintptr_t)mh + off, &seg, sizeof(seg))) {
                        BOOL isDataSeg = (strcmp(seg.segname, "__DATA") == 0 ||
                                          strcmp(seg.segname, "__DATA_CONST") == 0 ||
                                          strcmp(seg.segname, "__DATA_DIRTY") == 0);
                        uint32_t nsects = seg.nsects;
                        if (isDataSeg && nsects > 0 && nsects <= 256 &&
                            sizeof(struct segment_command_64) + (size_t)nsects * sizeof(struct section_64) <= lc.cmdsize) {
                            for (uint32_t s = 0; s < nsects; s++) {
                                struct section_64 sec;
                                uintptr_t secHdrAddr = (uintptr_t)mh + off + sizeof(struct segment_command_64) + (size_t)s * sizeof(struct section_64);
                                if (!evf_readMem(secHdrAddr, &sec, sizeof(sec))) break;
                                BOOL isAuth = (strcmp(sec.sectname, "__auth_got") == 0);
                                BOOL isGot = isAuth || strcmp(sec.sectname, "__got") == 0 ||
                                             strcmp(sec.sectname, "__la_symbol_ptr") == 0 ||
                                             strcmp(sec.sectname, "__nl_symbol_ptr") == 0;
                                if (!isGot) continue;

                                uintptr_t secStart = (uintptr_t)((int64_t)sec.addr + (int64_t)slide);
                                uint64_t secSize = sec.size;
                                if (!secStart || secSize < 8 || secSize > (64ULL << 20)) continue;

                                uintptr_t firstPage = (uintptr_t)(secStart & ~(uintptr_t)(pageSize - 1));
                                uintptr_t lastAddr = secStart + (uintptr_t)secSize;
                                for (uintptr_t pageBase = firstPage; pageBase < lastAddr; pageBase += (uintptr_t)pageSize) {
                                    if (!evf_readMem(pageBase, buf, (size_t)pageSize)) continue;
                                    uintptr_t lo = pageBase > secStart ? pageBase : secStart;
                                    uintptr_t hi = (pageBase + (uintptr_t)pageSize) < lastAddr ? (pageBase + (uintptr_t)pageSize) : lastAddr;
                                    lo = (lo + 7) & ~(uintptr_t)7;
                                    hi = hi & ~(uintptr_t)7;
                                    if (hi <= lo) continue;

                                    size_t mCount = 0;
                                    size_t maxM = (size_t)(pageSize / 8);
                                    for (uintptr_t p = lo; p + 8 <= hi; p += 8) {
                                        size_t idx = (size_t)((p - pageBase) / 8);
                                        uint64_t val = ((uint64_t *)buf)[idx];
                                        if (!val || val == repl) continue;
                                        uint64_t newVal = 0;
                                        BOOL matched = NO;
                                        if (val == target) {
                                            newVal = repl;
                                            matched = YES;
                                        } else if (isAuth && (val & 0x0000FFFFFFFFFFFFULL) == low48Target) {
                                            uint64_t mods[3];
                                            mods[0] = 0ULL;
                                            mods[1] = (uint64_t)p & 0x0000FFFFFFFFFFFFULL;
                                            mods[2] = (uint64_t)p;
                                            for (int mi = 0; mi < 3 && !matched; mi++) {
                                                uint64_t m = mods[mi];
                                                if (evf_autia(val, m) == target) {
                                                    newVal = evf_pacia(repl, m);
                                                    matched = YES;
                                                    break;
                                                }
                                                if (evf_autib(val, m) == target) {
                                                    newVal = evf_pacib(repl, m);
                                                    matched = YES;
                                                    break;
                                                }
                                            }
                                        }
                                        if (matched && mCount < maxM) {
                                            offs[mCount] = (uint32_t)(p - pageBase);
                                            vals[mCount] = newVal;
                                            mCount++;
                                        }
                                    }
                                    if (mCount > 0 && evf_writeSlots(pageBase, pageSize, offs, vals, mCount)) {
                                        total += (int)mCount;
                                    }
                                }
                            }
                        }
                    }
                }
                off += lc.cmdsize;
            }
        }
    }
    free(buf); free(offs); free(vals);
    return total;
}

#pragma mark - Official SymbolTransforms SVG matrix baking (standalone port)

static void evf_BakePath(NSString *d, const double m[6], NSMutableString *out) {
    const char *p = d.UTF8String;
    char command = 0;
    int index = 0;
    while (*p) {
        if (isspace((unsigned char)*p) || *p == ',') { p++; continue; }
        if (isalpha((unsigned char)*p) && *p != 'e' && *p != 'E') {
            command = *p++; index = 0;
            [out appendFormat:@"%c", command];
            continue;
        }
        char *end = NULL;
        double v = strtod(p, &end);
        if (end == p) { p++; continue; }
        p = end;
        int relative = islower((unsigned char)command);
        char kind = toupper((unsigned char)command);
        double a = m[0], scaleY = m[3], e = relative ? 0 : m[4], f = relative ? 0 : m[5];
        if (kind == 'H') v = a * v + e;
        else if (kind == 'V') v = scaleY * v + f;
        else if (kind == 'A') {
            int slot = index % 7;
            if (slot == 0) v *= fabs(a);
            else if (slot == 1) v *= fabs(scaleY);
            else if (slot == 5) v = a * v + e;
            else if (slot == 6) v = scaleY * v + f;
        } else v = (index % 2 == 0) ? a * v + e : scaleY * v + f;
        [out appendFormat:@" %.5g", v];
        index++;
    }
}

static NSData *evf_BakedSymbol(NSData *data) {
    if (data.length < 64 || data.length > (1 << 20)) return nil;
    NSString *svg = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
    if (![svg containsString:@"-sfsymbols-"]) return nil;
    NSRegularExpression *group = [NSRegularExpression regularExpressionWithPattern:
        @"(<g id=\"s\")\\s+transform=\"matrix\\(([^)\"]+)\\)\"" options:0 error:NULL];
    NSTextCheckingResult *match = [group firstMatchInString:svg options:0 range:NSMakeRange(0, svg.length)];
    if (!match) return nil;
    double m[6] = {0};
    NSScanner *scanner = [NSScanner scannerWithString:[svg substringWithRange:[match rangeAtIndex:2]]];
    scanner.charactersToBeSkipped = [NSCharacterSet characterSetWithCharactersInString:@" ,"];
    for (int i = 0; i < 6; i++) if (![scanner scanDouble:&m[i]]) return nil;
    if (m[1] != 0 || m[2] != 0) return nil;
    NSRange box = [svg rangeOfString:@"viewBox=\"0 0 "];
    if (box.location == NSNotFound) return nil;
    NSScanner *sizes = [NSScanner scannerWithString:[svg substringFromIndex:NSMaxRange(box)]];
    double width = 0, height = 0;
    if (![sizes scanDouble:&width] || ![sizes scanDouble:&height]) return nil;
    (void)width;
    m[5] += 0.09 * height;
    NSMutableString *result = [svg mutableCopy];
    NSRegularExpression *paths = [NSRegularExpression regularExpressionWithPattern:@"\\sd=\"([^\"]*)\"" options:0 error:NULL];
    NSArray<NSTextCheckingResult *> *ms = [paths matchesInString:svg options:0 range:NSMakeRange(0, svg.length)];
    for (NSTextCheckingResult *path in [ms reverseObjectEnumerator]) {
        if (path.range.location < match.range.location) continue;
        NSMutableString *baked = [NSMutableString new];
        evf_BakePath([svg substringWithRange:[path rangeAtIndex:1]], m, baked);
        [result replaceCharactersInRange:[path rangeAtIndex:1] withString:baked];
    }
    [result replaceCharactersInRange:match.range withString:@"<g id=\"s\""];
    return [result dataUsingEncoding:NSUTF8StringEncoding];
}

typedef CFTypeRef (*evf_SVGCreateFn)(CFDataRef, CFDictionaryRef);
static evf_SVGCreateFn g_origSVGCreate = NULL;

static CFTypeRef evf_SymbolDocument(CFDataRef data, CFDictionaryRef options) {
    evf_SVGCreateFn orig = (evf_SVGCreateFn)__atomic_load_n((uintptr_t *)&g_origSVGCreate, __ATOMIC_ACQUIRE);
    if (!orig) return NULL;
    @autoreleasepool {
        NSData *baked = data ? evf_BakedSymbol((__bridge NSData *)data) : nil;
        return orig(baked ? (__bridge CFDataRef)baked : data, options);
    }
}

#pragma mark - Dynamic locator for Graph.c outputValueOnce + &outputValue (no hardcoded offsets)

static uint64_t evf_adrpTarget(uint32_t w, uint64_t pc) {
    uint64_t immlo = (w >> 29) & 3ULL;
    uint64_t immhi = (w >> 5) & 0x7FFFFULL;
    int64_t imm = (int64_t)((immhi << 2) | immlo);
    if (imm & (1LL << 20)) imm -= (1LL << 21);
    return (pc & ~0xFFFULL) + (uint64_t)imm * 4096ULL;
}

static void evf_trackStep(uint32_t w, uint64_t pc, uint64_t *r, uint8_t *ok) {
    if ((w & 0x9F000000u) == 0x90000000u) {
        uint32_t rd = w & 31;
        r[rd] = evf_adrpTarget(w, pc);
        ok[rd] = 1;
        return;
    }
    if ((w & 0xFF000000u) == 0x91000000u) {
        uint32_t rd = w & 31, rn = (w >> 5) & 31;
        uint64_t imm = (uint64_t)((w >> 10) & 0xFFFu) << (((w >> 22) & 1u) ? 12 : 0);
        if (ok[rn]) { r[rd] = r[rn] + imm; ok[rd] = 1; }
        else { ok[rd] = 0; }
        return;
    }
    if ((w & 0xFFE0FFE0u) == 0xAA0003E0u) {
        uint32_t rd = w & 31, rn = (w >> 16) & 31;
        if (ok[rn]) { r[rd] = r[rn]; ok[rd] = 1; }
        else { ok[rd] = 0; }
        return;
    }
    if ((w & 0xFFC00000u) == 0xF9400000u || (w & 0xFFC00000u) == 0xF8400000u ||
        (w & 0xFFC00000u) == 0xB9400000u || (w & 0xFFC00000u) == 0xB8400000u) {
        ok[w & 31] = 0;
        return;
    }
    if ((w & 0xFFC00000u) == 0xA9400000u) {
        ok[w & 31] = 0; ok[(w >> 10) & 31] = 0;
        return;
    }
}

static BOOL evf_locateGraph(uint64_t *outOnce, uint64_t *outSlot) {
    *outOnce = 0; *outSlot = 0;
    void *vrSym = dlsym(RTLD_DEFAULT, "encoreViewReader");
    if (!vrSym) {
        uint32_t n = _dyld_image_count();
        for (uint32_t i = 0; i < n && !vrSym; i++) {
            const char *name = _dyld_get_image_name(i);
            if (name && strstr(name, "EncoreApps16.dylib")) {
                void *h = dlopen(name, RTLD_NOW | RTLD_NOLOAD);
                if (h) vrSym = dlsym(h, "encoreViewReader");
            }
        }
    }
    if (!vrSym) { evf_log(@"Graph locate: encoreViewReader symbol not found"); return NO; }

    Dl_info info;
    if (!dladdr(vrSym, &info) || !info.dli_fbase) { evf_log(@"Graph locate: dladdr failed"); return NO; }
    const struct mach_header_64 *mh = (const struct mach_header_64 *)info.dli_fbase;
    if (mh->magic != MH_MAGIC_64) return NO;

    uint64_t firstVmaddr = 0;
    BOOL gotFirst = NO;
    struct evf_RangeS { uint64_t lo, hi; };
    struct evf_RangeS segsText = {0, 0};
    struct evf_RangeS segsData[4] = {{0,0},{0,0},{0,0},{0,0}};
    int nData = 0;

    size_t off = sizeof(struct mach_header_64), maxOff = sizeof(struct mach_header_64) + (size_t)mh->sizeofcmds;
    if (mh->sizeofcmds > (16U << 20)) return NO;
    for (uint32_t c = 0; c < mh->ncmds && off + 8 <= maxOff; c++) {
        struct load_command lc;
        if (!evf_readMem((uintptr_t)mh + off, &lc, 8)) break;
        if (lc.cmdsize < 8 || off + lc.cmdsize > maxOff) break;
        if (lc.cmd == LC_SEGMENT_64 && lc.cmdsize >= sizeof(struct segment_command_64)) {
            struct segment_command_64 seg;
            if (evf_readMem((uintptr_t)mh + off, &seg, sizeof(seg))) {
                if (!gotFirst) { firstVmaddr = seg.vmaddr; gotFirst = YES; }
            }
        }
        off += lc.cmdsize;
    }
    if (!gotFirst) return NO;
    int64_t slide = (int64_t)(uintptr_t)mh - (int64_t)firstVmaddr;

    off = sizeof(struct mach_header_64);
    for (uint32_t c = 0; c < mh->ncmds && off + 8 <= maxOff; c++) {
        struct load_command lc;
        if (!evf_readMem((uintptr_t)mh + off, &lc, 8)) break;
        if (lc.cmdsize < 8 || off + lc.cmdsize > maxOff) break;
        if (lc.cmd == LC_SEGMENT_64 && lc.cmdsize >= sizeof(struct segment_command_64)) {
            struct segment_command_64 seg;
            if (evf_readMem((uintptr_t)mh + off, &seg, sizeof(seg))) {
                uint64_t s0 = (uint64_t)((int64_t)seg.vmaddr + slide);
                uint64_t s1 = s0 + seg.vmsize;
                if (strcmp(seg.segname, "__TEXT") == 0) { segsText.lo = s0; segsText.hi = s1; }
                else if (strncmp(seg.segname, "__DATA", 6) == 0 && nData < 4) { segsData[nData].lo = s0; segsData[nData].hi = s1; nData++; }
            }
        }
        off += lc.cmdsize;
    }
    if (segsText.hi <= segsText.lo || nData == 0) { evf_log(@"Graph locate: bad segments"); return NO; }

    auto inText = [&](uint64_t a) -> BOOL {
        return a >= segsText.lo && a < segsText.hi;
    };
    auto inData = [&](uint64_t a) -> BOOL {
        for (int i = 0; i < nData; i++) if (a >= segsData[i].lo && a < segsData[i].hi) return YES;
        return NO;
    };

    uintptr_t vrPC = (uintptr_t)vrSym;
    uint32_t *vrCode = (uint32_t *)malloc(512 * sizeof(uint32_t));
    uint32_t *lgCode = (uint32_t *)malloc(1024 * sizeof(uint32_t));
    if (!vrCode || !lgCode) { if (vrCode) free(vrCode); if (lgCode) free(lgCode); return NO; }
    BOOL found = NO;

    do {
        // Read contiguously up to 256 instructions in 16-instruction chunks
        int vrWords = 0;
        for (int chunk = 0; chunk < 16; chunk++) {
            if (evf_readMem(vrPC + (uintptr_t)chunk * 64, (uint8_t *)vrCode + chunk * 16, 64)) vrWords = (chunk + 1) * 16;
            else break;
        }
        if (vrWords < 16) break;

        uint64_t r[32] = {0};
        uint8_t ok[32] = {0};
        uintptr_t lgAddr = 0;
        for (int i = 0; i < vrWords; i++) {
            uint32_t w = vrCode[i];
            if (w == 0xD65F03C0u) break; // ret
            BOOL isCall = ((w & 0xFC000000u) == 0x94000000u);
            if (isCall) {
                if (ok[1] && inText(r[1]) && ok[0] && inData(r[0])) {
                    lgAddr = (uintptr_t)r[1];
                    break;
                }
                for (int k = 0; k <= 18; k++) ok[k] = 0;
                continue;
            }
            evf_trackStep(w, vrPC + (uintptr_t)i * 4, r, ok);
        }
        if (!lgAddr || !inText(lgAddr)) { evf_log(@"Graph locate: loadGraph not found"); break; }

        int lgWords = 0;
        for (int chunk = 0; chunk < 64; chunk++) {
            if (evf_readMem(lgAddr + (uintptr_t)chunk * 64, (uint8_t *)lgCode + chunk * 16, 64)) lgWords = (chunk + 1) * 16;
            else break;
        }
        if (lgWords < 16) break;

        memset(r, 0, sizeof(r)); memset(ok, 0, sizeof(ok));
        BOOL sawOut = NO;
        for (int i = 0; i < lgWords; i++) {
            uint32_t w = lgCode[i];
            if (w == 0xD65F03C0u) break;
            if ((w & 0xFC000000u) == 0x94000000u) {
                if (!sawOut && ok[1] && inText(r[1])) {
                    char sbuf[32];
                    memset(sbuf, 0, sizeof(sbuf));
                    if (evf_readMem((uintptr_t)r[1], sbuf, 32) && memcmp(sbuf, "AGGraphGetOutputValue", 22) == 0) {
                        sawOut = YES;
                    }
                }
                for (int k = 0; k <= 18; k++) ok[k] = 0;
                continue;
            }
            if ((w & 0xFFFFFC1Fu) == 0xD63F0000u) { // blr xN
                if (sawOut && ok[1] && inText(r[1]) && ok[2] && inData(r[2]) && (r[2] & 7) == 0) {
                    uint32_t firstW = 0;
                    BOOL prologueOK = evf_readMem((uintptr_t)r[1], &firstW, 4) &&
                        ((firstW & 0xFFC003FFu) == 0xD10003FFu || firstW == 0xd503233fu || (firstW & 0xFFC00000u) == 0xA9000000u);
                    if (prologueOK) {
                        *outOnce = r[1];
                        *outSlot = r[2];
                        found = YES;
                    }
                }
                if (found) break;
                for (int k = 0; k <= 18; k++) ok[k] = 0;
                continue;
            }
            evf_trackStep(w, lgAddr + (uintptr_t)i * 4, r, ok);
        }
    } while (0);

    free(vrCode); free(lgCode);
    if (found) {
        evf_log([NSString stringWithFormat:@"Graph locate OK once=%p slot=%p", (void *)(*outOnce), (void *)(*outSlot)]);
    } else {
        evf_log(@"Graph locate failed");
    }
    return found;
}

#pragma mark - Touch delivery & transparent host hit-test (all ObjC IMP swizzles, main thread only)

static NSMutableDictionary *g_hitOrigs = nil;
static NSMutableSet *g_hitDone = nil;
static NSMutableDictionary *g_stateOrigs = nil;
static NSMutableSet *g_stateDone = nil;

static IMP evf_lookupOrigIMP(NSDictionary *dict, Class cls) {
    for (Class c = cls; c != Nil; c = class_getSuperclass(c)) {
        NSString *key = [NSString stringWithFormat:@"%p", (void *)c];
        NSValue *v = dict[key];
        if (v) return (IMP)[v pointerValue];
    }
    return NULL;
}

static void evf_swizzleClassMethodIMP(Class cls, SEL sel, IMP newIMP, NSMutableDictionary *origDict, NSMutableSet *doneSet) {
    if (!cls || !sel || !newIMP) return;
    NSString *key = [NSString stringWithFormat:@"%p", (void *)cls];
    if ([doneSet containsObject:key]) return;

    Method m = class_getInstanceMethod(cls, sel);
    if (!m) return;
    IMP cur = method_getImplementation(m);
    if (cur == newIMP) { [doneSet addObject:key]; return; }

    Class sup = class_getSuperclass(cls);
    Method sm = sup ? class_getInstanceMethod(sup, sel) : NULL;
    IMP orig = NULL;

    if (sm && m == sm) {
        if (!class_addMethod(cls, sel, newIMP, method_getTypeEncoding(m))) return;
        orig = method_getImplementation(sm);
    } else {
        orig = cur;
        method_setImplementation(m, newIMP);
    }
    if (orig && orig != newIMP) {
        origDict[key] = [NSValue valueWithPointer:(void *)orig];
        [doneSet addObject:key];
    }
}

static BOOL evf_ctrlHasAction(UIControl *control) {
    __block BOOL found = NO;
    if (!control.enabled) return NO;
    @try {
        if ([control respondsToSelector:@selector(enumerateEventHandlers:forEvent:)]) {
            [control enumerateEventHandlers:^(UIAction *action, id target, SEL selector, UIControlEvents events, BOOL *stop) {
                found = *stop = YES;
            }];
        }
    } @catch (...) {}
    return found;
}

static BOOL evf_endsOnControl(UIGestureRecognizer *recognizer) {
    @try {
        UIView *host = recognizer.view;
        if (!host) return NO;
        UIView *view = [host hitTest:[recognizer locationInView:host] withEvent:nil];
        for (; view && view != host; view = view.superview) {
            if ([view isKindOfClass:[UIControl class]] && evf_ctrlHasAction((UIControl *)view)) return YES;
        }
    } @catch (...) {}
    return NO;
}

static void evf_setStateHook(UIGestureRecognizer *self, SEL command, UIGestureRecognizerState state) {
    IMP orig = evf_lookupOrigIMP(g_stateOrigs, object_getClass(self));
    if (!orig || orig == (IMP)&evf_setStateHook) {
        orig = method_getImplementation(class_getInstanceMethod([UIGestureRecognizer class], command));
    }
    @try {
        BOOL tap = state == UIGestureRecognizerStateEnded && self.state == UIGestureRecognizerStatePossible;
        if (tap || state == UIGestureRecognizerStateBegan) {
            self.cancelsTouchesInView = !(tap && evf_endsOnControl(self));
        }
    } @catch (...) {}
    if (orig && orig != (IMP)&evf_setStateHook) {
        ((void (*)(id, SEL, UIGestureRecognizerState))orig)(self, command, state);
    }
}

static BOOL evf_isInvisibleProbe(UIView *v) {
    if (!v || v.userInteractionEnabled == NO || v.hidden || v.alpha < 0.01) return NO;
    if (v.subviews.count > 0) return NO;
    if (v.gestureRecognizers.count > 0) return NO;
    if (v.backgroundColor && CGColorGetAlpha(v.backgroundColor.CGColor) > 0.01) return NO;
    if ([v respondsToSelector:@selector(image)] && [(id)v performSelector:@selector(image)]) return NO;
    return YES;
}

static BOOL evf_viewDeclinedHit(UIView *parent, UIView *child, CGPoint point, UIEvent *event) {
    CGPoint pInChild = [child convertPoint:point fromView:parent];
    return ![child pointInside:pInChild withEvent:event];
}

static UIView *evf_hitTestHook(UIView *self, SEL command, CGPoint point, UIEvent *event) {
    typedef UIView *(*HitFn)(id, SEL, CGPoint, UIEvent *);
    IMP orig = evf_lookupOrigIMP(g_hitOrigs, object_getClass(self));
    if (!orig || orig == (IMP)&evf_hitTestHook) {
        orig = method_getImplementation(class_getInstanceMethod([UIView class], command));
    }
    UIView *hit = ((HitFn)orig)(self, command, point, event);

    @try {
        NSString *clsName = [NSString stringWithUTF8String:object_getClassName(self)] ?: @"";
        if (hit != self || [clsName rangeOfString:@"PlatformViewHost"].location == NSNotFound) return hit;

        if (self.subviews.count > 0) {
            BOOL allInvisible = YES;
            for (UIView *child in self.subviews) {
                if (evf_viewDeclinedHit(self, child, point, event) || evf_isInvisibleProbe(child)) {
                    continue;
                }
                allInvisible = NO;
                break;
            }
            if (allInvisible) {
                self.userInteractionEnabled = NO;
                dispatch_async(dispatch_get_main_queue(), ^{
                    self.userInteractionEnabled = YES;
                });
                return nil;
            }
        }

        for (UIView *child in self.subviews) {
            if (evf_viewDeclinedHit(self, child, point, event)) {
                self.userInteractionEnabled = NO;
                dispatch_async(dispatch_get_main_queue(), ^{
                    self.userInteractionEnabled = YES;
                });
                return nil;
            }
        }
    } @catch (...) {}
    return hit;
}

static BOOL evf_isSubclassOfClass(Class cls, Class target) {
    for (Class c = cls; c != Nil; c = class_getSuperclass(c)) {
        if (c == target) return YES;
    }
    return NO;
}

static void evf_initStateOnce(void) {
    static BOOL done = NO;
    if (done) return;
    done = YES;
    g_hitOrigs = [NSMutableDictionary dictionary];
    g_hitDone = [NSMutableSet set];
    g_stateOrigs = [NSMutableDictionary dictionary];
    g_stateDone = [NSMutableSet set];
}

static void evf_installTouchHooks(void) {
    if (![NSThread isMainThread]) {
        dispatch_async(dispatch_get_main_queue(), ^{ evf_installTouchHooks(); });
        return;
    }
    evf_initStateOnce();
    int count = objc_getClassList(NULL, 0);
    if (count <= 0 || count > 200000) return;
    Class *list = (Class *)malloc(sizeof(Class) * (size_t)count);
    if (!list) return;
    count = objc_getClassList(list, count);
    for (int i = 0; i < count; i++) {
        Class cls = list[i];
        if (!cls || class_isMetaClass(cls)) continue;
        const char *cn = class_getName(cls);
        if (!cn) continue;
        BOOL isHost = (strstr(cn, "PlatformViewHost") != NULL) ||
                      (strcmp(cn, "_UIConstraintBasedLayoutHostingView") == 0);
        if (isHost && evf_isSubclassOfClass(cls, [UIView class])) {
            evf_swizzleClassMethodIMP(cls, @selector(hitTest:withEvent:), (IMP)evf_hitTestHook, g_hitOrigs, g_hitDone);
        }
        if (evf_isSubclassOfClass(cls, [UIGestureRecognizer class])) {
            const char *img = class_getImageName(cls);
            if (img && strstr(img, "SwiftUI")) {
                evf_swizzleClassMethodIMP(cls, @selector(setState:), (IMP)evf_setStateHook, g_stateOrigs, g_stateDone);
            }
        }
    }
    free(list);
}

static void evf_runSVGPass(void) {
    static uintptr_t s_svgTarget = 0;
    uintptr_t svgTarget = __atomic_load_n(&s_svgTarget, __ATOMIC_ACQUIRE);
    if (!svgTarget) {
        void *h = dlopen("/System/Library/PrivateFrameworks/CoreSVG.framework/CoreSVG", RTLD_LAZY);
        void *fn = h ? dlsym(h, "CGSVGDocumentCreateFromData") : NULL;
        if (!fn) fn = dlsym(RTLD_DEFAULT, "CGSVGDocumentCreateFromData");
        if (!fn) { evf_log(@"SVG: CGSVGDocument not found"); return; }
        svgTarget = (uintptr_t)fn;
        __atomic_store_n(&s_svgTarget, svgTarget, __ATOMIC_RELEASE);
        __atomic_store_n((uintptr_t *)&g_origSVGCreate, svgTarget, __ATOMIC_RELEASE);
        evf_log([NSString stringWithFormat:@"SVG: orig=%p repl=%p", (void *)svgTarget, (void *)&evf_SymbolDocument]);
    }
    uintptr_t repl = (uintptr_t)&evf_SymbolDocument;
    if (svgTarget == repl) return;
    int n = evf_rebindPointers((uint64_t)svgTarget, (uint64_t)repl);
    if (n > 0) {
        evf_log([NSString stringWithFormat:@"SVG rebind replaced %d pointer slots", n]);
    }
}

static void evf_runGraphPassMain(void) {
    if (![NSThread isMainThread]) {
        dispatch_async(dispatch_get_main_queue(), ^{ evf_runGraphPassMain(); });
        return;
    }
    void *agOut = dlsym(RTLD_DEFAULT, "AGGraphGetOutputValue");
    if (!agOut) return;
    uint64_t onceAddr = 0, slotAddr = 0;
    if (!evf_locateGraph(&onceAddr, &slotAddr)) return;
    void *vrFn = dlsym(RTLD_DEFAULT, "encoreViewReader");
    if (vrFn) {
        @try { ((uint64_t (*)(void))vrFn)(); } @catch (...) {}
    }
    uint64_t cur = __atomic_load_n((uint64_t *)slotAddr, __ATOMIC_ACQUIRE);
    if (cur == 0) {
        __atomic_store_n((uint64_t *)slotAddr, (uint64_t)(uintptr_t)agOut, __ATOMIC_RELEASE);
        evf_log(@"Graph: initialized official &outputValue slot");
    }
    uint64_t origAddr = (uint64_t)(uintptr_t)agOut;
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_HIGH, 0), ^{
        int n = evf_rebindPointers(origAddr, onceAddr);
        if (n > 0) {
            evf_log([NSString stringWithFormat:@"Graph rebind replaced %d pointer slots", n]);
        }
    });
}

static void evf_runMainStep(void) {
    evf_installTouchHooks();
    evf_runGraphPassMain();
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_HIGH, 0), ^{
        evf_runSVGPass();
    });
}

__attribute__((constructor)) static void evf_visual_ctor(void) {
    g_vlogLock = [[NSLock alloc] init];
    NSString *dir = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/EncoreFix"];
    [[NSFileManager defaultManager] createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
    NSString *logFile = [dir stringByAppendingPathComponent:@"visual_fix.txt"];
    [[NSData data] writeToFile:logFile atomically:YES];
    evf_log(@"EncoreVisualFix constructor entered");

    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_HIGH, 0), ^{
        evf_runSVGPass();
    });
    dispatch_async(dispatch_get_main_queue(), ^{
        evf_runMainStep();
    });

    NSTimeInterval delays[4] = {0.8, 2.0, 5.0, 10.0};
    for (int i = 0; i < 4; i++) {
        dispatch_time_t when = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(delays[i] * NSEC_PER_SEC));
        dispatch_after(when, dispatch_get_main_queue(), ^{
            evf_runMainStep();
        });
    }
}




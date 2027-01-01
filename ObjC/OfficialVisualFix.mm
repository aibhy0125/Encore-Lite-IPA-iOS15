// OfficialVisualFix.mm (v0.5.6) — Linked ONLY into libEncoreBaseEnv.dylib.
// Activates upstream official algorithms that EncoreApps16.dylib (EA15) skips when ElleKit (MSHookFunction)
// is absent on TrollStore non-jailbroken devices:
//   1) Upstream shims/mobile/SymbolTransforms.m (EncoreBakePath / EncoreBakedSymbol verbatim):
//      fixes custom SF Symbol SVGs losing <g id="s" transform="matrix(...)"> (blank or clipped corner).
//   2) Upstream shims/mobile/Graph.c (EA15's own compiled outputValueOnce + outputValue global pointer):
//      initializes EA15's internal &outputValue slot (left NULL without hook) and routes callers of
//      AGGraphGetOutputValue to EA15's outputValueOnce via data-section pointer slots only.
//   3) Proven AutoNavBar from 0.3.11 (device-proven IMG_2863): hides truly empty UINavigationBars and
//      restores them automatically when title/buttons appear.
// Strict exclusions: NO code-page writes, NO MSHookFunction, NO ElleKit dependency, NO hitTest/setState hooks,
// NO version spoofing, NO banner hiding, NO log files (no file I/O at all), NO diagnostic popups/snapshots.
// Rebinding NEVER scans plain "__data" sections (only __got / __la_symbol_ptr / __nl_symbol_ptr / __auth_got)
// and skips our own image, so EA15's outputValue global variable can never self-recurse.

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
#import <unistd.h>
#import <dlfcn.h>
#import <pthread.h>
#import <stdint.h>
#import <string.h>
#import <ctype.h>
#import <math.h>
#import <stdlib.h>
#include <atomic>

#pragma mark - ARMv8.3 PAC primitives (verbatim 0.3.11 device-proven opcodes)

__attribute__((noinline)) static uint64_t ovf_autia(uint64_t v, uint64_t m) {
    uint64_t out;
    __asm__ volatile("mov x0, %1\n\tmov x1, %2\n\t.word 0xdac11020\n\tmov %0, x0\n\t" : "=&r"(out) : "r"(v), "r"(m) : "x0", "x1", "memory");
    return out;
}
__attribute__((noinline)) static uint64_t ovf_pacia(uint64_t v, uint64_t m) {
    uint64_t out;
    __asm__ volatile("mov x0, %1\n\tmov x1, %2\n\t.word 0xdac10020\n\tmov %0, x0\n\t" : "=&r"(out) : "r"(v), "r"(m) : "x0", "x1", "memory");
    return out;
}
__attribute__((noinline)) static uint64_t ovf_autib(uint64_t v, uint64_t m) {
    uint64_t out;
    __asm__ volatile("mov x0, %1\n\tmov x1, %2\n\t.word 0xdac11420\n\tmov %0, x0\n\t" : "=&r"(out) : "r"(v), "r"(m) : "x0", "x1", "memory");
    return out;
}
__attribute__((noinline)) static uint64_t ovf_pacib(uint64_t v, uint64_t m) {
    uint64_t out;
    __asm__ volatile("mov x0, %1\n\tmov x1, %2\n\t.word 0xdac10420\n\tmov %0, x0\n\t" : "=&r"(out) : "r"(v), "r"(m) : "x0", "x1", "memory");
    return out;
}

#pragma mark - Safe memory helpers (read-only vm_read_overwrite + data page pointer writes)

static BOOL ovf_readMem(uintptr_t addr, void *dst, size_t len) {
    if (!addr || !dst || !len) return NO;
    vm_size_t outSize = 0;
    kern_return_t kr = vm_read_overwrite(mach_task_self(), (vm_address_t)addr, (vm_size_t)len, (vm_offset_t)dst, &outSize);
    return (kr == KERN_SUCCESS && outSize == (vm_size_t)len);
}

static vm_prot_t ovf_pageProt(vm_address_t pageAddr, BOOL *outOk) {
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

static BOOL ovf_writeSlots(uintptr_t pageBase, uint64_t pageSize, const uint32_t *offs, const uint64_t *vals, size_t n) {
    if (!n || !offs || !vals) return NO;
    BOOL ok = NO;
    vm_prot_t oldProt = ovf_pageProt((vm_address_t)pageBase, &ok);
    // HARD RULE (root cause of 0.5.4/0.5.5 SIGBUS esr=0x8200000f / KERN_CODESIGN_ERROR 50):
    // NEVER make any executable page writable and NEVER write to any executable page.
    if (!ok || (oldProt & VM_PROT_EXECUTE) || !(oldProt & VM_PROT_READ)) return NO;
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

struct OvfSlotPair {
    uint64_t origAddr;
    uint64_t replAddr;
    int count;
};

// Single-pass data pointer-table rebind across at most 4 (target -> replacement) pairs.
// Sections scanned: __got, __la_symbol_ptr, __nl_symbol_ptr, __auth_got ONLY (never __data or __const).
static int ovf_rebindPairs(const OvfSlotPair *pairs, size_t pairCount) {
    if (!pairs || !pairCount || pairCount > 4) return 0;
    uintptr_t selfBase = 0;
    Dl_info selfInfo;
    if (dladdr((const void *)&ovf_rebindPairs, &selfInfo) && selfInfo.dli_fbase) {
        selfBase = (uintptr_t)selfInfo.dli_fbase;
    }
    const uint64_t pageSize = (uint64_t)getpagesize();
    if (!pageSize || (pageSize & (pageSize - 1))) return 0;
    uint8_t *buf = (uint8_t *)malloc((size_t)pageSize);
    uint32_t *offs = (uint32_t *)malloc((size_t)(pageSize / 2));
    uint64_t *vals = (uint64_t *)malloc((size_t)pageSize);
    if (!buf || !offs || !vals) {
        if (buf) free(buf);
        if (offs) free(offs);
        if (vals) free(vals);
        return 0;
    }

    uint64_t low48[4] = {0};
    int activeCount = 0;
    for (size_t t = 0; t < pairCount; t++) {
        if (pairs[t].origAddr && pairs[t].replAddr && pairs[t].origAddr != pairs[t].replAddr) {
            low48[activeCount] = pairs[t].origAddr & 0x0000FFFFFFFFFFFFULL;
            activeCount++;
        }
    }

    int total = 0;
    uint32_t imageCount = _dyld_image_count();
    for (uint32_t imgIdx = 0; imgIdx < imageCount; imgIdx++) {
        @autoreleasepool {
            const struct mach_header_64 *mh = (const struct mach_header_64 *)_dyld_get_image_header(imgIdx);
            if (!mh || (uintptr_t)mh == selfBase || mh->magic != MH_MAGIC_64) continue;
            intptr_t slide = _dyld_get_image_vmaddr_slide(imgIdx);
            uint32_t ncmds = mh->ncmds;
            uint32_t sizeofcmds = mh->sizeofcmds;
            if (ncmds > 4096 || sizeofcmds > (16U << 20)) continue;
            size_t off = sizeof(struct mach_header_64);
            size_t maxOff = sizeof(struct mach_header_64) + (size_t)sizeofcmds;

            for (uint32_t c = 0; c < ncmds && off + sizeof(struct load_command) <= maxOff; c++) {
                struct load_command lc;
                if (!ovf_readMem((uintptr_t)mh + off, &lc, sizeof(lc)) || lc.cmdsize < 8) break;
                if (off + lc.cmdsize > maxOff) break;

                if (lc.cmd == LC_SEGMENT_64 && lc.cmdsize >= sizeof(struct segment_command_64)) {
                    struct segment_command_64 seg;
                    if (ovf_readMem((uintptr_t)mh + off, &seg, sizeof(seg))) {
                        BOOL isDataSeg = (strcmp(seg.segname, "__DATA") == 0 ||
                                          strcmp(seg.segname, "__DATA_CONST") == 0 ||
                                          strcmp(seg.segname, "__DATA_DIRTY") == 0);
                        uint32_t nsects = seg.nsects;
                        if (isDataSeg && nsects > 0 && nsects <= 256 &&
                            sizeof(struct segment_command_64) + (size_t)nsects * sizeof(struct section_64) <= lc.cmdsize) {
                            for (uint32_t s = 0; s < nsects; s++) {
                                struct section_64 sec;
                                uintptr_t secHdrAddr = (uintptr_t)mh + off + sizeof(struct segment_command_64) + (size_t)s * sizeof(struct section_64);
                                if (!ovf_readMem(secHdrAddr, &sec, sizeof(sec))) break;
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
                                    if (!ovf_readMem(pageBase, buf, (size_t)pageSize)) continue;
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
                                        if (!val) continue;
                                        uint64_t newVal = 0;
                                        BOOL matched = NO;
                                        if (!isAuth) {
                                            for (size_t t = 0; t < pairCount; t++) {
                                                if (!pairs[t].origAddr || !pairs[t].replAddr) continue;
                                                if (val == pairs[t].origAddr) {
                                                    newVal = pairs[t].replAddr;
                                                    matched = YES;
                                                    break;
                                                }
                                            }
                                        } else {
                                            uint64_t vLow = val & 0x0000FFFFFFFFFFFFULL;
                                            for (size_t t = 0; t < pairCount; t++) {
                                                if (!pairs[t].origAddr || !pairs[t].replAddr) continue;
                                                if (vLow != (pairs[t].origAddr & 0x0000FFFFFFFFFFFFULL)) continue;
                                                if (val == pairs[t].origAddr) {
                                                    newVal = pairs[t].replAddr;
                                                    matched = YES;
                                                    break;
                                                }
                                                uint64_t mods[3] = { 0ULL, (uint64_t)p & 0x0000FFFFFFFFFFFFULL, (uint64_t)p };
                                                for (int mi = 0; mi < 3 && !matched; mi++) {
                                                    uint64_t m = mods[mi];
                                                    if (ovf_autia(val, m) == pairs[t].origAddr) {
                                                        newVal = ovf_pacia(pairs[t].replAddr, m);
                                                        matched = YES;
                                                        break;
                                                    }
                                                    if (ovf_autib(val, m) == pairs[t].origAddr) {
                                                        newVal = ovf_pacib(pairs[t].replAddr, m);
                                                        matched = YES;
                                                        break;
                                                    }
                                                }
                                            }
                                        }
                                        if (matched && newVal != val && mCount < maxM) {
                                            offs[mCount] = (uint32_t)(p - pageBase);
                                            vals[mCount] = newVal;
                                            mCount++;
                                        }
                                    }
                                    if (mCount > 0 && ovf_writeSlots(pageBase, pageSize, offs, vals, mCount)) {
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
    (void)low48; (void)activeCount;
    free(buf); free(offs); free(vals);
    return total;
}

#pragma mark - Official SymbolTransforms.m (verbatim upstream algorithm from 0.3.11-verified port)

static void ovf_BakePath(NSString *d, const double m[6], NSMutableString *out) {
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

static NSData *ovf_BakedSymbol(NSData *data) {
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
        ovf_BakePath([svg substringWithRange:[path rangeAtIndex:1]], m, baked);
        [result replaceCharactersInRange:[path rangeAtIndex:1] withString:baked];
    }
    [result replaceCharactersInRange:match.range withString:@"<g id=\"s\""];
    return [result dataUsingEncoding:NSUTF8StringEncoding];
}

typedef CFTypeRef (*ovf_SVGCreateFn)(CFDataRef, CFDictionaryRef);
static ovf_SVGCreateFn g_ovfOrigSVGCreate = NULL;

static CFTypeRef ovf_SymbolDocument(CFDataRef data, CFDictionaryRef options) {
    ovf_SVGCreateFn orig = (ovf_SVGCreateFn)__atomic_load_n((uintptr_t *)&g_ovfOrigSVGCreate, __ATOMIC_ACQUIRE);
    if (!orig || orig == (ovf_SVGCreateFn)&ovf_SymbolDocument) {
        void *fn = dlsym(RTLD_DEFAULT, "CGSVGDocumentCreateFromData");
        orig = (ovf_SVGCreateFn)fn;
        if (!orig || orig == (ovf_SVGCreateFn)&ovf_SymbolDocument) return NULL;
        __atomic_store_n((uintptr_t *)&g_ovfOrigSVGCreate, (uintptr_t)orig, __ATOMIC_RELEASE);
    }
    @autoreleasepool {
        NSData *baked = data ? ovf_BakedSymbol((__bridge NSData *)data) : nil;
        return orig(baked ? (__bridge CFDataRef)baked : data, options);
    }
}

#pragma mark - Exact cross-verified locator for EA15 compiled outputValueOnce and outputValue slot (Graph.c)

static uint64_t ovf_adrpTarget(uint32_t w, uint64_t pc) {
    uint64_t immlo = (w >> 29) & 3ULL;
    uint64_t immhi = (w >> 5) & 0x7FFFFULL;
    int64_t imm = (int64_t)((immhi << 2) | immlo);
    if (imm & (1LL << 20)) imm -= (1LL << 21);
    return (pc & ~0xFFFULL) + (uint64_t)imm * 4096ULL;
}

static int64_t ovf_sext(int64_t val, int bits) {
    uint64_t u = (uint64_t)val;
    uint64_t m = (1ULL << (bits - 1));
    u = (u ^ m) - m;
    return (int64_t)u;
}

struct OvfSegRange { uint64_t lo, hi; };

struct OvfGraphLayout {
    OvfSegRange text;
    OvfSegRange dataSegs[4];
    int dataCount;
    uint64_t dataSegAddr[4];
    uint64_t dataSegSize[4];
};

static BOOL ovf_inText(const OvfGraphLayout &L, uint64_t a) {
    return L.text.hi > L.text.lo && a >= L.text.lo && a < L.text.hi;
}
static BOOL ovf_inData(const OvfGraphLayout &L, uint64_t a) {
    for (int i = 0; i < L.dataCount; i++) {
        if (L.dataSegs[i].hi > L.dataSegs[i].lo && a >= L.dataSegs[i].lo && a < L.dataSegs[i].hi) return YES;
    }
    return NO;
}

struct OvfSim {
    uint64_t r[32];
    uint8_t ok[32];
    uint64_t src[32]; // provenance: memory address loaded into r[i] (0 for computed value)
    uint64_t stackAddr[512];
    uint64_t stackVal[512];
    uint8_t stackOk[512];
    int stackTop;

    void reset() {
        memset(r, 0, sizeof(r));
        memset(ok, 0, sizeof(ok));
        memset(src, 0, sizeof(src));
        stackTop = 0;
        r[31] = 0x100000000ULL;
        ok[31] = 1;
    }

    void get(uint32_t reg, uint64_t *outV, uint8_t *outOk, uint64_t *outSrc) {
        if (reg == 31) { *outV = r[31]; *outOk = ok[31]; *outSrc = 0; return; }
        *outV = r[reg]; *outOk = ok[reg]; *outSrc = src[reg];
    }

    void set(uint32_t reg, uint64_t v, uint8_t isOk, uint64_t s) {
        if (reg == 31) { if (isOk) r[31] = v; return; }
        r[reg] = v; ok[reg] = isOk; src[reg] = s;
    }

    void clobberCallers() {
        for (int k = 0; k <= 18; k++) { ok[k] = 0; src[k] = 0; }
    }

    void stackStore(uint64_t addr, uint64_t v, uint8_t isOk) {
        if (stackTop < 512) {
            stackAddr[stackTop] = addr;
            stackVal[stackTop] = v;
            stackOk[stackTop] = isOk;
            stackTop++;
        } else {
            // shift oldest half out to bound memory
            for (int i = 0; i < 256; i++) {
                stackAddr[i] = stackAddr[i + 256];
                stackVal[i] = stackVal[i + 256];
                stackOk[i] = stackOk[i + 256];
            }
            stackTop = 256;
            stackAddr[stackTop] = addr;
            stackVal[stackTop] = v;
            stackOk[stackTop] = isOk;
            stackTop++;
        }
    }

    BOOL stackLoad(uint64_t addr, uint64_t *v, uint8_t *isOk) {
        for (int i = stackTop - 1; i >= 0; i--) {
            if (stackAddr[i] == addr) { *v = stackVal[i]; *isOk = stackOk[i]; return YES; }
        }
        return NO;
    }

    void step(uint32_t w, uint64_t pc, const OvfGraphLayout &L) {
        // SUB SP, SP, #imm
        if ((w & 0xff8003ffu) == 0xd10003ffu) {
            uint64_t imm = (w >> 10) & 0xfffu;
            uint32_t sh = (w >> 22) & 3u;
            uint64_t v; uint8_t k; uint64_t s;
            get(31, &v, &k, &s);
            set(31, v - (imm << (sh == 1 ? 12 : 0)), k, 0);
            return;
        }
        // ADD SP, SP, #imm
        if ((w & 0xff8003ffu) == 0x910003ffu) {
            uint64_t imm = (w >> 10) & 0xfffu;
            uint32_t sh = (w >> 22) & 3u;
            uint64_t v; uint8_t k; uint64_t s;
            get(31, &v, &k, &s);
            set(31, v + (imm << (sh == 1 ? 12 : 0)), k, 0);
            return;
        }
        // ADRP
        if ((w & 0x9f000000u) == 0x90000000u) {
            set(w & 31, ovf_adrpTarget(w, pc), 1, 0);
            return;
        }
        // ADD Xd, Xn, #imm
        if ((w & 0xff000000u) == 0x91000000u) {
            uint32_t rd = w & 31, rn = (w >> 5) & 31;
            uint32_t sh = (w >> 22) & 3u;
            uint64_t imm = (w >> 10) & 0xfffu;
            uint64_t v; uint8_t k; uint64_t s;
            get(rn, &v, &k, &s);
            set(rd, v + (sh == 1 ? (imm << 12) : imm), (uint8_t)(k && sh <= 1), 0);
            return;
        }
        // MOV Xd, Xm (ORR Xd, XZR, Xm)
        if ((w & 0xffe0ffe0u) == 0xaa0003e0u) {
            uint32_t rd = w & 31, rm = (w >> 16) & 31;
            uint64_t v; uint8_t k; uint64_t s;
            get(rm, &v, &k, &s);
            set(rd, v, k, s);
            return;
        }
        // STUR Xt, [Xn, #simm]
        if ((w & 0xffe00000u) == 0xf8000000u) {
            uint32_t rt = w & 31, rn = (w >> 5) & 31;
            int64_t imm9 = ovf_sext((w >> 12) & 0x1ff, 9);
            uint64_t bv, vv, bs; uint8_t bk, vk;
            get(rn, &bv, &bk, &bs);
            get(rt, &vv, &vk, &bs);
            if (bk) stackStore(bv + (uint64_t)imm9, vv, vk);
            return;
        }
        // LDUR Xt, [Xn, #simm]
        if ((w & 0xffe00000u) == 0xf8400000u) {
            uint32_t rt = w & 31, rn = (w >> 5) & 31;
            int64_t imm9 = ovf_sext((w >> 12) & 0x1ff, 9);
            uint64_t bv, bs; uint8_t bk;
            get(rn, &bv, &bk, &bs);
            if (bk) {
                uint64_t sv = 0; uint8_t sk = 0;
                if (stackLoad(bv + (uint64_t)imm9, &sv, &sk)) {
                    set(rt, sv, sk, bv + (uint64_t)imm9);
                } else if (ovf_inData(L, bv + (uint64_t)imm9) && ovf_readMem((uintptr_t)(bv + (uint64_t)imm9), &sv, 8)) {
                    set(rt, sv, 1, bv + (uint64_t)imm9);
                } else {
                    set(rt, 0, 0, 0);
                }
            } else {
                set(rt, 0, 0, 0);
            }
            return;
        }
        // STR Xt, [Xn, #imm] unsigned offset
        if ((w & 0xffc00000u) == 0xf9000000u) {
            uint32_t rt = w & 31, rn = (w >> 5) & 31;
            uint64_t off = ((w >> 10) & 0xfffULL) * 8ULL;
            uint64_t bv, vv, bs; uint8_t bk, vk;
            get(rn, &bv, &bk, &bs);
            get(rt, &vv, &vk, &bs);
            if (bk) stackStore(bv + off, vv, vk);
            return;
        }
        // LDR Xt, [Xn, #imm] unsigned offset
        if ((w & 0xffc00000u) == 0xf9400000u) {
            uint32_t rt = w & 31, rn = (w >> 5) & 31;
            uint64_t off = ((w >> 10) & 0xfffULL) * 8ULL;
            uint64_t bv, bs; uint8_t bk;
            get(rn, &bv, &bk, &bs);
            if (bk) {
                uint64_t sv = 0; uint8_t sk = 0;
                if (stackLoad(bv + off, &sv, &sk)) {
                    set(rt, sv, sk, bv + off);
                } else if (ovf_inData(L, bv + off) && ovf_readMem((uintptr_t)(bv + off), &sv, 8)) {
                    set(rt, sv, 1, bv + off);
                } else {
                    set(rt, 0, 0, 0);
                }
            } else {
                set(rt, 0, 0, 0);
            }
            return;
        }
        // LDR Wt / LDUR Wt -> invalidate W register value
        if ((w & 0xffc00000u) == 0xb9400000u || (w & 0xffe00000u) == 0xb8400000u) {
            set(w & 31, 0, 0, 0);
            return;
        }
    }
};

static uint64_t ovf_resolveStubTarget(uint64_t blTarget) {
    uint32_t w0 = 0, w1 = 0, w2 = 0;
    if (!ovf_readMem((uintptr_t)blTarget, &w0, 4) ||
        !ovf_readMem((uintptr_t)(blTarget + 4), &w1, 4) ||
        !ovf_readMem((uintptr_t)(blTarget + 8), &w2, 4)) return 0;
    if ((w0 & 0x9f000000u) != 0x90000000u) return 0;
    if ((w1 & 0xffc00000u) != 0xf9400000u) return 0;
    if (((w1 >> 5) & 31) != (w0 & 31)) return 0;
    if ((w2 & 0xff000000u) != 0xd6000000u && (w2 & 0xff000000u) != 0xd7000000u) return 0;
    uint64_t ptrAddr = ovf_adrpTarget(w0, blTarget) + (uint64_t)(((w1 >> 10) & 0xfffu) * 8u);
    uint64_t val = 0;
    if (!ovf_readMem((uintptr_t)ptrAddr, &val, 8)) return 0;
    return val;
}

static BOOL ovf_verifyOnceFn(uint64_t fnVa, uint64_t slotVa, const OvfGraphLayout &L) {
    OvfSim sim;
    sim.reset();
    for (int i = 0; i < 100; i++) {
        uint64_t pc = fnVa + (uint64_t)i * 4;
        uint32_t w = 0;
        if (!ovf_readMem((uintptr_t)pc, &w, 4)) return NO;
        if ((w & 0xfffffc1fu) == 0xd63f0000u) {
            uint32_t rn = (w >> 5) & 31;
            if (rn != 31 && sim.src[rn] == slotVa) return YES;
        }
        if (w == 0xd65f03c0u) return NO;
        sim.step(w, pc, L);
    }
    return NO;
}

static BOOL ovf_locateEa15Graph(const void *vrSym, uint64_t *outOnce, uint64_t *outSlot) {
    *outOnce = 0; *outSlot = 0;
    if (!vrSym) return NO;
    Dl_info info;
    if (!dladdr(vrSym, &info) || !info.dli_fbase) return NO;
    const struct mach_header_64 *mh = (const struct mach_header_64 *)info.dli_fbase;
    if (mh->magic != MH_MAGIC_64) return NO;

    OvfGraphLayout L;
    memset(&L, 0, sizeof(L));
    uint64_t firstVmaddr = 0;
    BOOL gotFirst = NO;
    size_t maxCmdBytes = (size_t)mh->sizeofcmds;
    if (maxCmdBytes > (16U << 20)) return NO;

    uint64_t ncmds = mh->ncmds;
    if (ncmds > 4096) return NO;
    size_t off = 0;
    for (uint32_t c = 0; c < ncmds && off + 8 <= maxCmdBytes; c++) {
        struct load_command lc;
        if (!ovf_readMem((uintptr_t)mh + sizeof(struct mach_header_64) + off, &lc, sizeof(lc)) || lc.cmdsize < 8) break;
        if (off + lc.cmdsize > maxCmdBytes) break;
        if (lc.cmd == LC_SEGMENT_64 && lc.cmdsize >= sizeof(struct segment_command_64)) {
            struct segment_command_64 seg;
            if (!ovf_readMem((uintptr_t)mh + sizeof(struct mach_header_64) + off, &seg, sizeof(seg))) break;
            if (!gotFirst) { firstVmaddr = seg.vmaddr; gotFirst = YES; }
        }
        off += lc.cmdsize;
    }
    if (!gotFirst) return NO;
    int64_t slide = (int64_t)(uintptr_t)mh - (int64_t)firstVmaddr;

    off = 0;
    for (uint32_t c = 0; c < ncmds && off + 8 <= maxCmdBytes; c++) {
        struct load_command lc;
        if (!ovf_readMem((uintptr_t)mh + sizeof(struct mach_header_64) + off, &lc, sizeof(lc)) || lc.cmdsize < 8) break;
        if (off + lc.cmdsize > maxCmdBytes) break;
        if (lc.cmd == LC_SEGMENT_64 && lc.cmdsize >= sizeof(struct segment_command_64)) {
            struct segment_command_64 seg;
            if (!ovf_readMem((uintptr_t)mh + sizeof(struct mach_header_64) + off, &seg, sizeof(seg))) break;
            uint64_t s0 = (uint64_t)((int64_t)seg.vmaddr + slide);
            uint64_t s1 = s0 + seg.vmsize;
            if (strcmp(seg.segname, "__TEXT") == 0) {
                L.text.lo = s0; L.text.hi = s1;
            } else if (strcmp(seg.segname, "__DATA") == 0 || strcmp(seg.segname, "__DATA_DIRTY") == 0) {
                if (L.dataCount < 4) {
                    L.dataSegs[L.dataCount].lo = s0; L.dataSegs[L.dataCount].hi = s1;
                    L.dataCount++;
                }
            }
        }
        off += lc.cmdsize;
    }
    if (!ovf_inText(L, (uintptr_t)vrSym) || L.dataCount == 0) return NO;

    uintptr_t pthreadOnceAddr = (uintptr_t)dlsym(RTLD_DEFAULT, "pthread_once");
    if (!pthreadOnceAddr) return NO;

    // Step 1: locate loadGraph from the pthread_once call inside encoreViewReader
    uint64_t loadGraphVa = 0;
    {
        OvfSim sim; sim.reset();
        uintptr_t vrPC = (uintptr_t)vrSym;
        for (int i = 0; i < 80; i++) {
            uint32_t w = 0;
            uint64_t pc = vrPC + (uint64_t)i * 4;
            if (!ovf_readMem((uintptr_t)pc, &w, 4)) break;
            if (w == 0xd65f03c0u) break;
            if ((w & 0xfc000000u) == 0x94000000u) {
                uint64_t target = pc + (uint64_t)(ovf_sext((int64_t)(w & 0x03ffffffu), 26) << 2);
                uint64_t calleeExt = ovf_resolveStubTarget(target);
                if (calleeExt == (uint64_t)pthreadOnceAddr ||
                    ((calleeExt & 0x0000FFFFFFFFFFFFULL) != 0 && (calleeExt & 0x0000FFFFFFFFFFFFULL) == ((uint64_t)pthreadOnceAddr & 0x0000FFFFFFFFFFFFULL))) {
                    uint64_t x1v; uint8_t x1k; uint64_t x1s;
                    sim.get(1, &x1v, &x1k, &x1s);
                    if (x1k && ovf_inText(L, x1v)) { loadGraphVa = x1v; break; }
                }
                sim.clobberCallers();
                continue;
            }
            sim.step(w, pc, L);
        }
    }
    if (!loadGraphVa) return NO;

    // Step 2: inside loadGraph find blr passing (x1 = onceFn in __TEXT, x2 = &outputValue in writable __DATA)
    OvfSim sim; sim.reset();
    for (int i = 0; i < 400; i++) {
        uint64_t pc = loadGraphVa + (uint64_t)i * 4;
        uint32_t w = 0;
        if (!ovf_readMem((uintptr_t)pc, &w, 4)) break;
        if (w == 0xd65f03c0u) break;
        if ((w & 0xfffffc1fu) == 0xd63f0000u) {
            uint64_t x1v, x2v; uint8_t x1k, x2k; uint64_t s;
            sim.get(1, &x1v, &x1k, &s);
            sim.get(2, &x2v, &x2k, &s);
            if (x1k && x2k && ovf_inText(L, x1v) && ovf_inData(L, x2v)) {
                // Require x2 to be in plain writable "__DATA" (not DATA_CONST) and 8-byte aligned
                BOOL inPlainData = NO;
                for (int k = 0; k < L.dataCount; k++) {
                    if (x2v >= L.dataSegs[k].lo && x2v < L.dataSegs[k].hi) { inPlainData = YES; break; }
                }
                if (inPlainData && (x2v & 7ULL) == 0 && ovf_verifyOnceFn(x1v, x2v, L)) {
                    *outOnce = x1v;
                    *outSlot = x2v;
                    return YES;
                }
            }
            sim.clobberCallers();
            continue;
        }
        if ((w & 0xfc000000u) == 0x94000000u) {
            sim.clobberCallers();
            continue;
        }
        sim.step(w, pc, L);
    }
    return NO;
}

#pragma mark - Clean AutoNavBar from 0.3.11 (main thread only, reversible, NO file logging)

static BOOL ovf_swizzleOwnIMP(Class cls, SEL sel, IMP newIMP, IMP *outOrig) {
    if (!cls || !sel || !newIMP || !outOrig) return NO;
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) return NO;
    IMP cur = method_getImplementation(m);
    if (cur == newIMP) return NO;
    Class sup = class_getSuperclass(cls);
    Method sm = sup ? class_getInstanceMethod(sup, sel) : NULL;
    if (sm && m == sm) {
        if (class_addMethod(cls, sel, newIMP, method_getTypeEncoding(sm))) {
            *outOrig = method_getImplementation(sm);
            return YES;
        }
        return NO;
    }
    *outOrig = cur;
    method_setImplementation(m, newIMP);
    return YES;
}

static NSHashTable *g_ovfAutoHiddenNavs = nil;
static IMP g_ovfOrigNCViewDidLayoutSubviews = NULL;
static IMP g_ovfOrigNavBarLayoutSubviews = NULL;

// Conservative 0.5.7 nav policy:
// - NEVER actively hide any navigation bar (no setNavigationBarHidden:YES, no text/image guessing).
// - SwiftUI custom bars draw text/icons directly without UILabel/UIImageView, which made AutoNavBar
//   misjudge the menu bar as empty, hide it, and keep forcing it hidden.
// - Only undo a hide if this same process previously hid that controller ourselves (table starts empty).
static void ovf_scheduleNavBarCheck(UINavigationController *nc) {
    if (!nc) return;
    if (![NSThread isMainThread]) {
        __weak UINavigationController *w = nc;
        dispatch_async(dispatch_get_main_queue(), ^{
            UINavigationController *s = w;
            if (s) ovf_scheduleNavBarCheck(s);
        });
        return;
    }
    @try {
        if (!g_ovfAutoHiddenNavs || ![g_ovfAutoHiddenNavs containsObject:nc]) return;
        [g_ovfAutoHiddenNavs removeObject:nc];
        if (nc.isNavigationBarHidden) {
            [nc setNavigationBarHidden:NO animated:NO];
            [nc.view setNeedsLayout];
        }
    } @catch (NSException *) {}
}

static UINavigationController *ovf_navControllerForView(UIView *v) {
    UIResponder *r = v.nextResponder;
    for (int i = 0; r && i < 16; i++) {
        if ([r isKindOfClass:[UINavigationController class]]) return (UINavigationController *)r;
        if (![r isKindOfClass:UIResponder.class]) break;
        r = [r nextResponder];
    }
    return nil;
}

static void ovf_ncViewDidLayoutSubviewsHook(id self, SEL command) {
    if (g_ovfOrigNCViewDidLayoutSubviews) {
        ((void (*)(id, SEL))g_ovfOrigNCViewDidLayoutSubviews)(self, command);
    }
    if ([self isKindOfClass:[UINavigationController class]]) {
        ovf_scheduleNavBarCheck((UINavigationController *)self);
    }
}

static void ovf_navBarLayoutSubviewsHook(id self, SEL command) {
    if (g_ovfOrigNavBarLayoutSubviews) {
        ((void (*)(id, SEL))g_ovfOrigNavBarLayoutSubviews)(self, command);
    }
    if ([self isKindOfClass:[UINavigationBar class]]) {
        UINavigationController *nc = ovf_navControllerForView((UIView *)self);
        if (nc) ovf_scheduleNavBarCheck(nc);
    }
}

static void ovf_collectNavControllersFromVC(UIViewController *vc, int depth, NSMutableArray<UINavigationController *> *out) {
    if (!vc || depth > 8 || out.count >= 16) return;
    @try {
        if ([vc isKindOfClass:[UINavigationController class]]) {
            [out addObject:(UINavigationController *)vc];
            UINavigationController *nc = (UINavigationController *)vc;
            if (nc.topViewController && nc.topViewController != vc) {
                ovf_collectNavControllersFromVC(nc.topViewController, depth + 1, out);
            }
        } else {
            for (UIViewController *child in vc.childViewControllers) {
                ovf_collectNavControllersFromVC(child, depth + 1, out);
                if (out.count >= 16) break;
            }
        }
        if (vc.presentedViewController && !vc.presentedViewController.isBeingDismissed) {
            ovf_collectNavControllersFromVC(vc.presentedViewController, depth + 1, out);
        }
    } @catch (...) {}
}

#pragma mark - Card row-clipping fit (3 equal-pitch rows inside a container sized for 2 rows)

typedef struct { CGFloat x, y, w, h; } OvfRowBox;

static BOOL ovf_rowBoxPreFilter(OvfRowBox b, CGFloat cw, CGFloat ch) {
    if (b.w < cw * 0.82 || b.w > cw * 1.02) return NO;
    if (b.h < 12.0 || b.h > 110.0 || b.h > ch * 0.8) return NO;
    CGFloat leftInset = b.x;
    CGFloat rightInset = cw - (b.x + b.w);
    if (leftInset < 2.0 || leftInset > 36.0 || rightInset < 2.0 || rightInset > 36.0) return NO;
    if (fabs(leftInset - rightInset) > 12.0) return NO;
    if (b.y < -2.0 || b.y > ch + 75.0) return NO;
    return YES;
}

static void ovf_collectSubviewRows(UIView *v, UIView *root, CGFloat cw, CGFloat ch, int depth,
                                   int *budget, OvfRowBox *rows, int *count, int maxRows) {
    if (!v || !root || *budget <= 0 || *count >= maxRows || depth > 6) return;
    if (v != root) {
        if (v.hidden || v.alpha <= 0.05) return;
        BOOL hasFill = (v.backgroundColor != nil && CGColorGetAlpha(v.backgroundColor.CGColor) > 0.25);
        if (hasFill) {
            @try {
                CGRect r = [v convertRect:v.bounds toView:root];
                OvfRowBox b = { r.origin.x, r.origin.y, r.size.width, r.size.height };
                if (ovf_rowBoxPreFilter(b, cw, ch)) {
                    BOOL dup = NO;
                    for (int i = 0; i < *count; i++) {
                        if (fabs(rows[i].y - b.y) < 2.0 && fabs(rows[i].h - b.h) < 4.0) { dup = YES; break; }
                    }
                    if (!dup && *count < maxRows) rows[(*count)++] = b;
                }
            } @catch (...) {}
        }
        (*budget)--;
    }
    for (UIView *sub in v.subviews) {
        if (*budget <= 0 || *count >= maxRows) break;
        ovf_collectSubviewRows(sub, root, cw, ch, depth + 1, budget, rows, count, maxRows);
    }
}

static void ovf_collectLayerRows(CALayer *layer, CALayer *rootLayer, CGFloat cw, CGFloat ch, int depth,
                                 int *budget, OvfRowBox *rows, int *count, int maxRows) {
    if (!layer || !rootLayer || *budget <= 0 || *count >= maxRows || depth > 6) return;
    if (layer != rootLayer) {
        if (layer.hidden || layer.opacity <= 0.05) return;
        BOOL hasFill = (layer.backgroundColor != nil && CGColorGetAlpha(layer.backgroundColor) > 0.25);
        if (!hasFill && [layer isKindOfClass:[CAShapeLayer class]]) {
            CGColorRef fc = ((CAShapeLayer *)layer).fillColor;
            hasFill = (fc != nil && CGColorGetAlpha(fc) > 0.25);
        }
        if (hasFill) {
            @try {
                CGRect r = [layer convertRect:layer.bounds toLayer:rootLayer];
                OvfRowBox b = { r.origin.x, r.origin.y, r.size.width, r.size.height };
                if (ovf_rowBoxPreFilter(b, cw, ch)) {
                    BOOL dup = NO;
                    for (int i = 0; i < *count; i++) {
                        if (fabs(rows[i].y - b.y) < 2.0 && fabs(rows[i].h - b.h) < 4.0) { dup = YES; break; }
                    }
                    if (!dup && *count < maxRows) rows[(*count)++] = b;
                }
            } @catch (...) {}
        }
        (*budget)--;
    }
    for (CALayer *sub in layer.sublayers) {
        if (*budget <= 0 || *count >= maxRows) break;
        ovf_collectLayerRows(sub, rootLayer, cw, ch, depth + 1, budget, rows, count, maxRows);
    }
}

static char g_ovfCardFitLastOrigHKey;

// Unclip and expand inner containers inside card v whose bottom edge cuts through row 3's body.
static void ovf_unclipRow3Containers(UIView *node, UIView *root, CGFloat r3Top, CGFloat r3Bottom,
                                     CGFloat delta, CGFloat cardW, int depth, int *budget) {
    if (!node || !root || *budget <= 0 || depth > 7) return;
    @try {
        if (node != root) {
            if (node.hidden || node.alpha <= 0.05) return;
            CGRect r = [node convertRect:node.bounds toView:root];
            if (r.size.width >= cardW * 0.75 && r.size.width <= cardW * 1.08 &&
                r.origin.y < r3Top - 2.0) {
                CGFloat bot = r.origin.y + r.size.height;
                if (bot >= r3Top + 3.0 && bot <= r3Bottom - 5.0) {
                    node.clipsToBounds = NO;
                    if (![node isKindOfClass:[UIScrollView class]] &&
                        ![node isKindOfClass:[UIControl class]] &&
                        r.size.height >= 70.0 && node.superview != nil) {
                        CGRect f = node.frame;
                        f.size.height += delta;
                        node.frame = f;
                    }
                }
            }
            (*budget)--;
        }
        for (UIView *sub in node.subviews) {
            if (*budget <= 0) break;
            ovf_unclipRow3Containers(sub, root, r3Top, r3Bottom, delta, cardW, depth + 1, budget);
        }
    } @catch (...) {}
}

static void ovf_applyCardFit(UIView *v, CGFloat neededH, CGFloat h, CGFloat w,
                             CGFloat r3Top, CGFloat r3FullH) {
    if (!v || !v.superview) return;
    CGFloat delta = neededH - h;
    if (delta < 20.0 || delta > 180.0) return;
    NSNumber *lastOrigH = objc_getAssociatedObject(v, &g_ovfCardFitLastOrigHKey);
    BOOL firstTimeForThisOrigH = (lastOrigH == nil || fabs(lastOrigH.doubleValue - h) > 1.0);

    CGPoint vBottomPt = CGPointZero;
    @try { vBottomPt = [v convertPoint:CGPointMake(0.0, h) toView:nil]; } @catch (...) { return; }
    if (vBottomPt.y <= 0.0) return;

    [CATransaction begin];
    [CATransaction setDisableActions:YES];
    @try {
        v.clipsToBounds = NO;
        int innerBudget = 200;
        ovf_unclipRow3Containers(v, v, r3Top, r3Top + r3FullH, delta, w, 0, &innerBudget);

        UIView *node = v;
        for (int level = 0; node && level < 7; level++) {
            if ([node isKindOfClass:[UIWindow class]]) break;
            CGFloat nodeH = node.bounds.size.height;
            if (nodeH <= 0.0) break;
            if (!CGAffineTransformIsIdentity(node.transform) &&
                (fabs(node.transform.a - 1.0) > 0.03 || fabs(node.transform.d - 1.0) > 0.03)) {
                break;
            }
            if (node.bounds.size.height > 900.0 || node.bounds.size.width > w * 1.6) break;

            BOOL isScroll = [node isKindOfClass:[UIScrollView class]];
            if (isScroll) {
                UIScrollView *sv = (UIScrollView *)node;
                if (firstTimeForThisOrigH) {
                    CGSize cs = sv.contentSize;
                    if (cs.height > 0.0 && cs.height + delta < 4000.0) {
                        sv.contentSize = CGSizeMake(cs.width, cs.height + delta);
                    }
                }
                node = node.superview;
                continue;
            }

            node.clipsToBounds = NO;

            UIView *sup = node.superview;
            if (sup && node != v) {
                CGPoint nb = [node convertPoint:CGPointMake(0.0, nodeH) toView:nil];
                if (fabs(nb.y - vBottomPt.y) > 12.0) {
                    node = sup;
                    continue;
                }
            }

            CGFloat avail = CGFLOAT_MAX;
            if (sup) {
                CGRect nf = node.frame;
                CGFloat minSibTop = CGFLOAT_MAX;
                for (UIView *sib in sup.subviews) {
                    if (sib == node || [sib isDescendantOfView:node] || sib.hidden || sib.alpha <= 0.05) continue;
                    CGRect sf = sib.frame;
                    if (sf.size.width < 2.0 || sf.size.height < 2.0) continue;
                    if (sf.size.height >= sup.bounds.size.height * 0.9 && CGRectGetMinY(sf) < CGRectGetMinY(nf)) continue;
                    if (CGRectGetMaxX(sf) <= CGRectGetMinX(nf) + 4.0 || CGRectGetMinX(sf) >= CGRectGetMaxX(nf) - 4.0) continue;
                    CGFloat sy = CGRectGetMinY(sf);
                    if (sy < CGRectGetMinY(nf) + nf.size.height * 0.5) continue;
                    if (sy < minSibTop) minSibTop = sy;
                }
                if (minSibTop < CGFLOAT_MAX) avail = minSibTop - CGRectGetMaxY(nf);
            }

            if (avail + 2.0 >= delta) {
                CGRect f = node.frame;
                f.size.height += delta;
                node.frame = f;
                if (node == v) {
                    for (CALayer *sl in v.layer.sublayers) {
                        if (fabs(sl.frame.size.width - w) <= 3.0 && fabs(sl.frame.size.height - h) <= 4.0) {
                            CGRect lf = sl.frame;
                            lf.size.height = neededH;
                            sl.frame = lf;
                        }
                    }
                }
            }
            node = sup;
        }
    } @catch (...) {}
    [CATransaction commit];
    objc_setAssociatedObject(v, &g_ovfCardFitLastOrigHKey, @(h), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

static BOOL ovf_tryFitCardView(UIView *v, CGFloat winW) {
    if (!v || !v.window || v.hidden || v.alpha <= 0.05) return NO;
    CGFloat w = v.bounds.size.width, h = v.bounds.size.height;
    if (w < winW * 0.85 || w > winW * 0.96) return NO;
    if (h < 120.0 || h > 420.0) return NO;
    if ([v isKindOfClass:[UIVisualEffectView class]] || [v isKindOfClass:[UIControl class]]) return NO;

    OvfRowBox rows[32];
    int count = 0;
    int subBudget = 220, layerBudget = 260;
    ovf_collectSubviewRows(v, v, w, h, 0, &subBudget, rows, &count, 32);
    ovf_collectLayerRows(v.layer, v.layer, w, h, 0, &layerBudget, rows, &count, 32);
    if (count < 3) return NO;

    for (int i = 1; i < count; i++) {
        OvfRowBox key = rows[i];
        int j = i - 1;
        while (j >= 0 && rows[j].y > key.y) { rows[j + 1] = rows[j]; j--; }
        rows[j + 1] = key;
    }

    for (int i = 0; i < count - 2; i++) {
        for (int j = i + 1; j < count - 1; j++) {
            for (int k = j + 1; k < count; k++) {
                OvfRowBox r1 = rows[i], r2 = rows[j], r3 = rows[k];
                if (r1.h < 35.0 || r2.h < 35.0) continue;
                if (fabs(r1.h - r2.h) > 14.0) continue;
                CGFloat p1 = r2.y - r1.y, p2 = r3.y - r2.y;
                if (p1 < 40.0 || p1 > 105.0 || fabs(p1 - p2) > 18.0) continue;
                if (p1 < r1.h - 10.0) continue;
                if (r1.y < 8.0 || r1.y > 95.0) continue;
                CGFloat maxY2 = r2.y + r2.h;
                if (maxY2 > h + 6.0) continue;
                CGFloat bottomPad = h - maxY2;
                if (bottomPad < -6.0 || bottomPad > 34.0) continue;
                if (r3.y < h - 65.0 || r3.y > h + 35.0) continue;
                CGFloat naturalH = MAX(r1.h, r2.h);
                CGFloat r3FullH = MAX(r3.h, naturalH);
                CGFloat maxY3 = r3.y + r3FullH;
                CGFloat overflow = maxY3 - h;
                if (overflow < 18.0 || overflow > 160.0) continue;
                CGFloat pad = MAX(4.0, MIN(30.0, bottomPad));
                CGFloat neededH = maxY3 + pad;
                if (neededH - h < 20.0 || neededH - h > 180.0) continue;
                ovf_applyCardFit(v, neededH, h, w, r3.y, r3FullH);
                return YES;
            }
        }
    }
    return NO;
}

static void ovf_walkViewsForCardFit(UIView *v, CGFloat winW, int depth, int *budget) {
    if (!v || *budget <= 0 || depth > 28) return;
    (*budget)--;
    if (v.hidden || v.alpha <= 0.02) return;
    @try {
        ovf_tryFitCardView(v, winW);
        for (UIView *sub in v.subviews) {
            if (*budget <= 0) break;
            ovf_walkViewsForCardFit(sub, winW, depth + 1, budget);
        }
    } @catch (...) {}
}

static void ovf_runCardFitSweep(void) {
    if (![NSThread isMainThread]) return;
    if (UIApplication.sharedApplication.applicationState != UIApplicationStateActive) return;
    @try {
        for (UIWindow *w in UIApplication.sharedApplication.windows) {
            if (w.hidden || w.alpha < 0.05 || !w.rootViewController) continue;
            NSString *wcn = NSStringFromClass([w class]) ?: @"";
            if ([wcn rangeOfString:@"Keyboard"].location != NSNotFound) continue;
            CGFloat winW = w.bounds.size.width;
            if (winW < 200.0) continue;
            int budget = 1000;
            ovf_walkViewsForCardFit(w.rootViewController.view, winW, 0, &budget);
        }
    } @catch (...) {}
}

static void ovf_runNavSweep(void) {
    if (![NSThread isMainThread]) return;
    @try {
        NSMutableArray<UINavigationController *> *list = [NSMutableArray array];
        UIApplication *app = UIApplication.sharedApplication;
        if (!app) return;
        for (UIWindow *w in app.windows) {
            if (w.hidden || w.alpha < 0.05) continue;
            NSString *wcn = NSStringFromClass([w class]) ?: @"";
            if ([wcn rangeOfString:@"Keyboard"].location != NSNotFound) continue;
            if (w.rootViewController) ovf_collectNavControllersFromVC(w.rootViewController, 0, list);
            if (list.count >= 16) break;
        }
        for (UINavigationController *nc in list) ovf_scheduleNavBarCheck(nc);
        ovf_runCardFitSweep();
    } @catch (...) {}
}

static void ovf_installNavHooksOnce(void) {
    static BOOL done = NO;
    if (done) return;
    done = YES;
    g_ovfAutoHiddenNavs = [NSHashTable weakObjectsHashTable];
    ovf_swizzleOwnIMP([UINavigationController class], @selector(viewDidLayoutSubviews),
                      (IMP)ovf_ncViewDidLayoutSubviewsHook, &g_ovfOrigNCViewDidLayoutSubviews);
    ovf_swizzleOwnIMP([UINavigationBar class], @selector(layoutSubviews),
                      (IMP)ovf_navBarLayoutSubviewsHook, &g_ovfOrigNavBarLayoutSubviews);
}

#pragma mark - Serialized low-priority SVG + Graph pointer-table activation (2 sweeps, no file I/O)

static dispatch_queue_t g_ovfQueue = nil;
// Accessed ONLY on g_ovfQueue (serial queue) — plain statics, race-free.
static uint64_t g_ovfSvgTarget = 0;
static uint64_t g_ovfAgOut = 0;
static uint64_t g_ovfOnceAddr = 0;
static uint64_t g_ovfSlotAddr = 0;

#pragma mark - Instruction-stream driven PAC slot rebind (aut-verified, data pages only, never code)

static uint64_t ovf_autKey(uint64_t v, uint64_t m, int key) { return key == 1 ? ovf_autib(v, m) : ovf_autia(v, m); }
static uint64_t ovf_pacKey(uint64_t v, uint64_t m, int key) { return key == 1 ? ovf_pacib(v, m) : ovf_pacia(v, m); }

static uint64_t ovf_sext64(int64_t val, int bits) {
    uint64_t u = (uint64_t)val;
    uint64_t m = (1ULL << (bits - 1));
    return (u ^ m) - m;
}
static uint64_t ovf_adrp64(uint32_t w, uint64_t pc) {
    uint64_t immlo = (w >> 29) & 3ULL;
    uint64_t immhi = (w >> 5) & 0x7FFFFULL;
    int64_t imm = (int64_t)((immhi << 2) | immlo);
    if (imm & (1LL << 20)) imm -= (1LL << 21);
    return (pc & ~0xFFFULL) + (uint64_t)imm * 4096ULL;
}

struct OvfSimRegs {
    uint64_t val[32];
    uint8_t ok[32];
    uint64_t slotAddr[32];
    uint8_t slotOk[32];
    void init() {
        memset(val, 0, sizeof(val)); memset(ok, 0, sizeof(ok));
        memset(slotAddr, 0, sizeof(slotAddr)); memset(slotOk, 0, sizeof(slotOk));
        // ok[31]=0 keeps SP unknown so stack-relative ldr never yields a slot candidate.
    }
};

static void ovf_simStep(OvfSimRegs &s, uint32_t w, uint64_t pc) {
    if ((w & 0x9f000000u) == 0x90000000u) { // ADRP
        uint32_t rd = w & 31;
        s.val[rd] = ovf_adrp64(w, pc); s.ok[rd] = 1; s.slotOk[rd] = 0; return;
    }
    if ((w & 0x9f000000u) == 0x10000000u) { // ADR
        uint32_t rd = w & 31;
        int64_t imm = (int64_t)((((uint64_t)((w >> 5) & 0x7FFFFu)) << 2) | ((w >> 29) & 3ULL));
        s.val[rd] = pc + ovf_sext64(imm, 21); s.ok[rd] = 1; s.slotOk[rd] = 0; return;
    }
    if ((w & 0xff000000u) == 0x91000000u || (w & 0xff000000u) == 0xb1000000u ||
        (w & 0xff000000u) == 0xd1000000u || (w & 0xff000000u) == 0xf1000000u) { // ADD/SUB imm 64
        uint32_t rd = w & 31, rn = (w >> 5) & 31, sh = (w >> 22) & 3u, imm = (w >> 10) & 0xfffu;
        int sub = (w & 0x40000000u) != 0;
        if (rd != 31) {
            if (s.ok[rn] && rn != 31 && sh <= 1) {
                uint64_t d = (uint64_t)imm << (sh == 1 ? 12 : 0);
                s.val[rd] = sub ? (s.val[rn] - d) : (s.val[rn] + d); s.ok[rd] = 1;
            } else s.ok[rd] = 0;
            s.slotOk[rd] = 0;
        }
        return;
    }
    if ((w & 0xff800000u) == 0xd2800000u) { // MOVZ 64
        uint32_t rd = w & 31, hw = (w >> 21) & 3u, imm16 = (w >> 5) & 0xffffu;
        s.val[rd] = (uint64_t)imm16 << (hw * 16); s.ok[rd] = 1; s.slotOk[rd] = 0; return;
    }
    if ((w & 0xff800000u) == 0x92800000u) { // MOVN 64
        uint32_t rd = w & 31, hw = (w >> 21) & 3u, imm16 = (w >> 5) & 0xffffu;
        s.val[rd] = ~((uint64_t)imm16 << (hw * 16)); s.ok[rd] = 1; s.slotOk[rd] = 0; return;
    }
    if ((w & 0xff800000u) == 0xf2800000u) { // MOVK 64
        uint32_t rd = w & 31, hw = (w >> 21) & 3u, imm16 = (w >> 5) & 0xffffu;
        if (s.ok[rd]) {
            uint32_t sh2 = hw * 16;
            s.val[rd] = (s.val[rd] & ~(0xffffULL << sh2)) | ((uint64_t)imm16 << sh2);
        }
        s.slotOk[rd] = 0; return;
    }
    if ((w & 0xffe0ffe0u) == 0xaa0003e0u) { // MOV reg (ORR Xd, XZR, Xm)
        uint32_t rd = w & 31, rm = (w >> 16) & 31;
        if (rd != 31) {
            if (rm == 31) { s.val[rd] = 0; s.ok[rd] = 1; s.slotOk[rd] = 0; }
            else { s.val[rd] = s.val[rm]; s.ok[rd] = s.ok[rm]; s.slotAddr[rd] = s.slotAddr[rm]; s.slotOk[rd] = s.slotOk[rm]; }
        }
        return;
    }
    if ((w & 0xffc00000u) == 0xf9400000u) { // LDR Xt, [Xn, #imm12*8]
        uint32_t rt = w & 31, rn = (w >> 5) & 31;
        uint64_t off = ((w >> 10) & 0xfffULL) * 8ULL;
        if (rt != 31) {
            if (s.ok[rn] && rn != 31) { s.slotAddr[rt] = s.val[rn] + off; s.slotOk[rt] = 1; }
            else s.slotOk[rt] = 0;
            s.ok[rt] = 0;
        }
        return;
    }
    if ((w & 0xffe00000u) == 0xf8400000u) { // LDUR Xt, [Xn, #simm9]
        uint32_t rt = w & 31, rn = (w >> 5) & 31;
        int64_t off = (int64_t)ovf_sext64((w >> 12) & 0x1ff, 9);
        if (rt != 31) {
            if (s.ok[rn] && rn != 31) { s.slotAddr[rt] = s.val[rn] + (uint64_t)off; s.slotOk[rt] = 1; }
            else s.slotOk[rt] = 0;
            s.ok[rt] = 0;
        }
        return;
    }
}

static int ovf_classifyBra(uint32_t w, int *outKey) {
    uint32_t m = w & 0xfffffc00u;
    if (m == (0xd71f0a11u & 0xfffffc00u)) { *outKey = 0; return 1; }
    if (m == (0xd71f0e11u & 0xfffffc00u)) { *outKey = 1; return 1; }
    if (m == (0xd73f0a11u & 0xfffffc00u)) { *outKey = 0; return 1; }
    if (m == (0xd73f0e11u & 0xfffffc00u)) { *outKey = 1; return 1; }
    return 0;
}
static int ovf_isPlainBr(uint32_t w) {
    uint32_t m = w & 0xfffffc1fu;
    return (m == 0xd61f0000u || m == 0xd63f0000u);
}
static int ovf_isStopOther(uint32_t w) {
    if ((w & 0xfc000000u) == 0x94000000u) return 1; // BL imm
    if ((w & 0xfc000000u) == 0x14000000u) return 1; // B imm
    if ((w & 0xff000010u) == 0x54000000u) return 1; // B.cond
    if ((w & 0x7e000000u) == 0x34000000u) return 1; // CBZ/CBNZ
    if ((w & 0x7e000000u) == 0x36000000u) return 1; // TBZ/TBNZ
    if ((w & 0xfffffc1fu) == 0xd65f0000u) return 1; // RET
    return 0;
}

struct OvfDataRange { uint64_t lo, hi; };
static int ovf_inDataRanges(uintptr_t p, const OvfDataRange *ranges, int nRanges) {
    for (int i = 0; i < nRanges; i++) if ((uint64_t)p >= ranges[i].lo && (uint64_t)p < ranges[i].hi) return 1;
    return 0;
}

static int ovf_rebindOneDataSlot(uintptr_t p, int isAuth, int key, uint64_t m, int mKnown,
                                 const OvfSlotPair *pairs, size_t pairCount) {
    if (!p || (p & 7ULL)) return 0;
    if (g_ovfSlotAddr && p == (uintptr_t)g_ovfSlotAddr) return 0; // never touch EA15 outputValue global itself
    BOOL okProt = NO;
    vm_prot_t prot = ovf_pageProt((vm_address_t)(p & ~0xfffULL), &okProt);
    if (!okProt || (prot & VM_PROT_EXECUTE) || !(prot & VM_PROT_READ)) return 0;
    uint64_t curVal = 0;
    if (!ovf_readMem(p, &curVal, 8)) return 0;
    for (size_t t = 0; t < pairCount; t++) {
        uint64_t orig = pairs[t].origAddr, repl = pairs[t].replAddr;
        if (!orig || !repl) continue;
        uint64_t newVal = 0;
        int matched = 0;
        if (isAuth) {
            if (mKnown && ovf_autKey(curVal, m, key) == orig) {
                uint64_t cleanRepl = repl & 0x0000FFFFFFFFFFFFULL;
                newVal = ovf_pacKey(cleanRepl, m, key);
                matched = 1;
            }
        } else {
            if (curVal == orig) { newVal = repl & 0x0000FFFFFFFFFFFFULL; matched = 1; }
        }
        if (matched && newVal != curVal) {
            uintptr_t pageBase = p & ~0xfffULL;
            uint32_t off = (uint32_t)(p - pageBase);
            return ovf_writeSlots(pageBase, (uint64_t)getpagesize(), &off, &newVal, 1) ? 1 : 0;
        }
    }
    return 0;
}

static int ovf_simWindowRebind(const uint32_t *words, size_t wordCount, uint64_t baseVa,
                               const OvfSlotPair *pairs, size_t pairCount,
                               const OvfDataRange *ranges, int nRanges) {
    if (!words || !wordCount || nRanges <= 0) return 0;
    int total = 0;
    for (size_t i0 = 0; i0 < wordCount; i0++) {
        if ((words[i0] & 0x9f000000u) != 0x90000000u) continue; // start at ADRP only
        OvfSimRegs sim; sim.init();
        size_t lim = i0 + 14; if (lim > wordCount) lim = wordCount;
        for (size_t k = i0; k < lim; k++) {
            uint32_t w = words[k];
            uint64_t pc = baseVa + (uint64_t)k * 4ULL;
            int key = 0;
            if (ovf_classifyBra(w, &key)) {
                uint32_t bn = (w >> 5) & 31, bm = w & 31;
                uint64_t m = (bm == 31) ? 0ULL : sim.val[bm];
                int mKnown = (bm == 31 || sim.ok[bm]) ? 1 : 0;
                if (sim.slotOk[bn]) {
                    uintptr_t p = (uintptr_t)sim.slotAddr[bn];
                    if (ovf_inDataRanges(p, ranges, nRanges))
                        total += ovf_rebindOneDataSlot(p, 1, key, m, mKnown, pairs, pairCount);
                }
                break;
            }
            if (ovf_isPlainBr(w)) {
                uint32_t bn = (w >> 5) & 31;
                if (sim.slotOk[bn]) {
                    uintptr_t p = (uintptr_t)sim.slotAddr[bn];
                    if (ovf_inDataRanges(p, ranges, nRanges))
                        total += ovf_rebindOneDataSlot(p, 0, 0, 0, 0, pairs, pairCount);
                }
                break;
            }
            if (ovf_isStopOther(w)) break;
            ovf_simStep(sim, w, pc);
        }
    }
    return total;
}

static int ovf_rebindViaInstructions(const OvfSlotPair *pairs, size_t pairCount, BOOL doInline) {
    if (!pairCount) return 0;
    const char *selfMark = "libEncoreBaseEnv.dylib";
    uint32_t imgCount = _dyld_image_count();
    int total = 0;
    uint32_t chunkBytes = 128 * 1024 + 64;
    uint32_t *chunk = (uint32_t *)malloc(chunkBytes);
    if (!chunk) return 0;

    for (uint32_t idx = 0; idx < imgCount; idx++) {
        const struct mach_header *hdr = _dyld_get_image_header(idx);
        if (!hdr || hdr->magic != MH_MAGIC_64) continue;
        const char *iname = _dyld_get_image_name(idx);
        if (iname && strstr(iname, selfMark)) continue; // never rebind our own dylib's pointers
        intptr_t slide = _dyld_get_image_vmaddr_slide(idx);
        uintptr_t mhAddr = (uintptr_t)hdr;

        struct mach_header_64 mhdr;
        if (!ovf_readMem(mhAddr, &mhdr, sizeof(mhdr)) || mhdr.magic != MH_MAGIC_64) continue;
        uint32_t sizeofcmds = mhdr.sizeofcmds;
        if (sizeofcmds < 72 || sizeofcmds > 4 * 1024 * 1024) continue;
        uint8_t *cmdsBuf = (uint8_t *)malloc(sizeofcmds);
        if (!cmdsBuf) continue;
        if (!ovf_readMem(mhAddr + 32, cmdsBuf, sizeofcmds)) { free(cmdsBuf); continue; }

        OvfDataRange ranges[24];
        int nRanges = 0;
        struct SecRef { uint64_t addr, size; int kind; }; // kind 1=auth_stubs, 2=stubs, 3=text
        struct SecRef secs[8];
        int nSecs = 0;

        size_t cOff = 0;
        uint32_t ncmds = mhdr.ncmds;
        if (ncmds > 4096) ncmds = 4096;
        for (uint32_t c = 0; c < ncmds && cOff + sizeof(struct load_command) <= sizeofcmds; c++) {
            struct load_command lc;
            memcpy(&lc, cmdsBuf + cOff, sizeof(lc));
            if (lc.cmdsize < 8 || cOff + lc.cmdsize > sizeofcmds) break;
            if (lc.cmd == LC_SEGMENT_64 && lc.cmdsize >= sizeof(struct segment_command_64)) {
                struct segment_command_64 sg;
                memcpy(&sg, cmdsBuf + cOff, sizeof(sg));
                uint64_t sLo = (uint64_t)((int64_t)sg.vmaddr + slide);
                if (sg.vmsize > 0 && (!strcmp(sg.segname, "__DATA") || !strcmp(sg.segname, "__DATA_CONST") ||
                    !strcmp(sg.segname, "__DATA_DIRTY") || !strcmp(sg.segname, "__AUTH") || !strcmp(sg.segname, "__AUTH_CONST"))) {
                    if (nRanges < 24) { ranges[nRanges].lo = sLo; ranges[nRanges].hi = sLo + sg.vmsize; nRanges++; }
                }
                uint32_t nsects = sg.nsects;
                if (nsects > 64) nsects = 64;
                for (uint32_t s = 0; s < nsects; s++) {
                    size_t sOff = cOff + 72 + (size_t)s * sizeof(struct section_64);
                    if (sOff + sizeof(struct section_64) > cOff + lc.cmdsize || sOff + sizeof(struct section_64) > sizeofcmds) break;
                    struct section_64 sec;
                    memcpy(&sec, cmdsBuf + sOff, sizeof(sec));
                    if (!sec.size) continue;
                    uint64_t rAddr = (uint64_t)((int64_t)sec.addr + slide);
                    if (nSecs < 8 && !strcmp(sec.segname, "__TEXT")) {
                        if (!strcmp(sec.sectname, "__auth_stubs")) secs[nSecs++] = {rAddr, sec.size, 1};
                        else if (!strcmp(sec.sectname, "__stubs")) secs[nSecs++] = {rAddr, sec.size, 2};
                    }
                    if (doInline && nSecs < 8 && !strcmp(sec.segname, "__TEXT") && !strcmp(sec.sectname, "__text") && iname) {
                        const char *bn = strrchr(iname, '/');
                        bn = bn ? bn + 1 : iname;
                        if (!strcmp(bn, "SwiftUI") || !strcmp(bn, "AttributeGraph"))
                            secs[nSecs++] = {rAddr, sec.size, 3};
                    }
                }
            }
            cOff += lc.cmdsize;
        }

        for (int s = 0; s < nSecs; s++) {
            if (nRanges <= 0) break;
            uint64_t sAddr = secs[s].addr, sSize = secs[s].size;
            if (secs[s].kind == 1 || secs[s].kind == 2) {
                if (sSize == 0 || sSize > 8 * 1024 * 1024) continue;
                uint32_t *buf = (uint32_t *)malloc(sSize + 16);
                if (!buf) continue;
                if (ovf_readMem((uintptr_t)sAddr, buf, sSize)) {
                    total += ovf_simWindowRebind(buf, (size_t)(sSize / 4), sAddr, pairs, pairCount, ranges, nRanges);
                }
                free(buf);
            } else if (secs[s].kind == 3) {
                uint64_t pos = 0;
                while (pos < sSize) {
                    size_t want = (size_t)((sSize - pos > 128 * 1024) ? (128 * 1024 + 64) : (sSize - pos));
                    size_t alignedWant = want & ~3ULL;
                    if (alignedWant < 16) break;
                    if (!ovf_readMem((uintptr_t)(sAddr + pos), chunk, alignedWant)) break;
                    total += ovf_simWindowRebind(chunk, alignedWant / 4, sAddr + pos, pairs, pairCount, ranges, nRanges);
                    pos += (128 * 1024);
                }
            }
        }
        free(cmdsBuf);
    }
    free(chunk);
    return total;
}

static void *ovf_findEa15ViewReaderSymbol(void) {
    void *sym = dlsym(RTLD_DEFAULT, "encoreViewReader");
    if (sym) return sym;
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *name = _dyld_get_image_name(i);
        if (name && strstr(name, "EncoreApps16")) {
            void *h = dlopen(name, RTLD_NOW | RTLD_NOLOAD);
            if (h) {
                void *s = dlsym(h, "encoreViewReader");
                if (s) return s;
            }
        }
    }
    return NULL;
}

// Runs on main thread: triggers EA15's pthread_once(loadGraph) via official encoreViewReader().
static void ovf_bootstrapGraphOnMain(void) {
    if (![NSThread isMainThread]) return;
    @try {
        void (*vrFn)(void) = (void (*)(void))ovf_findEa15ViewReaderSymbol();
        if (vrFn) vrFn();
    } @catch (...) {}
}

static void ovf_runCombinedSweepOnBg(void) {
    @autoreleasepool {
        // No ElleKit (TrollStore non-jailbroken): always use pure data-page routing below.
        // 1) Official SymbolTransforms target
        if (!g_ovfSvgTarget) {
            void *h = dlopen("/System/Library/PrivateFrameworks/CoreSVG.framework/CoreSVG", RTLD_LAZY | RTLD_LOCAL);
            void *fn = h ? dlsym(h, "CGSVGDocumentCreateFromData") : NULL;
            if (!fn) fn = dlsym(RTLD_DEFAULT, "CGSVGDocumentCreateFromData");
            if (fn) {
                g_ovfSvgTarget = (uint64_t)(uintptr_t)fn;
                __atomic_store_n((uintptr_t *)&g_ovfOrigSVGCreate, g_ovfSvgTarget, __ATOMIC_RELEASE);
            }
        }

        // 2) Official Graph target: locate EA15's own outputValueOnce & &outputValue slot, init slot once.
        if (!g_ovfAgOut) {
            void *agOutP = dlsym(RTLD_DEFAULT, "AGGraphGetOutputValue");
            if (!agOutP) {
                void *agH = dlopen("/System/Library/PrivateFrameworks/AttributeGraph.framework/AttributeGraph", RTLD_LAZY | RTLD_LOCAL);
                if (agH) agOutP = dlsym(agH, "AGGraphGetOutputValue");
            }
            if (agOutP) g_ovfAgOut = (uint64_t)(uintptr_t)agOutP;
        }
        if (g_ovfAgOut && (!g_ovfOnceAddr || !g_ovfSlotAddr)) {
            void *vrSym = ovf_findEa15ViewReaderSymbol();
            uint64_t onceVa = 0, slotVa = 0;
            if (vrSym && ovf_locateEa15Graph(vrSym, &onceVa, &slotVa)) {
                if (onceVa && slotVa) { g_ovfSlotAddr = slotVa; g_ovfOnceAddr = onceVa; }
                uint64_t cur = 0;
                if (ovf_readMem((uintptr_t)slotVa, &cur, 8)) {
                    if (cur == 0 || cur == g_ovfAgOut) {
                        if (cur != g_ovfAgOut) {
                            uintptr_t ps = (uintptr_t)getpagesize();
                            uintptr_t pageBase = (uintptr_t)slotVa & ~(ps - 1);
                            uint32_t offSlot = (uint32_t)((uintptr_t)slotVa - pageBase);
                            ovf_writeSlots(pageBase, (uint64_t)ps, &offSlot, &g_ovfAgOut, 1);
                        }
                    }
                }
            }
        }

        // 3) Single-pass data pointer-table rebind for both targets (never scans __data, skips self).
        OvfSlotPair pairs[2];
        size_t pairCount = 0;
        if (g_ovfSvgTarget) {
            pairs[pairCount].origAddr = g_ovfSvgTarget;
            pairs[pairCount].replAddr = (uint64_t)(uintptr_t)&ovf_SymbolDocument;
            pairs[pairCount].count = 0;
            pairCount++;
        }
        if (g_ovfOnceAddr && g_ovfSlotAddr && g_ovfAgOut) {
            pairs[pairCount].origAddr = g_ovfAgOut;
            pairs[pairCount].replAddr = g_ovfOnceAddr;
            pairs[pairCount].count = 0;
            pairCount++;
        }
        if (pairCount > 0) {
            ovf_rebindPairs(pairs, pairCount);
            static int s_ovfInlineSweepsLeft = 4; // serial g_ovfQueue only; bounded __text scan budget
            BOOL doInline = (s_ovfInlineSweepsLeft > 0);
            if (doInline) s_ovfInlineSweepsLeft--;
            ovf_rebindViaInstructions(pairs, pairCount, doInline);
        }
    }
}

static void ovf_scheduleSweep(NSTimeInterval delaySec) {
    dispatch_time_t when = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(delaySec * NSEC_PER_SEC));
    dispatch_after(when, g_ovfQueue, ^{
        ovf_runCombinedSweepOnBg();
    });
}

__attribute__((constructor)) static void ovf_visual_entry(void) {
    @autoreleasepool {
        // Queue only — never create directories or write files.
        g_ovfQueue = dispatch_queue_create("local.encore.baseenv.visualfix", dispatch_queue_attr_make_with_qos_class(DISPATCH_QUEUE_SERIAL, QOS_CLASS_UTILITY, 0));

        // ObjC nav hooks on main thread (small, one-time, async-deferred layout checks).
        dispatch_async(dispatch_get_main_queue(), ^{
            ovf_installNavHooksOnce();
        });

        // Trigger EA15's official loadGraph() on main thread (pthread_once-guarded inside EA15).
        if ([NSThread isMainThread]) {
            ovf_bootstrapGraphOnMain();
        } else {
            dispatch_async(dispatch_get_main_queue(), ^{ ovf_bootstrapGraphOnMain(); });
        }

        // Serialized UTILITY-QOS background sweeps: early + staggered so AGGraphGetOutputValue routing lands
        // before DynamicBody evaluation and again for late-loaded images. Data pages only, never code pages.
        ovf_scheduleSweep(0.05);
        ovf_scheduleSweep(0.5);
        ovf_scheduleSweep(2.0);
        ovf_scheduleSweep(6.0);
        ovf_scheduleSweep(15.0);
        NSTimeInterval bootDelays[4] = {0.4, 1.5, 3.0, 8.0};
        for (int bi = 0; bi < 4; bi++) {
            NSTimeInterval bd = bootDelays[bi];
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(bd * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                ovf_bootstrapGraphOnMain();
            });
        }
        [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidBecomeActiveNotification object:nil queue:[NSOperationQueue mainQueue] usingBlock:^(__unused NSNotification *note) {
            static uint64_t s_lastFgBootMs = 0;
            uint64_t nowMs = (uint64_t)([[NSDate date] timeIntervalSince1970] * 1000.0);
            if (nowMs - s_lastFgBootMs > 8000ULL) {
                s_lastFgBootMs = nowMs;
                ovf_bootstrapGraphOnMain();
                ovf_scheduleSweep(0.4);
            }
        }];

        // Light ObjC layout checks after SwiftUI layout passes (read-only checks + async hide/fit).
        NSTimeInterval navDelays[8] = {0.5, 1.0, 1.8, 3.0, 5.0, 8.0, 12.0, 18.0};
        for (int i = 0; i < 8; i++) {
            NSTimeInterval delaySec = navDelays[i];
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(delaySec * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                ovf_runNavSweep();
            });
        }
        // Re-check on foreground and periodically while active; default runloop mode pauses during touch scrolling.
        static id g_ovfActiveObserver = nil;
        g_ovfActiveObserver = [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidBecomeActiveNotification
                                                                                 object:nil
                                                                                  queue:[NSOperationQueue mainQueue]
                                                                             usingBlock:^(NSNotification *note) {
            (void)note;
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.35 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                ovf_runNavSweep();
            });
        }];
        dispatch_async(dispatch_get_main_queue(), ^{
            NSTimer *t = [NSTimer timerWithTimeInterval:2.5 repeats:YES block:^(NSTimer *timer) {
                (void)timer;
                ovf_runNavSweep();
            }];
            [[NSRunLoop mainRunLoop] addTimer:t forMode:NSDefaultRunLoopMode];
        });
    }
}

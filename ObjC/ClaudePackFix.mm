// ClaudePackFix.mm — constructor-time pack conformance straightening (claude-test branch)
//
// Problem (Claude on TrollStore / iOS 16.6, Encore-Lite 0.6.12 components):
//   The compat library straightens pack conformances lazily, the first time a
//   variadic type is instantiated — by then the app is multithreaded.
//   straightenConformance rewrites read-only descriptor pages via
//   vm_protect(VM_PROT_READ|WRITE|COPY); the page loses execute permission
//   while open, and another thread scanning the conformance section
//   (swift_conformsToProtocol2 -> conformsToProtocol) faults with
//   EXC_BAD_ACCESS / SIGBUS / KERN_PROTECTION_FAILURE.
//
// Fix (route 1 of PLAN.md, adapted to this repo):
//   The compat library ships as a bundled official deb, its source is not in
//   this repo, so the early straightening lives in libEncoreBaseEnv.dylib
//   (injected into every converted app). In its constructor — dyld is still
//   running initializers, app threads have not started — it straightens
//   every pack conformance in every app-bundle image. The compat library's
//   lazy pass later sees flags with the pack count already cleared and
//   skips, so no page is ever rewritten while other threads run.
//
//   Shapes: straightening destroys the in-descriptor pack shape descriptors,
//   which hookedGetWitnessTable needs to copy witness-table packs. Since we
//   straighten instead of the compat library, its shape table stays empty.
//   So we keep the shapes ourselves and rebind GOT slots that point at the
//   compat library's $encoreWitnessTable to our wrapper, which does the
//   same pack copying and then calls the original. Rebinding runs in the
//   constructor and again on late passes (lazy slots only hold the target
//   after first use; the compat library may also load after us).
//
//   Algorithm ported from upstream Encore-Lite
//   scripts/modern/swiftrt/proto/packs.cpp (straightenConformance /
//   writeImage / holdsCode / OtherThreads), GPL-3.0.
//
// Residual risks (unchanged by this file): other runtime writeImage call
// sites in the compat library (enableTrailingFlags, takeMethodTables) still
// rewrite pages lazily; images dlopen'ed after launch still go through the
// compat library's lazy straightening. See INTEGRATE.md.
//
// Kill switch: CLAUDE_PACK_FIX_DISABLE=1 in the environment.
// Log: Documents/claude_pack_fix.log + NSLog prefix [ClaudePackFix].

#import <Foundation/Foundation.h>
#include <mach-o/dyld.h>
#include <mach-o/getsect.h>
#include <mach-o/loader.h>
#include <mach/mach.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <cstdarg>
#include <atomic>
#include <dispatch/dispatch.h>

#pragma mark - Logging

static void cpf_log(NSString *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSLog(@"[ClaudePackFix] %@", msg);
    @try {
        NSArray<NSString *> *dirs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
        if (!dirs.count) return;
        NSString *path = [dirs[0] stringByAppendingPathComponent:@"claude_pack_fix.log"];
        NSString *line = [NSString stringWithFormat:@"[%@] %@\n",
                          [NSDateFormatter localizedStringFromDate:[NSDate date]
                                                         dateStyle:NSDateFormatterShortStyle
                                                         timeStyle:NSDateFormatterMediumStyle], msg];
        NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:path];
        if (!fh) {
            [line writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
        } else {
            [fh seekToEndOfFile];
            [fh writeData:[line dataUsingEncoding:NSUTF8StringEncoding]];
            [fh closeFile];
        }
    } @catch (...) {}
}

#pragma mark - Page writing (ported from packs.cpp writeImage)

static pthread_mutex_t cpf_pageLock = PTHREAD_MUTEX_INITIALIZER;

// The other threads of the process, paused. Kernel calls only between
// pause and resume.
struct CpfOtherThreads {
    thread_act_array_t threads = nullptr;
    mach_msg_type_number_t count = 0;
    thread_t self = mach_thread_self();
    void pause() {
        if (task_threads(mach_task_self(), &threads, &count) != KERN_SUCCESS) { threads = nullptr; count = 0; }
        for (mach_msg_type_number_t i = 0; i < count; i++)
            if (threads[i] != self && thread_suspend(threads[i]) != KERN_SUCCESS) threads[i] = self;
    }
    void resume() {
        for (mach_msg_type_number_t i = 0; i < count; i++) if (threads[i] != self) thread_resume(threads[i]);
        for (mach_msg_type_number_t i = 0; i < count; i++) mach_port_deallocate(mach_task_self(), threads[i]);
        if (threads) vm_deallocate(mach_task_self(), (vm_address_t)threads, count * sizeof *threads);
        mach_port_deallocate(mach_task_self(), self);
        threads = nullptr; count = 0;
    }
};

// Whether there are instructions on this page of an image. Unknown counts as yes.
static bool cpf_holdsCode(vm_address_t page) {
    Dl_info image;
    if (!dladdr((const void *)page, &image) || !image.dli_fbase) return true;
    auto *header = (const mach_header_64 *)image.dli_fbase;
    auto *command = (const load_command *)(header + 1);
    intptr_t slide = 0;
    for (int pass = 0; pass < 2; pass++) {
        auto *at = command;
        for (uint32_t i = 0; i < header->ncmds; i++, at = (const load_command *)((const char *)at + at->cmdsize)) {
            if (at->cmd != LC_SEGMENT_64) continue;
            auto *segment = (const segment_command_64 *)at;
            if (!pass) { if (!strcmp(segment->segname, SEG_TEXT)) slide = (intptr_t)header - (intptr_t)segment->vmaddr; continue; }
            auto *section = (const section_64 *)(segment + 1);
            for (uint32_t k = 0; k < segment->nsects; k++) {
                vm_address_t start = (vm_address_t)section[k].addr + slide;
                if (section[k].flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS) &&
                    start < page + vm_page_size && start + section[k].size > page) return true;
            }
        }
    }
    return false;
}

// Write over read-only image memory. Call with cpf_pageLock held.
// No jailbreak here: a changed page that holds no code must not stay
// executable (iOS ends the app when it is used), so it is restored read-only,
// exactly like upstream's no-hook path.
static bool cpf_writeImage(const void *where, const void *bytes, size_t length) {
    while (length) {
        vm_address_t at = (vm_address_t)where, page = at & ~(vm_address_t)(vm_page_size - 1), region = page;
        size_t part = page + vm_page_size - at < length ? page + vm_page_size - at : length;
        vm_size_t regionSize = 0;
        vm_region_basic_info_data_64_t info;
        mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t object = MACH_PORT_NULL;
        if (vm_region_64(mach_task_self(), &region, &regionSize, VM_REGION_BASIC_INFO_64,
                         (vm_region_info_t)&info, &count, &object) != KERN_SUCCESS)
            return false;
        if (object != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), object);
        vm_prot_t restore = info.protection;
        if ((restore & VM_PROT_EXECUTE) && !cpf_holdsCode(page)) restore = VM_PROT_READ;
        kern_return_t opened = KERN_FAILURE, closed = KERN_SUCCESS;
        for (int attempt = 0; attempt < 64 && opened != KERN_SUCCESS; attempt++) {
            if (attempt) usleep(1000);
            CpfOtherThreads others;
            if (info.protection & VM_PROT_EXECUTE) others.pause();
            opened = vm_protect(mach_task_self(), page, vm_page_size, false,
                                VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
            if (opened == KERN_SUCCESS) {
                for (size_t i = 0; i < part; i++) ((volatile char *)at)[i] = ((const char *)bytes)[i];
                closed = vm_protect(mach_task_self(), page, vm_page_size, false, restore);
                if (closed != KERN_SUCCESS)
                    closed = vm_protect(mach_task_self(), page, vm_page_size, false, VM_PROT_READ);
            }
            others.resume();
        }
        if (opened != KERN_SUCCESS || closed != KERN_SUCCESS) return false;
        where = (const char *)where + part;
        bytes = (const char *)bytes + part;
        length -= part;
    }
    return true;
}

#pragma mark - Pack conformance straightening (ported from packs.cpp)

// GenericPackShapeDescriptor: kind u16 (0 metadata, 1 witness table),
// index u16, shapeClass u16, 2 unused bytes. 8 bytes total.
struct CpfShape {
    uint16_t kind;
    uint16_t index;
    uint16_t shapeClass;
    uint16_t reserved;
};
static_assert(sizeof(CpfShape) == 8, "shape descriptor is 2 int32");

struct CpfPackConformance {
    CpfPackConformance *next;
    const int32_t *descriptor;
    size_t count;
    CpfShape shapes[1];
};
static CpfPackConformance *cpf_packConformances[64];
static CpfPackConformance *&cpf_packBucket(const void *descriptor) {
    return cpf_packConformances[((uintptr_t)descriptor >> 4) % 64];
}

static long cpf_straightened = 0;
static long cpf_skipped = 0;

// Returns true if this descriptor was straightened (or needed nothing).
// Call with cpf_pageLock held.
static bool cpf_straightenConformance(const int32_t *descriptor) {
    uint32_t flags = (uint32_t)descriptor[3], packs = flags >> 24;
    if (!packs) return true;
    const int32_t *to = descriptor + 4 + (flags >> 6 & 1) + 3 * (flags >> 8 & 0xff), *from = to + 2 * packs;
    size_t witnesses = flags >> 16 & 1 ? 1 + 2 * (size_t)from[0] : 0, pattern = flags >> 17 & 1 ? 3 : 0;
    size_t actor = flags >> 19 & 1 ? 2 : 0, count = witnesses + pattern + actor;
    if (count > 4096) { cpf_skipped++; return false; }
    auto *kept = (CpfPackConformance *)calloc(1, sizeof(CpfPackConformance) + packs * sizeof(CpfShape));
    if (!kept) { cpf_skipped++; return false; }
    kept->descriptor = descriptor;
    kept->count = packs;
    memcpy(kept->shapes, to, packs * sizeof(CpfShape));
    int32_t *moved = (int32_t *)malloc((count + 1) * sizeof(int32_t));
    if (!moved) { free(kept); cpf_skipped++; return false; }
    int32_t shift = (int32_t)(2 * packs * sizeof(int32_t));
    for (size_t i = 0; i < count; i++) {
        bool number = (witnesses && i == 0) || (pattern && i == witnesses);
        moved[i] = number || !from[i] ? from[i] : from[i] + shift;
    }
    bool ok = true;
    if (count) ok = cpf_writeImage(to, moved, count * sizeof(int32_t));
    free(moved);
    if (ok) {
        uint32_t cleared = flags & 0x00ffffff;
        ok = cpf_writeImage(descriptor + 3, &cleared, sizeof cleared);
    }
    if (!ok) { free(kept); cpf_skipped++; return false; }
    kept->next = cpf_packBucket(descriptor);
    __atomic_store_n(&cpf_packBucket(descriptor), kept, __ATOMIC_RELEASE);
    cpf_straightened++;
    return true;
}

#pragma mark - Witness table pack copying (wrapper for $encoreWitnessTable)

// Uniqued witness-table packs, same semantics as swift_allocateWitnessTablePack.
struct CpfPackNode {
    CpfPackNode *next;
    size_t hash;
    size_t count;          // read at elements[-1]
    const void *elements[];
};
static CpfPackNode *cpf_packTable[1024];
static pthread_mutex_t cpf_packLock = PTHREAD_MUTEX_INITIALIZER;

static const void *cpf_uniqueWitnessPack(const void *const *ptr, size_t count) {
    if ((uintptr_t)ptr & 1) return ptr;   // already uniqued
    size_t h = 0x9e3779b97f4a7c15ULL ^ (count * 0x9e3779b97f4a7c15ULL);
    for (size_t i = 0; i < count; i++) h = (h ^ (size_t)ptr[i]) * 0x100000001b3ULL;
    pthread_mutex_lock(&cpf_packLock);
    CpfPackNode **bucket = &cpf_packTable[h % 1024];
    for (CpfPackNode *n = *bucket; n; n = n->next)
        if (n->hash == h && n->count == count && !memcmp(n->elements, ptr, count * sizeof(void *))) {
            pthread_mutex_unlock(&cpf_packLock);
            return (const void *)((uintptr_t)n->elements | 1);
        }
    auto *n = (CpfPackNode *)calloc(1, sizeof(CpfPackNode) + count * sizeof(void *));
    if (!n) { pthread_mutex_unlock(&cpf_packLock); return ptr; }
    n->hash = h;
    n->count = count;
    memcpy(n->elements, ptr, count * sizeof(void *));
    n->next = *bucket;
    *bucket = n;
    pthread_mutex_unlock(&cpf_packLock);
    return (const void *)((uintptr_t)n->elements | 1);
}

typedef const void *(*CpfGetWitnessTableFn)(const void *conformance, const void *type,
                                            const void *const *arguments);
static CpfGetWitnessTableFn cpf_originalWitnessTable = nullptr;
static std::atomic<long> cpf_wrapperCopied{0};
static std::atomic<long> cpf_wrapperFallback{0};

// Generic arguments of a metadata, or nullptr if the layout is not one we
// can compute safely (caller then falls back to uncopied arguments).
static const void *const *cpf_genericArgs(const void *type) {
    const uintptr_t *words = (const uintptr_t *)type;
    uintptr_t kind = words[0] & 0x7ff;
    if (kind == 0x200 || kind == 0x201 || kind == 0x202) {
        // Struct / enum / optional value metadata: kind, description, then
        // generic arguments.
        return (const void *const *)(words + 2);
    }
    if (kind == 0) {
        // Class metadata: description at word 11. Descriptor layout:
        // metadataPositiveSizeInWords at +28, numImmediateMembers at +32.
        // Generic arguments are the first immediate members.
        const uint32_t *desc = (const uint32_t *)words[11];
        if (!desc) return nullptr;
        uint32_t positive = desc[7], immediate = desc[8];
        if (!positive || immediate > positive || positive > 4096) return nullptr;
        return (const void *const *)(words + (positive - immediate));
    }
    return nullptr;
}

static const void *cpf_witnessTableWrapper(const void *conformance, const void *type,
                                           const void *const *arguments) {
    CpfGetWitnessTableFn original = cpf_originalWitnessTable;
    if (!original) return nullptr;
    if (arguments && conformance) {
        uint32_t flags = ((const uint32_t *)conformance)[3];
        size_t count = (flags >> 8) & 0xff;   // conditional requirements
        const CpfPackConformance *kept =
            __atomic_load_n(&cpf_packBucket(conformance), __ATOMIC_ACQUIRE);
        while (kept && kept->descriptor != (const int32_t *)conformance) kept = kept->next;
        if (kept && count && count <= 256) {
            const void *const *generic = type ? cpf_genericArgs(type) : nullptr;
            if (generic) {
                const void *copy[256];
                memcpy(copy, arguments, count * sizeof(void *));
                bool didCopy = false;
                for (size_t i = 0; i < kept->count; i++) {
                    const CpfShape &shape = kept->shapes[i];
                    if (shape.kind != 1 || shape.index >= count) continue;   // witness-table packs only
                    copy[shape.index] = cpf_uniqueWitnessPack(
                        (const void *const *)copy[shape.index], (size_t)generic[shape.shapeClass]);
                    didCopy = true;
                }
                if (didCopy) {
                    cpf_wrapperCopied++;
                    return original(conformance, type, copy);
                }
            } else {
                cpf_wrapperFallback++;
            }
        }
    }
    return original(conformance, type, arguments);
}

#pragma mark - GOT rebinding of $encoreWitnessTable slots

__attribute__((noinline)) static uint64_t cpf_autia(uint64_t v, uint64_t m) {
    uint64_t out;
    __asm__ volatile("mov x0, %1\n\tmov x1, %2\n\t.word 0xdac11020\n\tmov %0, x0\n\t"
                     : "=&r"(out) : "r"(v), "r"(m) : "x0", "x1", "memory");
    return out;
}
__attribute__((noinline)) static uint64_t cpf_pacia(uint64_t v, uint64_t m) {
    uint64_t out;
    __asm__ volatile("mov x0, %1\n\tmov x1, %2\n\t.word 0xdac10020\n\tmov %0, x0\n\t"
                     : "=&r"(out) : "r"(v), "r"(m) : "x0", "x1", "memory");
    return out;
}
__attribute__((noinline)) static uint64_t cpf_autib(uint64_t v, uint64_t m) {
    uint64_t out;
    __asm__ volatile("mov x0, %1\n\tmov x1, %2\n\t.word 0xdac11420\n\tmov %0, x0\n\t"
                     : "=&r"(out) : "r"(v), "r"(m) : "x0", "x1", "memory");
    return out;
}
__attribute__((noinline)) static uint64_t cpf_pacib(uint64_t v, uint64_t m) {
    uint64_t out;
    __asm__ volatile("mov x0, %1\n\tmov x1, %2\n\t.word 0xdac10420\n\tmov %0, x0\n\t"
                     : "=&r"(out) : "r"(v), "r"(m) : "x0", "x1", "memory");
    return out;
}

static bool cpf_readMem(uintptr_t addr, void *dst, size_t len) {
    vm_size_t outSize = 0;
    return vm_read_overwrite(mach_task_self(), (vm_address_t)addr, (vm_size_t)len,
                             (vm_offset_t)dst, &outSize) == KERN_SUCCESS && outSize == len;
}

// Write data-page slots only; never touch an executable page.
static bool cpf_writeSlots(uintptr_t pageBase, uint64_t pageSize,
                           const uint32_t *offs, const uint64_t *vals, size_t n) {
    if (!n) return false;
    vm_address_t addr = (vm_address_t)pageBase;
    vm_size_t size = 0;
    vm_region_basic_info_data_64_t info;
    mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t obj = MACH_PORT_NULL;
    if (vm_region_64(mach_task_self(), &addr, &size, VM_REGION_BASIC_INFO_64,
                     (vm_region_info_t)&info, &cnt, &obj) != KERN_SUCCESS) return false;
    if (obj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), obj);
    if (pageBase < addr || pageBase >= addr + size) return false;
    vm_prot_t oldProt = info.protection;
    if ((oldProt & VM_PROT_EXECUTE) || !(oldProt & VM_PROT_READ)) return false;
    bool wasWritable = (oldProt & VM_PROT_WRITE) != 0;
    if (!wasWritable) {
        kern_return_t kr = vm_protect(mach_task_self(), (vm_address_t)pageBase, (vm_size_t)pageSize,
                                      false, oldProt | VM_PROT_WRITE);
        if (kr != KERN_SUCCESS) {
            kr = vm_protect(mach_task_self(), (vm_address_t)pageBase, (vm_size_t)pageSize, false,
                            (oldProt & ~VM_PROT_COPY) | VM_PROT_WRITE | VM_PROT_COPY);
            if (kr != KERN_SUCCESS) return false;
        }
    }
    for (size_t i = 0; i < n; i++)
        __atomic_store_n((volatile uint64_t *)(pageBase + offs[i]), vals[i], __ATOMIC_RELEASE);
    if (!wasWritable)
        vm_protect(mach_task_self(), (vm_address_t)pageBase, (vm_size_t)pageSize, false,
                   oldProt & ~VM_PROT_COPY);
    return true;
}

static NSString *cpf_appBundlePath(void) {
    static NSString *path = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSString *exe = [[NSBundle mainBundle] executablePath];
        path = [[exe stringByDeletingLastPathComponent] copy];
    });
    return path;
}

static bool cpf_isAppImage(const char *name) {
    if (!name) return false;
    NSString *bundle = cpf_appBundlePath();
    if (!bundle) return false;
    return strncmp(name, bundle.UTF8String, strlen(bundle.UTF8String)) == 0;
}

// Rebind slots holding the compat library's $encoreWitnessTable to our
// wrapper, in app-bundle images only (never ourselves, never system cache).
static int cpf_rebindWitnessSlots(void) {
    if (!cpf_originalWitnessTable) {
        void *sym = dlsym(RTLD_DEFAULT, "$encoreWitnessTable");
        if (!sym) return -1;   // compat library not loaded yet; late pass retries
        cpf_originalWitnessTable = (CpfGetWitnessTableFn)sym;
    }
    uint64_t orig = (uint64_t)cpf_originalWitnessTable;
    uint64_t repl = (uint64_t)&cpf_witnessTableWrapper;
    const uint64_t pageSize = (uint64_t)getpagesize();
    if (!pageSize || (pageSize & (pageSize - 1))) return 0;
    uint8_t *buf = (uint8_t *)malloc((size_t)pageSize);
    uint32_t *offs = (uint32_t *)malloc((size_t)(pageSize / 2));
    uint64_t *vals = (uint64_t *)malloc((size_t)pageSize);
    if (!buf || !offs || !vals) { free(buf); free(offs); free(vals); return 0; }

    int total = 0;
    uint32_t imageCount = _dyld_image_count();
    for (uint32_t img = 0; img < imageCount; img++) {
        const char *name = _dyld_get_image_name(img);
        if (!cpf_isAppImage(name)) continue;
        if (strstr(name, "libEncoreBaseEnv")) continue;
        const struct mach_header_64 *mh = (const struct mach_header_64 *)_dyld_get_image_header(img);
        if (!mh || mh->magic != MH_MAGIC_64) continue;
        intptr_t slide = _dyld_get_image_vmaddr_slide(img);
        size_t off = sizeof(struct mach_header_64);
        size_t maxOff = off + mh->sizeofcmds;
        for (uint32_t c = 0; c < mh->ncmds && off + sizeof(struct load_command) <= maxOff; c++) {
            struct load_command lc;
            if (!cpf_readMem((uintptr_t)mh + off, &lc, sizeof(lc)) || lc.cmdsize < 8) break;
            if (off + lc.cmdsize > maxOff) break;
            if (lc.cmd == LC_SEGMENT_64 && lc.cmdsize >= sizeof(struct segment_command_64)) {
                struct segment_command_64 seg;
                if (cpf_readMem((uintptr_t)mh + off, &seg, sizeof(seg))) {
                    bool isData = !strcmp(seg.segname, "__DATA") || !strcmp(seg.segname, "__DATA_CONST") ||
                                  !strcmp(seg.segname, "__DATA_DIRTY");
                    if (isData && seg.nsects > 0 && seg.nsects <= 256 &&
                        sizeof(struct segment_command_64) + (size_t)seg.nsects * sizeof(struct section_64) <= lc.cmdsize) {
                        for (uint32_t s = 0; s < seg.nsects; s++) {
                            struct section_64 sec;
                            uintptr_t secHdr = (uintptr_t)mh + off + sizeof(struct segment_command_64) +
                                               (size_t)s * sizeof(struct section_64);
                            if (!cpf_readMem(secHdr, &sec, sizeof(sec))) break;
                            bool isAuth = !strcmp(sec.sectname, "__auth_got");
                            bool isGot = isAuth || !strcmp(sec.sectname, "__got") ||
                                         !strcmp(sec.sectname, "__la_symbol_ptr") ||
                                         !strcmp(sec.sectname, "__nl_symbol_ptr");
                            if (!isGot) continue;
                            uintptr_t secStart = (uintptr_t)((int64_t)sec.addr + (int64_t)slide);
                            if (!secStart || sec.size < 8 || sec.size > (64ULL << 20)) continue;
                            uintptr_t firstPage = secStart & ~(uintptr_t)(pageSize - 1);
                            uintptr_t lastAddr = secStart + (uintptr_t)sec.size;
                            for (uintptr_t pageBase = firstPage; pageBase < lastAddr; pageBase += pageSize) {
                                if (!cpf_readMem(pageBase, buf, (size_t)pageSize)) continue;
                                uintptr_t lo = pageBase > secStart ? pageBase : secStart;
                                uintptr_t hi = pageBase + pageSize < lastAddr ? pageBase + pageSize : lastAddr;
                                lo = (lo + 7) & ~(uintptr_t)7;
                                hi = hi & ~(uintptr_t)7;
                                size_t mCount = 0;
                                for (uintptr_t p = lo; p + 8 <= hi && mCount < pageSize / 8; p += 8) {
                                    uint64_t val = ((uint64_t *)buf)[(p - pageBase) / 8];
                                    if (!val || val == repl) continue;
                                    uint64_t newVal = 0;
                                    bool matched = false;
                                    if (!isAuth) {
                                        if (val == orig) { newVal = repl; matched = true; }
                                    } else if ((val & 0x0000FFFFFFFFFFFFULL) == (orig & 0x0000FFFFFFFFFFFFULL)) {
                                        if (val == orig) { newVal = repl; matched = true; }
                                        uint64_t mods[3] = {0, (uint64_t)p & 0x0000FFFFFFFFFFFFULL, (uint64_t)p};
                                        for (int mi = 0; mi < 3 && !matched; mi++) {
                                            if (cpf_autia(val, mods[mi]) == orig) {
                                                newVal = cpf_pacia(repl, mods[mi]); matched = true;
                                            } else if (cpf_autib(val, mods[mi]) == orig) {
                                                newVal = cpf_pacib(repl, mods[mi]); matched = true;
                                            }
                                        }
                                    }
                                    if (matched && newVal != val) {
                                        offs[mCount] = (uint32_t)(p - pageBase);
                                        vals[mCount] = newVal;
                                        mCount++;
                                    }
                                }
                                if (mCount && cpf_writeSlots(pageBase, pageSize, offs, vals, mCount))
                                    total += (int)mCount;
                            }
                        }
                    }
                }
            }
            off += lc.cmdsize;
        }
    }
    free(buf); free(offs); free(vals);
    return total;
}

#pragma mark - Constructor

__attribute__((constructor(101)))
static void cpf_entry(void) {
    if (getenv("CLAUDE_PACK_FIX_DISABLE")) return;
    @autoreleasepool {
        NSDate *start = [NSDate date];
        long images = 0, records = 0;
        pthread_mutex_lock(&cpf_pageLock);
        uint32_t imageCount = _dyld_image_count();
        for (uint32_t img = 0; img < imageCount; img++) {
            const char *name = _dyld_get_image_name(img);
            if (!cpf_isAppImage(name)) continue;
            if (strstr(name, "libEncoreBaseEnv")) continue;
            const struct mach_header_64 *mh = (const struct mach_header_64 *)_dyld_get_image_header(img);
            if (!mh || mh->magic != MH_MAGIC_64) continue;
            unsigned long size = 0;
            const int32_t *proto = (const int32_t *)getsectiondata(mh, "__TEXT", "__swift5_proto", &size);
            if (!proto || !size) continue;
            images++;
            for (size_t r = 0; r < size / sizeof(int32_t); r++) {
                if (!proto[r]) continue;
                records++;
                cpf_straightenConformance((const int32_t *)((const char *)&proto[r] + proto[r]));
            }
        }
        pthread_mutex_unlock(&cpf_pageLock);
        int rebound = cpf_rebindWitnessSlots();
        cpf_log(@"constructor straighten: images=%ld records=%ld straightened=%ld skipped=%ld "
                @"witnessSlotsRebound=%d elapsed=%.0fms",
                images, records, cpf_straightened, cpf_skipped, rebound,
                -[start timeIntervalSinceNow] * 1000.0);
        // Late rebind passes only (never straighten after launch: threads are
        // running, which is the race this file exists to avoid). Lazy slots
        // hold the target only after first use, and the compat library may
        // load after us.
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            for (NSNumber *delay in @[@0.8, @2.2, @5.5]) {
                [NSThread sleepForTimeInterval:delay.doubleValue];
                int n = cpf_rebindWitnessSlots();
                if (n > 0)
                    cpf_log(@"late rebind +%ds: slots=%d copied=%ld fallback=%ld",
                            (int)delay.doubleValue, n,
                            cpf_wrapperCopied.load(), cpf_wrapperFallback.load());
            }
        });
    }
}

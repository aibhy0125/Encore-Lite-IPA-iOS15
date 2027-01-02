// PackSideTable.mm — runtime half of conversion-time pack conformance straightening.
//
// The converter (Native/Core/rewrite.cpp, encore_straighten_pack_conformances) straightens pack
// conformance descriptors in the file and stores their pack shape descriptors in a read-only
// __TEXT,__enc_pack section of each converted image. This file, linked into libEncoreBaseEnv.dylib
// (injected into every converted app), reads those side tables at launch, builds the
// descriptor -> shapes table the compat library would have built by rewriting pages at runtime,
// and rebinds GOT slots that point at the compat library's $encoreWitnessTable to a wrapper that
// copies witness-table packs (using the shapes) before calling the original.
//
// Why: the compat library's lazy straightening rewrites read-only descriptor pages via
// vm_protect while the app is multithreaded; another thread scanning conformances faults with
// KERN_PROTECTION_FAILURE (Claude on TrollStore). With descriptors already straightened in the
// file, its lazy pass sees a zero pack count and never touches a page. If this file somehow does
// not run, the app still has straightened descriptors — only witness-table pack copying is lost,
// which is strictly better than the constructor-time straightening experiment it replaces.
//
// Side-table format (written by the converter, version 1):
//   header: magic 'ENCP', version u16, header size u16 = 16, record count u32, total bytes u32
//   record: descriptor offset from the Mach-O header u32, pack count u16, reserved u16,
//           then pack count shape descriptors of 8 bytes each
// Unknown versions are ignored (the image then behaves as if it had no side table; its
// descriptors are still straightened, so no runtime page rewriting comes back).
//
// Kill switch: CLAUDE_PACK_FIX_DISABLE=1. Log: Documents/claude_pack_fix.log, first line is
// written before anything else so a missing log proves this constructor never ran.

#include <mach-o/dyld.h>
#include <mach-o/getsect.h>
#include <mach-o/loader.h>
#include <mach/mach.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <atomic>
#include <cstdarg>

#pragma mark - Logging (plain C: must work in an early constructor)

static pthread_mutex_t pst_logLock = PTHREAD_MUTEX_INITIALIZER;
static void pst_log(const char *fmt, ...) {
    char msg[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    fprintf(stderr, "[PackSideTable] %s\n", msg);
    const char *home = getenv("HOME");
    if (!home || !*home) return;
    char path[1024];
    snprintf(path, sizeof path, "%s/Documents/claude_pack_fix.log", home);
    pthread_mutex_lock(&pst_logLock);
    if (FILE *f = fopen(path, "a")) {
        fprintf(f, "[%ld] %s\n", (long)time(nullptr), msg);
        fclose(f);
    }
    pthread_mutex_unlock(&pst_logLock);
}

#pragma mark - Shapes table (from __enc_pack side tables)

struct PstShape {
    uint16_t kind;        // 0 metadata, 1 witness table
    uint16_t index;
    uint16_t shapeClass;
    uint16_t reserved;
};
static_assert(sizeof(PstShape) == 8, "shape descriptor is 2 int32");

struct PstEntry {
    PstEntry *next;
    const void *descriptor;
    size_t count;
    PstShape shapes[1];
};
static PstEntry *pst_table[256];
static pthread_mutex_t pst_tableLock = PTHREAD_MUTEX_INITIALIZER;
static std::atomic<long> pst_records{0};

static PstEntry *&pst_bucket(const void *descriptor) {
    return pst_table[((uintptr_t)descriptor >> 4) % 256];
}

// Parse one image's __enc_pack section. Returns records added.
static long pst_parseImage(const struct mach_header_64 *mh) {
    if (!mh || mh->magic != MH_MAGIC_64) return 0;
    unsigned long size = 0;
    const uint8_t *data = getsectiondata(mh, "__TEXT", "__enc_pack", &size);
    if (!data || size < 16) return 0;
    uint16_t version, headerSize;
    uint32_t count, total;
    memcpy(&version, data + 4, 2);
    memcpy(&headerSize, data + 6, 2);
    memcpy(&count, data + 8, 4);
    memcpy(&total, data + 12, 4);
    if (memcmp(data, "ENCP", 4) || version != 1 || headerSize != 16 ||
        total > size || total < 16 || count > 100000) {
        pst_log("side table ignored: bad header version=%u total=%u size=%lu", version, total, size);
        return 0;
    }
    long added = 0;
    uint64_t at = headerSize;
    for (uint32_t i = 0; i < count; i++) {
        if (at + 8 > total) break;
        uint32_t descOffset;
        uint16_t packs;
        memcpy(&descOffset, data + at, 4);
        memcpy(&packs, data + at + 4, 2);
        at += 8;
        if (!packs || packs > 64 || at + 8ULL * packs > total) break;
        const void *descriptor = (const char *)mh + descOffset;
        pthread_mutex_lock(&pst_tableLock);
        PstEntry *existing = pst_bucket(descriptor);
        while (existing && existing->descriptor != descriptor) existing = existing->next;
        if (!existing) {
            auto *entry = (PstEntry *)calloc(1, sizeof(PstEntry) + packs * sizeof(PstShape));
            if (entry) {
                entry->descriptor = descriptor;
                entry->count = packs;
                memcpy(entry->shapes, data + at, packs * sizeof(PstShape));
                entry->next = pst_bucket(descriptor);
                __atomic_store_n(&pst_bucket(descriptor), entry, __ATOMIC_RELEASE);
                added++;
            }
        }
        pthread_mutex_unlock(&pst_tableLock);
        at += 8ULL * packs;
    }
    pst_records += added;
    return added;
}

#pragma mark - Witness table pack copying (wrapper for $encoreWitnessTable)

struct PstPackNode {
    PstPackNode *next;
    size_t hash;
    size_t count;          // read at elements[-1]
    const void *elements[];
};
static PstPackNode *pst_packTable[1024];
static pthread_mutex_t pst_packLock = PTHREAD_MUTEX_INITIALIZER;

static const void *pst_uniqueWitnessPack(const void *const *ptr, size_t count) {
    if ((uintptr_t)ptr & 1) return ptr;   // already uniqued
    size_t h = 0x9e3779b97f4a7c15ULL ^ (count * 0x9e3779b97f4a7c15ULL);
    for (size_t i = 0; i < count; i++) h = (h ^ (size_t)ptr[i]) * 0x100000001b3ULL;
    pthread_mutex_lock(&pst_packLock);
    PstPackNode **bucket = &pst_packTable[h % 1024];
    for (PstPackNode *n = *bucket; n; n = n->next)
        if (n->hash == h && n->count == count && !memcmp(n->elements, ptr, count * sizeof(void *))) {
            pthread_mutex_unlock(&pst_packLock);
            return (const void *)((uintptr_t)n->elements | 1);
        }
    auto *n = (PstPackNode *)calloc(1, sizeof(PstPackNode) + count * sizeof(void *));
    if (!n) { pthread_mutex_unlock(&pst_packLock); return ptr; }
    n->hash = h;
    n->count = count;
    memcpy(n->elements, ptr, count * sizeof(void *));
    n->next = *bucket;
    *bucket = n;
    pthread_mutex_unlock(&pst_packLock);
    return (const void *)((uintptr_t)n->elements | 1);
}

typedef const void *(*PstGetWitnessTableFn)(const void *conformance, const void *type,
                                            const void *const *arguments);
static PstGetWitnessTableFn pst_originalWitnessTable = nullptr;
static std::atomic<long> pst_wrapperCopied{0};
static std::atomic<long> pst_wrapperFallback{0};

// Generic arguments of a metadata, or nullptr if the layout is not one we
// can compute safely (caller then falls back to uncopied arguments).
static const void *const *pst_genericArgs(const void *type) {
    const uintptr_t *words = (const uintptr_t *)type;
    uintptr_t kind = words[0] & 0x7ff;
    if (kind == 0x200 || kind == 0x201 || kind == 0x202)
        return (const void *const *)(words + 2);   // struct / enum / optional value metadata
    if (kind == 0) {
        // Class metadata: description at word 11; metadataPositiveSizeInWords
        // at descriptor +28, numImmediateMembers at +32.
        const uint32_t *desc = (const uint32_t *)words[11];
        if (!desc) return nullptr;
        uint32_t positive = desc[7], immediate = desc[8];
        if (!positive || immediate > positive || positive > 4096) return nullptr;
        return (const void *const *)(words + (positive - immediate));
    }
    return nullptr;
}

static const void *pst_witnessTableWrapper(const void *conformance, const void *type,
                                           const void *const *arguments) {
    PstGetWitnessTableFn original = pst_originalWitnessTable;
    if (!original) return nullptr;
    if (arguments && conformance) {
        uint32_t flags = ((const uint32_t *)conformance)[3];
        size_t count = (flags >> 8) & 0xff;   // conditional requirements
        const PstEntry *entry = __atomic_load_n(&pst_bucket(conformance), __ATOMIC_ACQUIRE);
        while (entry && entry->descriptor != conformance) entry = entry->next;
        if (entry && count && count <= 256) {
            const void *const *generic = type ? pst_genericArgs(type) : nullptr;
            if (generic) {
                const void *copy[256];
                memcpy(copy, arguments, count * sizeof(void *));
                bool didCopy = false;
                for (size_t i = 0; i < entry->count; i++) {
                    const PstShape &shape = entry->shapes[i];
                    if (shape.kind != 1 || shape.index >= count) continue;
                    copy[shape.index] = pst_uniqueWitnessPack(
                        (const void *const *)copy[shape.index], (size_t)generic[shape.shapeClass]);
                    didCopy = true;
                }
                if (didCopy) {
                    pst_wrapperCopied++;
                    return original(conformance, type, copy);
                }
            } else {
                pst_wrapperFallback++;
            }
        }
    }
    return original(conformance, type, arguments);
}

#pragma mark - GOT rebinding of $encoreWitnessTable slots

__attribute__((noinline)) static uint64_t pst_autia(uint64_t v, uint64_t m) {
    uint64_t out;
    __asm__ volatile("mov x0, %1\n\tmov x1, %2\n\t.word 0xdac11020\n\tmov %0, x0\n\t"
                     : "=&r"(out) : "r"(v), "r"(m) : "x0", "x1", "memory");
    return out;
}
__attribute__((noinline)) static uint64_t pst_pacia(uint64_t v, uint64_t m) {
    uint64_t out;
    __asm__ volatile("mov x0, %1\n\tmov x1, %2\n\t.word 0xdac10020\n\tmov %0, x0\n\t"
                     : "=&r"(out) : "r"(v), "r"(m) : "x0", "x1", "memory");
    return out;
}
__attribute__((noinline)) static uint64_t pst_autib(uint64_t v, uint64_t m) {
    uint64_t out;
    __asm__ volatile("mov x0, %1\n\tmov x1, %2\n\t.word 0xdac11420\n\tmov %0, x0\n\t"
                     : "=&r"(out) : "r"(v), "r"(m) : "x0", "x1", "memory");
    return out;
}
__attribute__((noinline)) static uint64_t pst_pacib(uint64_t v, uint64_t m) {
    uint64_t out;
    __asm__ volatile("mov x0, %1\n\tmov x1, %2\n\t.word 0xdac10420\n\tmov %0, x0\n\t"
                     : "=&r"(out) : "r"(v), "r"(m) : "x0", "x1", "memory");
    return out;
}

static bool pst_readMem(uintptr_t addr, void *dst, size_t len) {
    vm_size_t outSize = 0;
    return vm_read_overwrite(mach_task_self(), (vm_address_t)addr, (vm_size_t)len,
                             (vm_offset_t)dst, &outSize) == KERN_SUCCESS && outSize == len;
}

// Write data-page slots only; never touch an executable page.
static bool pst_writeSlots(uintptr_t pageBase, uint64_t pageSize,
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

static char pst_bundlePath[1024];
static bool pst_isAppImage(const char *name) {
    return name && pst_bundlePath[0] &&
           strncmp(name, pst_bundlePath, strlen(pst_bundlePath)) == 0 &&
           !strstr(name, "libEncoreBaseEnv");
}

// Rebind slots holding $encoreWitnessTable in one image. -1: compat library not loaded yet.
static int pst_rebindImage(uint32_t img) {
    if (!pst_originalWitnessTable) {
        void *sym = dlsym(RTLD_DEFAULT, "$encoreWitnessTable");
        if (!sym) return -1;
        pst_originalWitnessTable = (PstGetWitnessTableFn)sym;
    }
    const char *name = _dyld_get_image_name(img);
    if (!pst_isAppImage(name)) return 0;
    const struct mach_header_64 *mh = (const struct mach_header_64 *)_dyld_get_image_header(img);
    if (!mh || mh->magic != MH_MAGIC_64) return 0;
    const uint64_t orig = (uint64_t)pst_originalWitnessTable;
    const uint64_t repl = (uint64_t)&pst_witnessTableWrapper;
    const uint64_t pageSize = (uint64_t)getpagesize();
    if (!pageSize || (pageSize & (pageSize - 1))) return 0;
    uint8_t *buf = (uint8_t *)malloc((size_t)pageSize);
    uint32_t *offs = (uint32_t *)malloc((size_t)(pageSize / 2));
    uint64_t *vals = (uint64_t *)malloc((size_t)pageSize);
    if (!buf || !offs || !vals) { free(buf); free(offs); free(vals); return 0; }

    int total = 0;
    intptr_t slide = _dyld_get_image_vmaddr_slide(img);
    size_t off = sizeof(struct mach_header_64);
    size_t maxOff = off + mh->sizeofcmds;
    for (uint32_t c = 0; c < mh->ncmds && off + sizeof(struct load_command) <= maxOff; c++) {
        struct load_command lc;
        if (!pst_readMem((uintptr_t)mh + off, &lc, sizeof(lc)) || lc.cmdsize < 8) break;
        if (off + lc.cmdsize > maxOff) break;
        if (lc.cmd == LC_SEGMENT_64 && lc.cmdsize >= sizeof(struct segment_command_64)) {
            struct segment_command_64 seg;
            if (pst_readMem((uintptr_t)mh + off, &seg, sizeof(seg))) {
                bool isData = !strcmp(seg.segname, "__DATA") || !strcmp(seg.segname, "__DATA_CONST") ||
                              !strcmp(seg.segname, "__DATA_DIRTY");
                if (isData && seg.nsects > 0 && seg.nsects <= 256 &&
                    sizeof(struct segment_command_64) + (size_t)seg.nsects * sizeof(struct section_64) <= lc.cmdsize) {
                    for (uint32_t s = 0; s < seg.nsects; s++) {
                        struct section_64 sec;
                        uintptr_t secHdr = (uintptr_t)mh + off + sizeof(struct segment_command_64) +
                                           (size_t)s * sizeof(struct section_64);
                        if (!pst_readMem(secHdr, &sec, sizeof(sec))) break;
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
                            if (!pst_readMem(pageBase, buf, (size_t)pageSize)) continue;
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
                                        if (pst_autia(val, mods[mi]) == orig) {
                                            newVal = pst_pacia(repl, mods[mi]); matched = true;
                                        } else if (pst_autib(val, mods[mi]) == orig) {
                                            newVal = pst_pacib(repl, mods[mi]); matched = true;
                                        }
                                    }
                                }
                                if (matched && newVal != val) {
                                    offs[mCount] = (uint32_t)(p - pageBase);
                                    vals[mCount] = newVal;
                                    mCount++;
                                }
                            }
                            if (mCount && pst_writeSlots(pageBase, pageSize, offs, vals, mCount))
                                total += (int)mCount;
                        }
                    }
                }
            }
        }
        off += lc.cmdsize;
    }
    free(buf); free(offs); free(vals);
    return total;
}

static int pst_rebindAll(void) {
    int total = 0;
    uint32_t count = _dyld_image_count();
    for (uint32_t img = 0; img < count; img++) {
        int n = pst_rebindImage(img);
        if (n < 0) return -1;
        total += n;
    }
    return total;
}

#pragma mark - Constructor

static void pst_imageAdded(const struct mach_header *mh, intptr_t slide) {
    (void)slide;
    // dlopen'ed bundle image: pick up its side table, then (re)bind witness slots.
    // The compat library arriving also lands here, which is when rebinding starts working.
    long added = pst_parseImage((const struct mach_header_64 *)mh);
    int rebound = pst_rebindAll();
    if (added || rebound > 0)
        pst_log("image added: records+%ld (total %ld) witnessSlotsRebound=%d",
                added, pst_records.load(), rebound);
}

static void *pst_latePasses(void *) {
    // Lazy slots hold the target only after first use; sweep a few times after launch.
    const int delaysMs[] = {800, 2200, 5500};
    for (int delay : delaysMs) {
        usleep((useconds_t)delay * 1000);
        int n = pst_rebindAll();
        if (n > 0)
            pst_log("late rebind: slots=%d copied=%ld fallback=%ld",
                    n, pst_wrapperCopied.load(), pst_wrapperFallback.load());
    }
    return nullptr;
}

__attribute__((constructor(101)))
static void pst_entry(void) {
    pst_log("PackSideTable constructor entered");
    if (getenv("CLAUDE_PACK_FIX_DISABLE")) {
        pst_log("disabled by CLAUDE_PACK_FIX_DISABLE");
        return;
    }
    const char *exe = _dyld_get_image_name(0);
    if (exe) {
        strncpy(pst_bundlePath, exe, sizeof pst_bundlePath - 1);
        if (char *slash = strrchr(pst_bundlePath, '/')) *slash = '\0';
    }
    long images = 0, records = 0;
    uint32_t count = _dyld_image_count();
    for (uint32_t img = 0; img < count; img++) {
        if (!pst_isAppImage(_dyld_get_image_name(img))) continue;
        long added = pst_parseImage((const struct mach_header_64 *)_dyld_get_image_header(img));
        if (added) images++;
        records += added;
    }
    int rebound = pst_rebindAll();
    pst_log("side tables: images=%ld records=%ld witnessSlotsRebound=%d", images, records, rebound);
    _dyld_register_func_for_add_image(pst_imageAdded);
    pthread_t thread;
    if (pthread_create(&thread, nullptr, pst_latePasses, nullptr) == 0)
        pthread_detach(thread);
}

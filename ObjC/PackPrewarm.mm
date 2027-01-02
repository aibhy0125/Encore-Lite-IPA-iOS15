// PackPrewarm.mm — early trailing-flags prewarm for every image, system ones included.
//
// Audit (AUDIT.md): upstream packs.cpp has exactly three writeImage call sites —
// straightenConformance (x2, staticized at conversion time in out2) and changeFlags,
// reached from instantiate() via enableTrailingFlags (struct/enum) and takeMethodTables
// (class). The converter now sets hasTrailingFlags in the file for app images
// (encore_staticize_pack_type_flags), but pack/value types also live in system images
// (SwiftUI's TupleView and friends) that no converter can rewrite. Their pattern pages
// are still written lazily, multithreaded, on first instantiation — the remaining race
// behind Claude's intermittent writeImage crash after out2 (straightened=2 in the app
// image, yet instantiate -> writeImage still faulted).
//
// This file, linked into libEncoreBaseEnv, does that one flag write up front instead:
// constructor (priority 101, before the app's main) registers an add-image callback,
// which dyld runs immediately for every already-loaded image and later at dlopen time,
// before the new image's types are reachable. For each pack/value generic struct/enum
// it sets GenericMetadataPatternFlags.hasTrailingFlags (bit 1) — byte-identical to what
// the compat library's markCanonical would write lazily, so its changeFlags then sees
// the bit already set and never touches the page. Page handling mirrors writeImage:
// VM_PROT_COPY open, write, restore, downgrading execute to read when the page holds
// no code (a changed page must not stay executable without a jailbreak).
//
// Class method tables are deliberately NOT pre-cleared here: clearing
// HasVTable/HasOverrideTable before the compat library's takeMethodTables reads them
// would lose the tables and install no methods. They are counted and logged instead,
// so a device log says whether that site even exists in the crashing process; if it
// does, the next step is record-then-clear plus a wrapper that installs the methods.
//
// Kill switch: CLAUDE_PREWARM_DISABLE=1. Log: Documents/claude_prewarm.log, first line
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
#include <cstdarg>
#include <set>

static pthread_mutex_t pp_logLock = PTHREAD_MUTEX_INITIALIZER;
static void pp_log(const char *fmt, ...) {
    char msg[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    fprintf(stderr, "[PackPrewarm] %s\n", msg);
    const char *home = getenv("HOME");
    if (!home || !*home) return;
    char path[1024];
    snprintf(path, sizeof path, "%s/Documents/claude_prewarm.log", home);
    pthread_mutex_lock(&pp_logLock);
    if (FILE *f = fopen(path, "a")) {
        fprintf(f, "[%ld] %s\n", (long)time(nullptr), msg);
        fclose(f);
    }
    pthread_mutex_unlock(&pp_logLock);
}

// Whether any section with instruction attributes overlaps this page of the image.
static bool pp_holdsCode(const struct mach_header_64 *mh, vm_address_t page) {
    intptr_t slide = 0;
    const struct load_command *cmd = (const struct load_command *)(mh + 1);
    for (uint32_t i = 0; i < mh->ncmds; i++, cmd = (const struct load_command *)((const char *)cmd + cmd->cmdsize))
        if (cmd->cmd == LC_SEGMENT_64 && !strcmp(((const struct segment_command_64 *)cmd)->segname, SEG_TEXT))
            slide = (intptr_t)mh - (intptr_t)((const struct segment_command_64 *)cmd)->vmaddr;
    cmd = (const struct load_command *)(mh + 1);
    for (uint32_t i = 0; i < mh->ncmds; i++, cmd = (const struct load_command *)((const char *)cmd + cmd->cmdsize)) {
        if (cmd->cmd != LC_SEGMENT_64) continue;
        const struct segment_command_64 *seg = (const struct segment_command_64 *)cmd;
        const struct section_64 *sec = (const struct section_64 *)(seg + 1);
        for (uint32_t k = 0; k < seg->nsects; k++) {
            if (!(sec[k].flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS))) continue;
            vm_address_t start = (vm_address_t)((intptr_t)sec[k].addr + slide);
            if (start < page + vm_page_size && start + sec[k].size > page) return true;
        }
    }
    return false;
}

// One 4-byte write to read-only image memory, writeImage-style. Returns false on failure
// (page left as it was; the compat library's lazy path remains as fallback).
static bool pp_writeWord(const struct mach_header_64 *mh, uint32_t *where, uint32_t value) {
    vm_address_t page = (vm_address_t)where & ~(vm_address_t)(vm_page_size - 1);
    vm_address_t region = page;
    vm_size_t regionSize = 0;
    vm_region_basic_info_data_64_t info;
    mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t object = MACH_PORT_NULL;
    if (vm_region_64(mach_task_self(), &region, &regionSize, VM_REGION_BASIC_INFO_64,
                     (vm_region_info_t)&info, &count, &object) != KERN_SUCCESS)
        return false;
    vm_prot_t restore = info.protection;
    if ((restore & VM_PROT_EXECUTE) && !pp_holdsCode(mh, page)) restore = VM_PROT_READ;
    for (int attempt = 0; attempt < 64; attempt++) {
        if (attempt) usleep(1000);
        if (vm_protect(mach_task_self(), page, vm_page_size, false,
                       VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY) != KERN_SUCCESS)
            continue;
        *where = value;
        kern_return_t closed = vm_protect(mach_task_self(), page, vm_page_size, false, restore);
        if (closed != KERN_SUCCESS)
            closed = vm_protect(mach_task_self(), page, vm_page_size, false, VM_PROT_READ);
        return closed == KERN_SUCCESS;
    }
    return false;
}

static std::set<const void *> pp_seenPatterns;
static pthread_mutex_t pp_lock = PTHREAD_MUTEX_INITIALIZER;

static void pp_scanImage(const struct mach_header *header, intptr_t slide) {
    const struct mach_header_64 *mh = (const struct mach_header_64 *)header;
    if (!mh || mh->magic != MH_MAGIC_64) return;
    long packTypes = 0, set = 0, already = 0, classTables = 0, failed = 0;
    const char *sections[] = {"__swift5_types", "__swift5_types2"};
    for (const char *name : sections) {
        unsigned long size = 0;
        const int32_t *records = (const int32_t *)getsectiondata(mh, "__TEXT", name, &size);
        if (!records) continue;
        for (unsigned long r = 0; r < size / sizeof(int32_t); r++) {
            if (!records[r] || records[r] & 1) continue;    // odd: another image
            const uint8_t *desc = (const uint8_t *)&records[r] + (records[r] & ~3);
            uint32_t flags;
            memcpy(&flags, desc, 4);
            uint32_t kind = flags & 0x1f;
            if (!(flags & 0x80) || kind < 16 || kind > 18) continue;
            size_t before = kind == 16 ? 44 : 28;
            uint16_t numParams, numKeys, genFlags;
            memcpy(&numParams, desc + before + 8, 2);
            memcpy(&numKeys, desc + before + 12, 2);
            memcpy(&genFlags, desc + before + 14, 2);
            if (numParams > 255 || numKeys > 255 || !(genFlags & 0x5)) continue;
            packTypes++;
            if (kind == 16) {
                if (flags >> 30 & 0x3) classTables++;       // counted only, see header
                continue;
            }
            int32_t patternRef;
            memcpy(&patternRef, desc + before + 4, 4);
            if (!patternRef) continue;
            uint8_t *pattern = (uint8_t *)(desc + before + 4 + patternRef);
            pthread_mutex_lock(&pp_lock);
            bool seen = !pp_seenPatterns.insert(pattern).second;
            pthread_mutex_unlock(&pp_lock);
            if (seen) continue;
            uint32_t *patternFlags = (uint32_t *)(pattern + 8);
            if (*patternFlags & 0x2) { already++; continue; }
            if (pp_writeWord(mh, patternFlags, *patternFlags | 0x2)) set++;
            else failed++;
        }
    }
    if (packTypes) {
        Dl_info info;
        const char *image = dladdr(mh, &info) && info.dli_fname ? info.dli_fname : "?";
        const char *base = strrchr(image, '/');
        pp_log("%s packTypes=%ld trailingSet=%ld already=%ld classTables=%ld failed=%ld",
               base ? base + 1 : image, packTypes, set, already, classTables, failed);
    }
    (void)slide;
}

__attribute__((constructor(101))) static void pp_install(void) {
    pp_log("PackPrewarm constructor entered");
    if (getenv("CLAUDE_PREWARM_DISABLE")) {
        pp_log("disabled by CLAUDE_PREWARM_DISABLE");
        return;
    }
    _dyld_register_func_for_add_image(pp_scanImage);
    pp_log("PackPrewarm registered");
}

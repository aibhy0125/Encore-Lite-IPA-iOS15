#include "SignFix.h"
#include <CommonCrypto/CommonDigest.h>
#include <unistd.h>
#include <dlfcn.h>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include <map>
#include <algorithm>

namespace {

uint32_t r32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
uint64_t r64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }
void w32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
void w64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }
uint32_t be32(const uint8_t *p) { return __builtin_bswap32(r32(p)); }
void wbe32(uint8_t *p, uint32_t v) { uint32_t b = __builtin_bswap32(v); memcpy(p, &b, 4); }

bool sha256(const uint8_t *data, size_t len, uint8_t *out32) {
    CC_SHA256(data, (CC_LONG)len, out32);
    return true;
}

// Check whether entitlements XML contains `<key>key</key>` followed by `<true/>`.
static bool entHasBoolTrue(const std::vector<uint8_t> &xml, const char *key) {
    if (xml.empty()) return false;
    std::string s((const char *)xml.data(), xml.size());
    std::string needle = std::string("<key>") + key + "</key>";
    size_t p = s.find(needle);
    if (p == std::string::npos) return false;
    size_t after = p + needle.size();
    size_t next = after + 1;
    while (next < s.size() && (s[next] == ' ' || s[next] == '\t' || s[next] == '\n' || s[next] == '\r')) next++;
    return s.compare(next, 6, "<true/") == 0 || s.compare(next, 7, "<true /") == 0;
}

bool fixSingleMachO(std::vector<uint8_t> &d, const std::vector<uint8_t> *overrideEnt, std::vector<std::string> &weakened, bool &hadEntitlements) {
    hadEntitlements = false;
    if (d.size() < 32 || r32(d.data()) != 0xfeedfacf || r32(d.data() + 4) != 0x0100000c) return false;

    uint32_t filetype = r32(d.data() + 12);
    uint32_t ncmds = r32(d.data() + 16), sizeofcmds = r32(d.data() + 20);
    if (32ULL + sizeofcmds > d.size() || ncmds > 65535) return false;

    size_t sigCmdAt = 0;
    uint64_t oldSigDataoff = 0;
    uint64_t oldSigDatasize = 0;
    uint32_t linkeditCmdAt = 0;
    uint64_t linkeditFileoff = 0;

    size_t off = 32;
    for (uint32_t i = 0; i < ncmds; i++) {
        if (off + 8 > d.size()) return false;
        uint32_t cmd = r32(d.data() + off), csz = r32(d.data() + off + 4);
        if (csz < 8 || (off + csz) > d.size()) return false;
        if (cmd == 0x1D && csz >= 16) {
            sigCmdAt = off;
            oldSigDataoff = r32(d.data() + off + 8);
            oldSigDatasize = r32(d.data() + off + 12);
        } else if (cmd == 0x19 && csz >= 72) {
            std::string seg((const char *)d.data() + off + 8, strnlen((const char *)d.data() + off + 8, 16));
            if (seg == "__LINKEDIT") {
                linkeditCmdAt = (uint32_t)off;
                linkeditFileoff = r64(d.data() + off + 40);
            }
        }
        if (cmd == 0xC && csz >= 24) {
            uint32_t noff = r32(d.data() + off + 8);
            if (noff >= 24 && noff < csz) {
                const char *path = (const char *)(d.data() + off + noff);
                size_t plen = strnlen(path, csz - noff);
                std::string libPath(path, plen);
                if (!libPath.empty() && ((libPath.find("/usr/") == 0) || (libPath.find("/System/") == 0))) {
                    bool present = (access(libPath.c_str(), F_OK) == 0);
                    if (!present) {
                        void *h = dlopen(libPath.c_str(), RTLD_LAZY);
                        if (h) { present = true; dlclose(h); }
                    }
                    if (!present) {
                        w32(d.data() + off, 0x80000018); // LC_LOAD_WEAK_DYLIB
                        weakened.push_back(libPath);
                    }
                }
            }
        }
        off += csz;
    }

    // Extract existing entitlements (XML), requirements blob, and identifier BEFORE resizing.
    std::vector<uint8_t> entXML, reqBlob;
    std::string ident;
    if (oldSigDataoff > 0 && oldSigDataoff + 12 <= d.size() && be32(d.data() + oldSigDataoff) == 0xFADE0CC0) {
        uint32_t count = be32(d.data() + oldSigDataoff + 8); // SuperBlob header: magic(4), length(4), count(4) -> count at +8
        if (count <= 64 && oldSigDataoff + 12ULL + (uint64_t)count * 8 <= d.size()) {
            for (uint32_t i = 0; i < count; i++) {
                uint64_t idx = oldSigDataoff + 12ULL + i * 8;
                uint32_t btype = be32(d.data() + idx);
                uint64_t bpos = oldSigDataoff + be32(d.data() + idx + 4);
                if (bpos + 8 > d.size()) continue;
                uint32_t magic = be32(d.data() + bpos);
                uint32_t blen = be32(d.data() + bpos + 4);
                if (blen < 8 || blen > (16U << 20) || bpos + blen > d.size()) continue;

                if ((magic == 0xFADE7171) && entXML.empty()) {
                    entXML.assign(d.data() + bpos + 8, d.data() + bpos + blen);
                    hadEntitlements = true;
                } else if ((btype == 2 || magic == 0xFADE0C01) && magic == 0xFADE0C01) {
                    reqBlob.assign(d.data() + bpos, d.data() + bpos + blen);
                } else if ((btype == 0 || btype == 0x1000) && magic == 0xFADE0C02 && ident.empty()) {
                    // CodeDirectory v0x20100+: identOffset at +20 from CD start (Blob header included)
                    uint32_t identOff = be32(d.data() + bpos + 20);
                    if (identOff > 0 && identOff < blen && bpos + identOff < d.size()) {
                        const char *cp = (const char *)(d.data() + bpos + identOff);
                        size_t maxLen = blen - identOff;
                        size_t ilen = strnlen(cp, maxLen);
                        if (ilen > 0 && ilen < maxLen) ident.assign(cp, ilen);
                    }
                }
            }
        }
    }

    if (overrideEnt && !overrideEnt->empty()) {
        entXML = *overrideEnt;
        hadEntitlements = true;
    }

    if (ident.empty()) {
        // Derive a sensible identifier: prefer part after '.' of application-identifier if present.
        if (!entXML.empty()) {
            std::string xs((const char *)entXML.data(), entXML.size());
            std::string k = "<key>application-identifier</key>";
            size_t kp = xs.find(k);
            if (kp != std::string::npos) {
                size_t sp = xs.find("<string>", kp + k.size());
                size_t ep = sp == std::string::npos ? std::string::npos : xs.find("</string>", sp + 8);
                if (sp != std::string::npos && ep != std::string::npos) {
                    std::string val = xs.substr(sp + 8, ep - (sp + 8));
                    size_t dot = val.find('.');
                    if (dot != std::string::npos && dot + 1 < val.size()) val = val.substr(dot + 1);
                    if (!val.empty() && val.find('*') == std::string::npos) ident = val;
                }
            }
        }
        if (ident.empty()) ident = "EncoreIPA";
    }

    // --- Layout identical to ldid.cpp Sign() ---
    const uint32_t pageSize = 4096; // PageShift_ = 12 in ldid
    uint64_t baseEnd = (oldSigDataoff > 0 && oldSigDataoff < d.size()) ? oldSigDataoff : (uint64_t)d.size();
    // Note: if sig command is appended inside a gap before oldSigDataoff, keep bytes up to that position.
    size_t align16 = ((size_t)baseEnd + 15) & ~(size_t)15;
    d.resize(align16, 0);
    uint32_t newSigDataoff = (uint32_t)d.size();
    uint32_t codeLimit = newSigDataoff;
    uint32_t nCodeSlots = (codeLimit + pageSize - 1) / pageSize;

    // Build special blobs (full Blob including 8-byte magic+length header, matching ldid insert()).
    std::vector<std::pair<uint32_t, std::vector<uint8_t>>> specialBlobs;
    if (!reqBlob.empty()) specialBlobs.push_back({2, reqBlob});
    if (!entXML.empty()) {
        std::vector<uint8_t> fullEnt(8 + entXML.size(), 0);
        wbe32(fullEnt.data(), 0xFADE7171);
        wbe32(fullEnt.data() + 4, (uint32_t)fullEnt.size());
        memcpy(fullEnt.data() + 8, entXML.data(), entXML.size());
        specialBlobs.push_back({5, fullEnt});
    }

    // Slot 1 (__info_plist) digest if present in __TEXT section.
    std::map<uint32_t, std::vector<uint8_t>> specialDigests;
    for (size_t p = 32, k = 0; k < ncmds && p + 72 <= d.size(); k++) {
        uint32_t cmd = r32(d.data() + p), csz = r32(d.data() + p + 4);
        if (csz < 8 || p + csz > d.size()) break;
        if (cmd == 0x19 && csz >= 72) {
            std::string seg((const char *)d.data() + p + 8, strnlen((const char *)d.data() + p + 8, 16));
            if (seg == "__TEXT") {
                uint32_t nsects = r32(d.data() + p + 64);
                size_t sp = p + 72;
                for (uint32_t s = 0; s < nsects && sp + 80 <= p + csz; s++, sp += 80) {
                    std::string sect((const char *)d.data() + sp, strnlen((const char *)d.data() + sp, 16));
                    if (sect == "__info_plist") {
                        uint64_t soff = r32(d.data() + sp + 48);
                        uint64_t ssz = r64(d.data() + sp + 40);
                        if (soff + ssz <= codeLimit && ssz > 0 && ssz < (16U << 20)) {
                            std::vector<uint8_t> h(32, 0);
                            sha256(d.data() + soff, (size_t)ssz, h.data());
                            specialDigests[1] = h;
                        }
                    }
                }
            }
        }
        p += csz;
    }

    uint32_t nSpecial = 0;
    for (auto &b : specialBlobs) nSpecial = std::max(nSpecial, b.first);
    for (auto &s : specialDigests) nSpecial = std::max(nSpecial, s.first);

    // execSeg fields per ldid (computed after load command mutations below, but sizes precomputed here)
    uint64_t execSegBase = (uint64_t)-1, execSegLimitEnd = 0;
    uint64_t execSegFlags = (filetype == 2 ? 0x001ULL : 0); // kSecCodeExecSegMainBinary
    if (entHasBoolTrue(entXML, "get-task-allow")) execSegFlags |= 0x010ULL;
    if (entHasBoolTrue(entXML, "run-unsigned-code")) execSegFlags |= 0x010ULL;
    if (entHasBoolTrue(entXML, "com.apple.private.cs.debugger")) execSegFlags |= 0x020ULL;
    if (entHasBoolTrue(entXML, "dynamic-codesigning")) execSegFlags |= 0x040ULL;
    if (entHasBoolTrue(entXML, "com.apple.private.skip-library-validation")) execSegFlags |= 0x080ULL;
    if (entHasBoolTrue(entXML, "com.apple.private.amfi.can-load-cdhash")) execSegFlags |= 0x100ULL;
    if (entHasBoolTrue(entXML, "com.apple.private.amfi.can-execute-cdhash")) execSegFlags |= 0x100ULL;

    uint32_t identOffset = 88; // sizeof(Blob) (8) + sizeof(CodeDirectory v0x20400) (80) = 88
    uint32_t hashOffset = identOffset + (uint32_t)ident.size() + 1 + nSpecial * 32;
    uint32_t cdLength = hashOffset + nCodeSlots * 32;

    uint32_t count = 1 + (uint32_t)specialBlobs.size(); // CodeDirectory + specialBlobs
    uint32_t sbLength = 12 + count * 8 + cdLength;
    for (auto &b : specialBlobs) sbLength += (uint32_t)b.second.size();
    uint32_t datasize = (sbLength + 15) & ~15U;

    // Mutate LC_CODE_SIGNATURE BEFORE computing page hashes.
    if (sigCmdAt) {
        w32(d.data() + sigCmdAt + 8, newSigDataoff);
        w32(d.data() + sigCmdAt + 12, datasize);
    } else {
        uint64_t firstSegFileoff = d.size();
        size_t p = 32;
        for (uint32_t k = 0; k < ncmds; k++) {
            uint32_t cmd = r32(d.data() + p), csz = r32(d.data() + p + 4);
            if (cmd == 0x19 && csz >= 72 && r64(d.data() + p + 40) > 0)
                firstSegFileoff = std::min<uint64_t>(firstSegFileoff, r64(d.data() + p + 40));
            p += csz;
        }
        uint64_t lcEnd = 32ULL + sizeofcmds;
        if (lcEnd + 16 > firstSegFileoff || lcEnd + 16 > align16) return false;
        memset(d.data() + lcEnd, 0, 16);
        w32(d.data() + lcEnd, 0x1D);
        w32(d.data() + lcEnd + 4, 16);
        w32(d.data() + lcEnd + 8, newSigDataoff);
        w32(d.data() + lcEnd + 12, datasize);
        w32(d.data() + 16, ncmds + 1);
        w32(d.data() + 20, sizeofcmds + 16);
    }

    // Update __LINKEDIT and compute execSeg left/right per ldid's segment loop (initprot & VM_PROT_READ).
    off = 32;
    for (uint32_t i = 0; i < ncmds; i++) {
        uint32_t cmd = r32(d.data() + off), csz = r32(d.data() + off + 4);
        if (csz < 8 || off + csz > d.size()) break;
        if (cmd == 0x19 && csz >= 72) {
            uint32_t initprot = r32(d.data() + off + 60);
            if (initprot & 4) {
                uint64_t b = r64(d.data() + off + 40);
                uint64_t e = b + r64(d.data() + off + 48);
                if (b < execSegBase) execSegBase = b;
                if (e > execSegLimitEnd) execSegLimitEnd = e;
            }
            std::string seg((const char *)d.data() + off + 8, strnlen((const char *)d.data() + off + 8, 16));
            if (seg == "__LINKEDIT" && linkeditFileoff <= (uint64_t)newSigDataoff + datasize) {
                uint64_t fsz = (uint64_t)newSigDataoff + datasize - linkeditFileoff;
                uint64_t oldVs = r64(d.data() + off + 32);
                uint64_t vs = std::max(oldVs, (uint64_t)((fsz + 16383) & ~16383ULL));
                w64(d.data() + off + 32, vs); // vmsize
                w64(d.data() + off + 48, fsz); // filesize
            }
        }
        off += csz;
    }
    if (execSegBase == (uint64_t)-1 || execSegLimitEnd <= execSegBase) { execSegBase = 0; execSegLimitEnd = codeLimit; }

    // Build CodeDirectory blob (exact ldid v0x20400 layout).
    std::vector<uint8_t> cd(cdLength, 0);
    wbe32(cd.data() + 0, 0xFADE0C02);
    wbe32(cd.data() + 4, cdLength);
    wbe32(cd.data() + 8, 0x20400);
    wbe32(cd.data() + 12, 0); // flags = 0 (ldid ad-hoc default)
    wbe32(cd.data() + 16, hashOffset);
    wbe32(cd.data() + 20, identOffset);
    wbe32(cd.data() + 24, nSpecial);
    wbe32(cd.data() + 28, nCodeSlots);
    wbe32(cd.data() + 32, codeLimit);
    cd[36] = 32;  // hashSize
    cd[37] = 2;   // hashType (CS_HASHTYPE_SHA256)
    cd[38] = 0;   // platform
    cd[39] = 12;  // pageSize (log2(4096))
    // spare2 (+40), scatterOffset (+44), teamIDOffset (+48), spare3 (+52), codeLimit64 (+56) remain zero
    uint64_t eb = __builtin_bswap64(execSegBase);
    uint64_t el = __builtin_bswap64(execSegLimitEnd - execSegBase);
    uint64_t ef = __builtin_bswap64(execSegFlags);
    memcpy(cd.data() + 64, &eb, 8);
    memcpy(cd.data() + 72, &el, 8);
    memcpy(cd.data() + 80, &ef, 8);

    memcpy(cd.data() + identOffset, ident.data(), ident.size());

    uint32_t specStart = identOffset + (uint32_t)ident.size() + 1;
    // Special slot hashes sit at hashes - slot*32, where hashes = cd.data() + hashOffset.
    for (auto &b : specialBlobs) {
        uint8_t h[32];
        sha256(b.second.data(), b.second.size(), h); // Hash ENTIRE blob (magic + length + data), per ldid
        memcpy(cd.data() + hashOffset - b.first * 32, h, 32);
    }
    for (auto &s : specialDigests) {
        memcpy(cd.data() + hashOffset - s.first * 32, s.second.data(), 32);
    }

    for (uint32_t k = 0; k < nCodeSlots; k++) {
        uint64_t start = (uint64_t)k * pageSize;
        size_t len = (size_t)std::min<uint64_t>(pageSize, codeLimit - start);
        sha256(d.data() + start, len, cd.data() + hashOffset + (size_t)k * 32);
    }

    // Assemble SuperBlob (contiguous blobs without extra padding, matching ldid).
    std::vector<uint8_t> sb(sbLength, 0);
    wbe32(sb.data() + 0, 0xFADE0CC0);
    wbe32(sb.data() + 4, sbLength);
    wbe32(sb.data() + 8, count);
    uint32_t curOff = 12 + count * 8;
    // index 0: CodeDirectory
    wbe32(sb.data() + 12, 0);
    wbe32(sb.data() + 16, curOff);
    memcpy(sb.data() + curOff, cd.data(), cdLength);
    curOff += cdLength;
    for (size_t i = 0; i < specialBlobs.size(); i++) {
        uint32_t pos = 12 + (uint32_t)(i + 1) * 8;
        wbe32(sb.data() + pos, specialBlobs[i].first);
        wbe32(sb.data() + pos + 4, curOff);
        memcpy(sb.data() + curOff, specialBlobs[i].second.data(), specialBlobs[i].second.size());
        curOff += (uint32_t)specialBlobs[i].second.size();
    }

    d.insert(d.end(), sb.begin(), sb.end());
    if (datasize > sbLength) d.insert(d.end(), datasize - sbLength, 0); // pad to datasize (16-byte aligned)
    return true;
}

}

NSDictionary<NSString *, NSData *> *SignFixCollectEntitlements(NSString *dirPath) {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSDirectoryEnumerator<NSString *> *en = [fm enumeratorAtPath:dirPath];
    NSMutableDictionary<NSString *, NSData *> *map = [NSMutableDictionary dictionary];
    NSString *cur = nil;
    while ((cur = [en nextObject])) {
        NSString *full = [dirPath stringByAppendingPathComponent:cur];
        BOOL isDir = NO;
        if (![fm fileExistsAtPath:full isDirectory:&isDir] || isDir) continue;
        NSData *raw = [NSData dataWithContentsOfFile:full];
        if (raw.length < 32) continue;
        std::vector<uint8_t> buf((const uint8_t *)raw.bytes, (const uint8_t *)raw.bytes + raw.length);
        if (r32(buf.data()) != 0xfeedfacf) continue;
        // Parse load commands just for LC_CODE_SIGNATURE offset
        uint32_t ncmds = r32(buf.data() + 16), sizeofcmds = r32(buf.data() + 20);
        if (32ULL + sizeofcmds > buf.size()) continue;
        uint64_t dataoff = 0;
        size_t off = 32;
        for (uint32_t i = 0; i < ncmds; i++) {
            uint32_t cmd = r32(buf.data() + off), csz = r32(buf.data() + off + 4);
            if (csz < 8) break;
            if (cmd == 0x1D && csz >= 16) dataoff = r32(buf.data() + off + 8);
            off += csz;
        }
        if (dataoff && dataoff + 12 <= buf.size() && be32(buf.data() + dataoff) == 0xFADE0CC0) {
            uint32_t count = be32(buf.data() + dataoff + 8);
            if (count <= 64 && dataoff + 12ULL + (uint64_t)count * 8 <= buf.size()) {
                for (uint32_t i = 0; i < count; i++) {
                    uint64_t idx = dataoff + 12ULL + i * 8;
                    uint64_t bpos = dataoff + be32(buf.data() + idx + 4);
                    if (bpos + 8 <= buf.size() && be32(buf.data() + bpos) == 0xFADE7171) {
                        uint32_t blen = be32(buf.data() + bpos + 4);
                        if (blen >= 8 && blen < (16U << 20) && bpos + blen <= buf.size()) {
                            map[cur] = [NSData dataWithBytes:buf.data() + bpos + 8 length:blen - 8];
                            break;
                        }
                    }
                }
            }
        }
    }
    return map;
}

BOOL SignFixMachOFilesInDirectory(NSString *dirPath, NSDictionary<NSString *, NSData *> *entMap, NSString **logSummary) {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSDirectoryEnumerator<NSString *> *en = [fm enumeratorAtPath:dirPath];
    int total = 0, withEnt = 0, written = 0;
    NSMutableArray<NSString *> *weakenedAll = [NSMutableArray array];
    NSString *cur = nil;
    while ((cur = [en nextObject])) {
        NSString *full = [dirPath stringByAppendingPathComponent:cur];
        BOOL isDir = NO;
        if (![fm fileExistsAtPath:full isDirectory:&isDir] || isDir) continue;
        NSDictionary *attrs = [fm attributesOfItemAtPath:full error:nil];
        if ([attrs fileType] != NSFileTypeRegular) continue;

        NSData *raw = [NSData dataWithContentsOfFile:full];
        if (raw.length < 4) continue;
        const uint8_t *b = (const uint8_t *)raw.bytes;
        if (b[0] != 0xcf || b[1] != 0xfa || b[2] != 0xed || b[3] != 0xfe) continue;

        std::vector<uint8_t> buf((const uint8_t *)raw.bytes, (const uint8_t *)raw.bytes + raw.length);
        NSData *entData = entMap[cur];
        std::vector<uint8_t> overrideVec;
        if (entData.length > 0) overrideVec.assign((const uint8_t *)entData.bytes, (const uint8_t *)entData.bytes + entData.length);
        std::vector<std::string> weakened;
        bool hadEnt = false;
        if (fixSingleMachO(buf, entData.length > 0 ? &overrideVec : nullptr, weakened, hadEnt)) {
            total++;
            if (hadEnt) withEnt++;
            for (auto &wp : weakened) [weakenedAll addObject:[NSString stringWithUTF8String:wp.c_str()]];
            NSData *out = [NSData dataWithBytes:buf.data() length:buf.size()];
            if ([out writeToFile:full atomically:NO]) written++;
        }
    }
    NSString *weakStr = weakenedAll.count ? [NSString stringWithFormat:@"；已把本机缺失的系统库转为弱加载: %@", [weakenedAll componentsJoinedByString:@", "]] : @"";
    if (logSummary) *logSummary = [NSString stringWithFormat:@"签名重建完成：%d 个二进制已写入干净签名（%d 个保留 entitlements）%@", written, withEnt, weakStr];
    return total == written;
}

NSDictionary<NSString *, NSData *> *collectOriginalEntitlementsWithMobileProvision(NSString *appDir) {
    NSMutableDictionary<NSString *, NSData *> *result = [SignFixCollectEntitlements(appDir) mutableCopy];
    NSFileManager *fm = NSFileManager.defaultManager;
    NSDirectoryEnumerator<NSString *> *en = [fm enumeratorAtPath:appDir];
    NSMutableArray<NSString *> *provPaths = [NSMutableArray array];
    NSString *cur = nil;
    while ((cur = [en nextObject])) {
        if ([cur.lastPathComponent isEqualToString:@"embedded.mobileprovision"]) [provPaths addObject:cur];
    }

    for (NSString *relProv in provPaths) {
        NSString *fullProv = [appDir stringByAppendingPathComponent:relProv];
        NSData *raw = [NSData dataWithContentsOfFile:fullProv];
        if (raw.length < 128) continue;
        const uint8_t *bytes = (const uint8_t *)raw.bytes;
        const void *plistStart = memmem(bytes, raw.length, "<plist", 6);
        if (!plistStart) continue;
        size_t offsetFromStart = (const uint8_t *)plistStart - bytes;
        const uint8_t *searchEnd = bytes + raw.length;
        const void *plistEnd = memmem(plistStart, (size_t)(searchEnd - (const uint8_t *)plistStart), "</plist>", 8);
        if (!plistEnd) continue;
        size_t totalLen = ((const uint8_t *)plistEnd - (const uint8_t *)plistStart) + 8;
        if (totalLen < 32 || offsetFromStart + totalLen > raw.length) continue;

        NSData *xmlData = [NSData dataWithBytes:plistStart length:totalLen];
        NSDictionary *mp = [NSPropertyListSerialization propertyListWithData:xmlData options:0 format:NULL error:nil];
        if (![mp isKindOfClass:NSDictionary.class]) continue;
        NSDictionary *mpEnt = mp[@"Entitlements"];
        if (![mpEnt isKindOfClass:NSDictionary.class] || mpEnt.count == 0) continue;

        // Determine which binary this embedded.mobileprovision belongs to
        NSString *provDir = [fullProv stringByDeletingLastPathComponent];
        NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:[provDir stringByAppendingPathComponent:@"Info.plist"]];
        NSString *exe = info[@"CFBundleExecutable"];
        if (![exe isKindOfClass:NSString.class] || exe.length == 0) continue;

        NSString *relBin = nil;
        if ([provDir isEqualToString:appDir]) {
            relBin = exe;
        } else if ([provDir hasPrefix:[appDir stringByAppendingPathComponent:@""]]) {
            NSString *subDir = [provDir substringFromIndex:appDir.length + 1];
            relBin = [subDir stringByAppendingPathComponent:exe];
        } else {
            continue;
        }

        NSMutableDictionary *merged = [mpEnt mutableCopy];
        NSData *existingMachOEnt = result[relBin];
        if (existingMachOEnt.length > 0) {
            NSDictionary *mEnt = [NSPropertyListSerialization propertyListWithData:existingMachOEnt options:0 format:NULL error:nil];
            if ([mEnt isKindOfClass:NSDictionary.class]) {
                for (NSString *k in mEnt) merged[k] = mEnt[k];
            }
        }

        NSData *mergedXml = [NSPropertyListSerialization dataWithPropertyList:merged format:NSPropertyListXMLFormat_v1_0 options:0 error:nil];
        if (mergedXml.length > 0) result[relBin] = mergedXml;
    }
    return result;
}

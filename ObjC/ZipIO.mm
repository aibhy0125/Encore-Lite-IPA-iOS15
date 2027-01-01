#include "ZipIO.h"
#import <Foundation/Foundation.h>
#include <CommonCrypto/CommonDigest.h>
#include <zlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <errno.h>
#include <cstring>
#include <stdexcept>
#include <set>
#include <algorithm>

namespace zipio {
namespace {

struct Entry {
    std::string name;
    uint32_t method = 0;
    uint32_t crc = 0;
    uint64_t compSize = 0;
    uint64_t uncompSize = 0;
    uint64_t localOffset = 0;
    uint32_t extAttrs = 0;
    bool isDir = false;
    bool isSymlink = false;
};

uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
uint32_t rd32(const uint8_t *p) { return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24); }
uint64_t rd64(const uint8_t *p) { return rd32(p) | ((uint64_t)rd32(p + 4) << 32); }

void preadExact(int fd, void *buf, size_t n, uint64_t offset) {
    uint8_t *p = (uint8_t *)buf;
    size_t done = 0;
    while (done < n) {
        ssize_t r = pread(fd, p + done, n - done, (off_t)(offset + done));
        if (r < 0) { if (errno == EINTR) continue; throw std::runtime_error("读取压缩包失败"); }
        if (r == 0) throw std::runtime_error("压缩包被截断");
        done += (size_t)r;
    }
}

std::vector<Entry> readDirectory(int fd, uint64_t &fileSize) {
    struct stat st{};
    if (fstat(fd, &st) != 0 || st.st_size < 22) throw std::runtime_error("不是有效的 IPA/ZIP 文件");
    fileSize = (uint64_t)st.st_size;
    size_t tail = (size_t)std::min<uint64_t>(fileSize, 65557);
    std::vector<uint8_t> buf(tail);
    preadExact(fd, buf.data(), tail, fileSize - tail);
    bool found = false;
    uint64_t eocdOff = 0;
    for (size_t i = tail - 22 + 1; i-- > 0;) {
        if (buf[i] == 0x50 && buf[i+1] == 0x4b && buf[i+2] == 0x05 && buf[i+3] == 0x06) {
            // Ensure the comment length matches the tail boundary so we do not match junk in comments.
            if (i + 22 + rd16(buf.data() + i + 20) <= tail) {
                found = true; eocdOff = fileSize - tail + i; break;
            }
        }
    }
    if (!found) throw std::runtime_error("ZIP 中央目录未找到");

    uint64_t e = eocdOff - (fileSize - tail);
    uint64_t totalEntries = rd16(buf.data() + e + 10);
    uint64_t cdSize = rd32(buf.data() + e + 12);
    uint64_t cdOffset = rd32(buf.data() + e + 16);

    if (totalEntries == 0xFFFF || cdSize == 0xFFFFFFFF || cdOffset == 0xFFFFFFFF) {
        if (eocdOff < 20) throw std::runtime_error("ZIP64 目录定位失败");
        uint8_t loc[20];
        preadExact(fd, loc, 20, eocdOff - 20);
        if (rd32(loc) != 0x07064b50) throw std::runtime_error("缺少 ZIP64 目录定位");
        uint64_t z64 = rd64(loc + 8);
        uint8_t zh[56];
        preadExact(fd, zh, 56, z64);
        if (rd32(zh) != 0x06064b50) throw std::runtime_error("ZIP64 目录头无效");
        totalEntries = rd64(zh + 40);
        cdSize = rd64(zh + 48);
        cdOffset = rd64(zh + 56);
    }
    if (cdSize > (512ULL << 20) || totalEntries > 500000 || cdOffset + cdSize > fileSize)
        throw std::runtime_error("ZIP 目录大小超出允许范围");

    std::vector<uint8_t> cd((size_t)cdSize);
    if (cdSize) preadExact(fd, cd.data(), (size_t)cdSize, cdOffset);
    std::vector<Entry> out;
    out.reserve((size_t)std::min<uint64_t>(totalEntries, 1000000));
    size_t pos = 0;
    for (uint64_t n = 0; n < totalEntries; ++n) {
        if (pos + 46 > cd.size() || rd32(cd.data() + pos) != 0x02014b50)
            throw std::runtime_error("ZIP 目录条目损坏");
        Entry en;
        en.method = rd16(cd.data() + pos + 10);
        en.crc = rd32(cd.data() + pos + 16);
        en.compSize = rd32(cd.data() + pos + 20);
        en.uncompSize = rd32(cd.data() + pos + 24);
        en.extAttrs = rd32(cd.data() + pos + 38);
        en.localOffset = rd32(cd.data() + pos + 42);
        uint16_t nl = rd16(cd.data() + pos + 28), xl = rd16(cd.data() + pos + 30), cl = rd16(cd.data() + pos + 32);
        if (pos + 46ULL + nl + xl + cl > cd.size()) throw std::runtime_error("ZIP 目录名称长度异常");
        en.name.assign((const char *)cd.data() + pos + 46, nl);
        if (en.compSize == 0xFFFFFFFF || en.uncompSize == 0xFFFFFFFF || en.localOffset == 0xFFFFFFFF) {
            size_t xp = pos + 46 + nl, xe = xp + xl;
            bool done = false;
            while (xp + 4 <= xe && !done) {
                uint16_t id = rd16(cd.data() + xp), sz = rd16(cd.data() + xp + 2);
                xp += 4;
                if (xp + sz > xe || sz < 0) break;
                if (id == 0x0001) {
                    size_t zp = xp;
                    if (en.uncompSize == 0xFFFFFFFF && zp + 8 <= xp + sz) { en.uncompSize = rd64(cd.data() + zp); zp += 8; }
                    if (en.compSize == 0xFFFFFFFF && zp + 8 <= xp + sz) { en.compSize = rd64(cd.data() + zp); zp += 8; }
                    if (en.localOffset == 0xFFFFFFFF && zp + 8 <= xp + sz) { en.localOffset = rd64(cd.data() + zp); zp += 8; }
                    done = true;
                }
                xp += sz;
            }
        }
        if (en.localOffset + 30 > fileSize) throw std::runtime_error("ZIP 数据偏移越界");
        uint32_t mode = en.extAttrs >> 16;
        en.isSymlink = ((mode & S_IFMT) == S_IFLNK);
        en.isDir = (!en.name.empty() && en.name.back() == '/') || ((mode & S_IFMT) == S_IFDIR);
        out.push_back(std::move(en));
        pos += 46ULL + nl + xl + cl;
    }
    return out;
}

// Validate relative entry path and return cleaned components (without trailing slash).
std::vector<std::string> validateParts(const std::string &raw) {
    std::string s = raw;
    while (!s.empty() && s.back() == '/') s.pop_back();
    if (s.empty() || s.front() == '/' || s.find('\\') != std::string::npos || s.find('\0') != std::string::npos)
        throw std::runtime_error("压缩包包含非法路径");
    std::vector<std::string> parts;
    size_t start = 0;
    while (true) {
        size_t slash = s.find('/', start);
        std::string part = (slash == std::string::npos) ? s.substr(start) : s.substr(start, slash - start);
        if (part.empty() || part == "." || part == "..")
            throw std::runtime_error("压缩包包含重复或越界路径");
        parts.push_back(part);
        if (parts.size() > 96) throw std::runtime_error("压缩包目录层级过深");
        if (slash == std::string::npos) break;
        start = slash + 1;
    }
    return parts;
}

std::string lowerKey(NSString *name) {
    return [[[name precomposedStringWithCanonicalMapping] lowercaseString] UTF8String];
}

// Decompress one entry to disk (if outPath non-empty) and verify CRC and size.
void decodeEntry(int fd, const Entry &en, const std::string &outPath, uint64_t archiveSize) {
    uint8_t lh[30];
    preadExact(fd, lh, 30, en.localOffset);
    if (rd32(lh) != 0x04034b50) throw std::runtime_error("ZIP 本地文件头损坏");
    uint16_t nl = rd16(lh + 26), xl = rd16(lh + 28);
    uint64_t dataOff = en.localOffset + 30ULL + nl + xl;
    if (en.uncompSize >= 0xFFFFFFFFULL || dataOff + en.compSize > (uint64_t)lseek(fd, 0, SEEK_END))
        throw std::runtime_error("ZIP 条目数据超出文件大小");

    FILE *fp = nullptr;
    if (!outPath.empty()) {
        fp = fopen(outPath.c_str(), "wb");
        if (!fp) throw std::runtime_error(std::string("无法写入临时文件: ") + strerror(errno));
    }

    auto cleanup = [&](bool ok) {
        if (fp) {
            fclose(fp);
            if (!ok) unlink(outPath.c_str());
        }
    };

    try {
        std::vector<uint8_t> inBuf(1 << 20), outBuf(1 << 20);
        uint64_t readComp = 0, written = 0;
        uLong crc = crc32(0L, Z_NULL, 0);

        if (en.method == 0) {
            while (readComp < en.compSize) {
                size_t want = (size_t)std::min<uint64_t>(inBuf.size(), en.compSize - readComp);
                preadExact(fd, inBuf.data(), want, dataOff + readComp);
                if (fp && fwrite(inBuf.data(), 1, want, fp) != want) throw std::runtime_error("写入磁盘失败，请检查剩余空间");
                crc = crc32(crc, inBuf.data(), (uInt)want);
                readComp += want; written += want;
            }
        } else if (en.method == 8) {
            z_stream zs{};
            if (inflateInit2(&zs, -MAX_WBITS) != Z_OK) throw std::runtime_error("初始化解压器失败");
            int ret = Z_OK;
            bool done = false;
            try {
                while (!done) {
                    if (zs.avail_in == 0 && readComp < en.compSize) {
                        size_t want = (size_t)std::min<uint64_t>(inBuf.size(), en.compSize - readComp);
                        preadExact(fd, inBuf.data(), want, dataOff + readComp);
                        zs.next_in = inBuf.data();
                        zs.avail_in = (uInt)std::min<size_t>(want, 0xffffffffu);
                        readComp += zs.avail_in;
                    }
                    zs.next_out = outBuf.data();
                    zs.avail_out = (uInt)outBuf.size();
                    ret = inflate(&zs, Z_NO_FLUSH);
                    size_t produced = outBuf.size() - zs.avail_out;
                    if (produced) {
                        if (written + produced > en.uncompSize) throw std::runtime_error("解压数据超过预期大小");
                        if (fp && fwrite(outBuf.data(), 1, produced, fp) != produced) throw std::runtime_error("写入磁盘失败，请检查剩余空间");
                        crc = crc32(crc, outBuf.data(), (uInt)produced);
                        written += produced;
                    }
                    if (ret == Z_STREAM_END) done = true;
                    else if (ret != Z_OK && ret != Z_BUF_ERROR) throw std::runtime_error("DEFLATE 解压失败");
                    else if (ret == Z_BUF_ERROR && zs.avail_in == 0 && readComp >= en.compSize) done = true;
                }
            } catch (...) {
                inflateEnd(&zs);
                throw;
            }
            inflateEnd(&zs);
            if (readComp != en.compSize && zs.avail_in != 0) { /* trailing bits in last block are normal */ }
        } else {
            throw std::runtime_error("ZIP 使用了不支持的压缩方式 " + std::to_string(en.method));
        }
        if (written != en.uncompSize || (uint32_t)crc != en.crc) {
            throw std::runtime_error("文件解压校验失败: " + en.name.substr(en.name.find_last_of('/') == std::string::npos ? 0 : en.name.find_last_of('/') + 1));
        }
        cleanup(true);
    } catch (...) {
        cleanup(false);
        throw;
    }
}

} // namespace

void extractPrefix(const std::string &zipPath, const std::string &prefix, const std::string &destRoot) {
    int fd = open(zipPath.c_str(), O_RDONLY);
    if (fd < 0) throw std::runtime_error("无法打开压缩包");
    struct FdGuard { int fd; ~FdGuard() { close(fd); } } guard{fd};

    uint64_t fileSize = 0;
    auto entries = readDirectory(fd, fileSize);
    const bool checkSpace = (prefix == "Payload/");
    constexpr uint64_t budget = 16ULL << 30;
    uint64_t total = 0;
    std::set<std::string> seen;
    size_t matched = 0;
    for (auto &en : entries) {
        if (en.name.rfind(prefix, 0) != 0) continue;
        auto parts = validateParts(en.name);
        // Build canonical key using NSString normalization to catch Unicode/case aliases.
        NSString *raw = [NSString stringWithUTF8String:en.name.c_str()];
        if (!raw) throw std::runtime_error("文件名编码无效");
        NSString *clean = [raw stringByReplacingOccurrencesOfString:@"/" withString:@"\n"];
        (void)clean;
        std::string norm;
        for (auto &p : parts) {
            NSString *ps = [[NSString alloc] initWithBytes:p.data() length:p.size() encoding:NSUTF8StringEncoding];
            if (!ps) throw std::runtime_error("文件名编码无效");
            norm += lowerKey(ps) + "/";
        }
        if (en.isSymlink) throw std::runtime_error("压缩包包含符号链接");
        if (!seen.insert(norm).second) throw std::runtime_error("压缩包包含重复路径: " + en.name);
        if (++matched > 100000) throw std::runtime_error("压缩包文件数量过多");
        if (!en.isDir) {
            if (en.uncompSize >= (1ULL << 32) || en.uncompSize > budget - total) throw std::runtime_error("压缩包超出处理范围");
            total += en.uncompSize;
        }
    }
    if (seen.empty()) throw std::runtime_error("未找到可处理的文件（前缀 " + prefix + "）");

    if (checkSpace) {
        struct statfs fs{};
        NSString *tmp = [NSString stringWithUTF8String:destRoot.c_str()];
        [[NSFileManager defaultManager] createDirectoryAtPath:tmp withIntermediateDirectories:YES attributes:nil error:nil];
        if (statfs(destRoot.c_str(), &fs) == 0) {
            uint64_t avail = (uint64_t)fs.f_bavail * fs.f_bsize;
            uint64_t need = total * 2 + (300ULL << 20);
            if (avail < need) {
                uint64_t gap = (need - avail + (1 << 20) - 1) >> 20;
                throw std::runtime_error("可用存储空间不足，请再释放约 " + std::to_string(gap) + " MB 后重试");
            }
        }
    }

    for (auto &en : entries) {
        if (en.name.rfind(prefix, 0) != 0) continue;
        auto parts = validateParts(en.name);
        NSString *dest = [NSString stringWithUTF8String:destRoot.c_str()];
        for (auto &p : parts) dest = [dest stringByAppendingPathComponent:[NSString stringWithUTF8String:p.c_str()]];
        if (en.isDir) {
            if (![[NSFileManager defaultManager] createDirectoryAtPath:dest withIntermediateDirectories:YES attributes:nil error:nil])
                throw std::runtime_error("无法创建目录");
            continue;
        }
        NSString *parent = [dest stringByDeletingLastPathComponent];
        [[NSFileManager defaultManager] createDirectoryAtPath:parent withIntermediateDirectories:YES attributes:nil error:nil];
        decodeEntry(fd, en, dest.UTF8String, fileSize);
        chmod(dest.UTF8String, (en.extAttrs & 0111) ? 0755 : 0644);
    }
}

void verifyIpa(const std::string &ipaPath, const std::string &appRoot) {
    int fd = open(ipaPath.c_str(), O_RDONLY);
    if (fd < 0) throw std::runtime_error("无法读取导出的 IPA");
    struct FdGuard { int fd; ~FdGuard() { close(fd); } } guard{fd};
    uint64_t fileSize = 0;
    auto entries = readDirectory(fd, fileSize);

    NSString *appDir = [NSString stringWithUTF8String:appRoot.c_str()];
    NSString *appName = [appDir lastPathComponent];
    std::string prefix = "Payload/" + std::string(appName.UTF8String) + "/";

    // Collect staged regular files.
    NSMutableSet<NSString *> *expected = [NSMutableSet set];
    NSDirectoryEnumerator *it = [[NSFileManager defaultManager] enumeratorAtPath:appDir];
    NSString *rel;
    while ((rel = [it nextObject])) {
        BOOL isDir = NO;
        [[NSFileManager defaultManager] fileExistsAtPath:[appDir stringByAppendingPathComponent:rel] isDirectory:&isDir];
        if (!isDir) [expected addObject:rel];
    }

    NSMutableSet<NSString *> *seen = [NSMutableSet set];
    for (auto &en : entries) {
        if (en.isDir) continue;
        std::string eName = en.name;
        if (eName.rfind(prefix, 0) != 0) throw std::runtime_error("输出包存在清单外文件: " + en.name);
        NSString *r = [[NSString stringWithUTF8String:eName.c_str()] substringFromIndex:prefix.size()];
        if (![expected containsObject:r] || [seen containsObject:r]) throw std::runtime_error("输出包文件清单不一致");
        [seen addObject:r];
        decodeEntry(fd, en, "", fileSize);
    }
    if (seen.count != expected.count) throw std::runtime_error("输出包缺少部分文件");
}

std::string sha256Hex(const std::string &filePath) {
    int fd = open(filePath.c_str(), O_RDONLY);
    if (fd < 0) throw std::runtime_error("无法读取文件计算摘要");
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    std::vector<uint8_t> buf(1 << 20);
    while (true) {
        ssize_t r = read(fd, buf.data(), buf.size());
        if (r < 0) { if (errno == EINTR) continue; close(fd); throw std::runtime_error("读取文件失败"); }
        if (r == 0) break;
        CC_SHA256_Update(&ctx, buf.data(), (CC_LONG)r);
    }
    close(fd);
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Final(digest, &ctx);
    char hex[65];
    for (int i = 0; i < 32; i++) snprintf(hex + i * 2, 3, "%02x", digest[i]);
    return std::string(hex, 64);
}

} // namespace zipio

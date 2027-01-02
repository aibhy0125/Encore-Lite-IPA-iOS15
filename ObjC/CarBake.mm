// CarBake.mm — GPT logo fix: ObjC++ port of logo-fix/bake_bundle.py.
// GPT logo fix note: runs at conversion time, before packaging. After baking,
// SF Symbol glyphs have no <g transform> left, so the runtime
// OfficialVisualFix ovf_BakedSymbol() returns nil for them — no double bake.
// Plain SVGs likewise lose root width/height here; runtime fix is a no-op.
//
// SF Symbol glyphs in Assets.car carry two nested transforms
// (<g id="s" transform="matrix(...)"> wrapping <path transform="matrix(...)">);
// older iOS ignores the <g> layer, so the glyph renders scaled/cropped.
// Plain SVG icons carry intrinsic width/height on the root <svg>, which
// older iOS honours instead of the viewBox. Both are fixed in place:
//   sf:    net transform (g matrix x path matrix) baked into path
//          coordinates, all transform attributes removed (guide paths,
//          which have no path matrix, get the g matrix only). Coordinate
//          precision drops 4 -> 0 until the recompressed slot fits.
//   plain: root width/height stripped, viewBox kept; if that still does
//          not fit, XML comments are dropped as well.
// Slots that fail to parse or cannot fit back are left byte-identical.

#import "CarBake.h"

#include <compression.h>
#include <sys/stat.h>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace {

// ---------------------------------------------------------------- numbers

// Python: f"{v:.{prec}f}" with trailing zeros/dot stripped, "-0" -> "0".
std::string fmtNum(double v, int prec) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.*f", prec, v);
    std::string s(buf);
    if (s.find('.') != std::string::npos) {
        while (!s.empty() && s.back() == '0') s.pop_back();
        if (!s.empty() && s.back() == '.') s.pop_back();
    }
    if (s.empty() || s == "-0") return "0";
    return s;
}

bool isDigit(char c) { return c >= '0' && c <= '9'; }
bool isSpace(char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

// ---------------------------------------------------------------- path data

struct Token {
    bool isCmd;
    char cmd;
    double num;
};

// Python TOKEN = [MLCHVZQ] | -?(?:\d+\.\d+|\d+)(?:e-?\d+)?
// Anything else in the path data (lowercase commands, ".5", "+", ...)
// is a parse failure, exactly like the Python coverage assertion.
bool tokenizePath(const std::string &d, std::vector<Token> &out) {
    size_t i = 0, n = d.size();
    while (i < n) {
        char c = d[i];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',') { i++; continue; }
        if (c == 'M' || c == 'L' || c == 'C' || c == 'H' || c == 'V' || c == 'Z' || c == 'Q') {
            out.push_back({true, c, 0});
            i++;
            continue;
        }
        size_t start = i;
        if (c == '-') i++;
        size_t intStart = i;
        while (i < n && isDigit(d[i])) i++;
        if (i == intStart) return false;  // no digits
        if (i + 1 < n && d[i] == '.' && isDigit(d[i + 1])) {
            i++;
            while (i < n && isDigit(d[i])) i++;
        }
        if (i < n && d[i] == 'e') {
            size_t j = i + 1;
            if (j < n && d[j] == '-') j++;
            if (j < n && isDigit(d[j])) {
                i = j;
                while (i < n && isDigit(d[i])) i++;
            }
        }
        double v = std::strtod(d.substr(start, i - start).c_str(), nullptr);
        if (!std::isfinite(v)) return false;
        out.push_back({false, 0, v});
    }
    return true;
}

// Faithful port of bake_path(): x' = x*sx + tx, y' = y*sy + ty for every
// coordinate; H/V become L; implicit lineto after M gets an explicit L.
bool bakePath(const std::string &d, double sx, double sy, double tx, double ty,
              int prec, std::string &outStr) {
    std::vector<Token> toks;
    if (!tokenizePath(d, toks)) return false;
    std::vector<std::string> out;
    size_t i = 0;
    double cx = 0, cy = 0;
    char cmd = 0;
    auto pt = [&](double x, double y) {
        return fmtNum(x * sx + tx, prec) + " " + fmtNum(y * sy + ty, prec);
    };
    auto nextNum = [&](double &v) {
        if (i >= toks.size() || toks[i].isCmd) return false;
        v = toks[i++].num;
        return true;
    };
    while (i < toks.size()) {
        if (toks[i].isCmd) {
            cmd = toks[i].cmd;
            i++;
            if (cmd == 'Z') { out.push_back("Z"); continue; }
            out.push_back(std::string(1, cmd));
        }
        if (cmd == 'M' || cmd == 'L') {
            double x, y;
            if (!nextNum(x) || !nextNum(y)) return false;
            out.push_back(pt(x, y));
            cx = x; cy = y;
            if (cmd == 'M') {
                cmd = 'L';
                if (i < toks.size() && !toks[i].isCmd) out.push_back("L");
            }
        } else if (cmd == 'C' || cmd == 'Q') {
            int count = (cmd == 'C') ? 3 : 2;
            std::string joined;
            for (int k = 0; k < count; k++) {
                double x, y;
                if (!nextNum(x) || !nextNum(y)) return false;
                if (k) joined += ' ';
                joined += pt(x, y);
                cx = x; cy = y;
            }
            out.push_back(joined);
        } else if (cmd == 'H' || cmd == 'V') {
            std::string cs(1, cmd);
            if (!out.empty() && out.back() == cs) out.back() = "L";
            else if (out.empty() || out.back() != "L") out.push_back("L");
            double v;
            if (!nextNum(v)) return false;
            if (cmd == 'H') { out.push_back(pt(v, cy)); cx = v; }
            else { out.push_back(pt(cx, v)); cy = v; }
            cmd = 'L';
        } else {
            return false;  // numbers before any command, or after Z
        }
    }
    std::string s;
    for (const std::string &part : out) {
        bool alpha = part.size() == 1 &&
                     ((part[0] >= 'A' && part[0] <= 'Z') || (part[0] >= 'a' && part[0] <= 'z'));
        if (alpha) {
            s += part;
        } else {
            if (!s.empty() && !((s.back() >= 'A' && s.back() <= 'Z') ||
                                (s.back() >= 'a' && s.back() <= 'z')))
                s += ' ';
            s += part;
        }
    }
    outStr = s;
    return true;
}

// ---------------------------------------------------------------- svg rewrite

// Python parse_matrix(): 6 whitespace-separated floats, b and c must be 0
// (axis-aligned scale + translate only).
bool parseMatrix(const std::string &s, double v[6]) {
    int count = 0;
    size_t i = 0, n = s.size();
    while (i < n) {
        while (i < n && isSpace(s[i])) i++;
        if (i >= n) break;
        size_t start = i;
        while (i < n && !isSpace(s[i])) i++;
        if (count >= 6) return false;
        std::string tok = s.substr(start, i - start);
        char *end = nullptr;
        double val = std::strtod(tok.c_str(), &end);
        if (!end || *end != '\0' || !std::isfinite(val)) return false;
        v[count++] = val;
    }
    return count == 6 && v[1] == 0 && v[2] == 0;
}

void replaceAll(std::string &s, const std::string &from, const std::string &to) {
    if (from.empty()) return;
    size_t pos = 0;
    while ((pos = s.find(from, pos)) != std::string::npos) {
        s.replace(pos, from.size(), to);
        pos += to.size();
    }
}

// Port of bake_svg(). Returns false on any parse failure (slot is skipped).
bool bakeSvg(const std::string &svgIn, int prec, std::string &out) {
    static const std::string kGPrefix = "<g id=\"s\" transform=\"matrix(";
    double ga = 0, gd = 0, ge = 0, gf = 0;
    std::string gWhole;
    size_t search = 0;
    bool foundG = false;
    while (!foundG) {
        size_t p = svgIn.find(kGPrefix, search);
        if (p == std::string::npos) return false;
        size_t mStart = p + kGPrefix.size();
        size_t close = svgIn.find(')', mStart);
        // Python regex: matrix\(([^)]+)\)"> — first ')' must end the tag.
        if (close == std::string::npos || close == mStart ||
            svgIn.compare(close, 3, ")\">") != 0) {
            search = p + 1;
            continue;
        }
        double v[6];
        if (!parseMatrix(svgIn.substr(mStart, close - mStart), v)) return false;
        ga = v[0]; gd = v[3]; ge = v[4]; gf = v[5];
        gWhole = svgIn.substr(p, close + 3 - p);
        foundG = true;
    }
    std::string svg = svgIn;
    replaceAll(svg, gWhole, "<g id=\"s\">");

    // Rewrite every self-closing <path .../> (Python: <path[^>]*?/>).
    std::string result;
    result.reserve(svg.size());
    size_t pos = 0;
    while (true) {
        size_t p = svg.find("<path", pos);
        if (p == std::string::npos) { result.append(svg, pos, std::string::npos); break; }
        size_t gt = svg.find('>', p);
        if (gt == std::string::npos) { result.append(svg, pos, std::string::npos); break; }
        if (gt == 0 || svg[gt - 1] != '/') {
            // Not self-closing: the regex would not match here either.
            result.append(svg, pos, (p + 5) - pos);
            pos = p + 5;
            continue;
        }
        std::string tag = svg.substr(p, gt - p + 1);

        size_t dmPos = tag.find(" d=\"");
        if (dmPos == std::string::npos) return false;
        size_t dStart = dmPos + 4;
        size_t dEnd = tag.find('"', dStart);
        if (dEnd == std::string::npos) return false;
        std::string d = tag.substr(dStart, dEnd - dStart);
        std::string dmWhole = tag.substr(dmPos, dEnd - dmPos + 1);

        double sx = ga, sy = gd, tx = ge, ty = gf;
        static const std::string kTPrefix = " transform=\"matrix(";
        size_t tmPos = tag.find(kTPrefix);
        if (tmPos != std::string::npos) {
            size_t mStart = tmPos + kTPrefix.size();
            size_t close = tag.find(')', mStart);
            if (close != std::string::npos && close > mStart &&
                tag.compare(close, 2, ")\"") == 0) {
                double v[6];
                if (!parseMatrix(tag.substr(mStart, close - mStart), v)) return false;
                sx = ga * v[0]; sy = gd * v[3];
                tx = ga * v[4] + ge; ty = gd * v[5] + gf;
                replaceAll(tag, tag.substr(tmPos, close + 2 - tmPos), "");
            }
            // Malformed transform: left in place; the transform= check
            // below then fails the slot, like the Python assertion.
        }
        std::string baked;
        if (!bakePath(d, sx, sy, tx, ty, prec, baked)) return false;
        replaceAll(tag, dmWhole, " d=\"" + baked + "\"");

        result.append(svg, pos, p - pos);
        result += tag;
        pos = gt + 1;
    }
    if (result.find("transform=") != std::string::npos) return false;
    out = result;
    return true;
}

// Port of strip_plain(): drop width/height from the first <svg ...> tag only.
bool stripPlain(const std::string &svg, std::string &out) {
    size_t search = 0;
    while (true) {
        size_t p = svg.find("<svg", search);
        if (p == std::string::npos) return false;
        size_t after = p + 4;
        bool wordChar = after < svg.size() &&
                        ((svg[after] >= 'A' && svg[after] <= 'Z') ||
                         (svg[after] >= 'a' && svg[after] <= 'z') ||
                         isDigit(svg[after]) || svg[after] == '_');
        if (wordChar) { search = p + 1; continue; }  // <svg\b
        size_t gt = svg.find('>', p);
        if (gt == std::string::npos) return false;
        std::string tag = svg.substr(p, gt - p + 1);
        std::string newTag;
        newTag.reserve(tag.size());
        for (size_t i = 0; i < tag.size();) {
            bool stripped = false;
            if (isSpace(tag[i])) {
                for (const char *attr : {"width=\"", "height=\""}) {
                    size_t len = std::strlen(attr);
                    if (tag.compare(i + 1, len, attr) == 0) {
                        size_t q = tag.find('"', i + 1 + len);
                        if (q != std::string::npos) {
                            i = q + 1;  // drop ' width="..."' wholesale
                            stripped = true;
                        }
                        break;
                    }
                }
            }
            if (!stripped) newTag += tag[i++];
        }
        out = svg.substr(0, p) + newTag + svg.substr(gt + 1);
        return true;
    }
}

// Python fallback shrink: re.sub(r'<!--.*?-->\s*', '', flags=S)
std::string stripComments(const std::string &svg) {
    std::string s = svg;
    size_t pos = 0;
    while (true) {
        size_t p = s.find("<!--", pos);
        if (p == std::string::npos) break;
        size_t e = s.find("-->", p + 4);
        if (e == std::string::npos) break;
        size_t end = e + 3;
        while (end < s.size() && isSpace(s[end])) end++;
        s.erase(p, end - p);
        pos = p;
    }
    return s;
}

// ---------------------------------------------------------------- LZFSE

// Stream API (same pattern as decodeXZ in JobRunner.mm) so the decoded size
// never has to be guessed. Returns false on any codec error / runaway size.
bool lzfseRun(const uint8_t *src, size_t srcLen, bool encode, std::string &out) {
    const size_t kMaxOut = 128u << 20;  // SVG slots are far below this
    compression_stream stream{};
    compression_stream_operation op = encode ? COMPRESSION_STREAM_ENCODE : COMPRESSION_STREAM_DECODE;
    if (compression_stream_init(&stream, op, COMPRESSION_LZFSE) != COMPRESSION_STATUS_OK)
        return false;
    std::vector<uint8_t> buf(64 << 10);
    stream.src_ptr = src;
    stream.src_size = srcLen;
    out.clear();
    bool ok = false;
    while (true) {
        stream.dst_ptr = buf.data();
        stream.dst_size = buf.size();
        size_t srcBefore = stream.src_size;
        int st = compression_stream_process(&stream, COMPRESSION_STREAM_FINALIZE);
        size_t written = buf.size() - stream.dst_size;
        if (written) out.append(reinterpret_cast<const char *>(buf.data()), written);
        if (out.size() > kMaxOut) break;
        if (st == COMPRESSION_STATUS_END) { ok = true; break; }
        if (st == COMPRESSION_STATUS_ERROR) break;
        if (written == 0 && stream.src_size == srcBefore) break;  // no progress
    }
    compression_stream_destroy(&stream);
    if (!ok) out.clear();
    return ok;
}

bool lzfseDecode(const std::string &in, std::string &out) {
    return lzfseRun(reinterpret_cast<const uint8_t *>(in.data()), in.size(), false, out);
}
bool lzfseEncode(const std::string &in, std::string &out) {
    return lzfseRun(reinterpret_cast<const uint8_t *>(in.data()), in.size(), true, out);
}

// ---------------------------------------------------------------- one .car

struct FileStats {
    long slots = 0;
    long baked = 0;
    long skipped = 0;
    bool changed = false;
};

// Rewrites slots in `work` (same length as `orig`). Throws only on
// allocation failure; per-slot problems just skip that slot.
void processCarBytes(const std::string &orig, std::string &work, FileStats &st) {
    size_t cursor = 0;
    while (true) {
        size_t off = orig.find("bvxn", cursor);
        if (off == std::string::npos) break;
        size_t endMark = orig.find("bvx$", off + 4);
        st.slots++;
        if (endMark == std::string::npos) { st.skipped++; break; }
        size_t slotLen = endMark + 4 - off;
        std::string comp = orig.substr(off, slotLen);

        std::string dec;
        if (!lzfseDecode(comp, dec)) {
            // Possibly a stray "bvxn" inside raw rendition data rather than
            // a real slot: rescan from just past it (Python finditer does
            // the same). A successfully decoded slot is consumed whole.
            st.skipped++;
            cursor = off + 4;
            continue;
        }
        cursor = endMark + 4;

        // Python decodes UTF-8 strictly; non-UTF-8 / non-SVG slots (other
        // compressed rendition kinds) are left alone.
        bool utf8 = [[NSString alloc] initWithBytes:dec.data()
                                             length:dec.size()
                                           encoding:NSUTF8StringEncoding] != nil;
        if (!utf8 || dec.find("<svg") == std::string::npos) { st.skipped++; continue; }

        std::string baked, enc;
        bool chosen = false;
        if (dec.find("-sfsymbols-") != std::string::npos) {
            for (int prec = 4; prec >= 0 && !chosen; prec--) {
                if (!bakeSvg(dec, prec, baked)) break;  // parse failure
                if (lzfseEncode(baked, enc) && enc.size() <= slotLen) chosen = true;
            }
        } else {
            std::string stripped;
            if (stripPlain(dec, stripped) && stripped != dec) {
                if (lzfseEncode(stripped, enc) && enc.size() <= slotLen) {
                    baked = stripped;
                    chosen = true;
                } else {
                    std::string shrunk = stripComments(stripped);
                    if (shrunk != stripped && lzfseEncode(shrunk, enc) &&
                        enc.size() <= slotLen) {
                        baked = shrunk;
                        chosen = true;
                    }
                }
            }
            // stripped == dec: nothing to fix, keep original bytes.
        }
        if (!chosen) { st.skipped++; continue; }

        // Verify the recompressed slot round-trips before touching the file.
        std::string verify;
        if (!lzfseDecode(enc, verify) || verify != baked) { st.skipped++; continue; }

        std::memcpy(&work[off], enc.data(), enc.size());
        if (enc.size() < slotLen)
            std::memset(&work[off + enc.size()], 0, slotLen - enc.size());
        st.baked++;
        st.changed = true;
    }
}

}  // namespace

NSString *BakeAssetsCarsInApp(NSString *appDir) {
    NSFileManager *fm = NSFileManager.defaultManager;
    BOOL isDir = NO;
    if (!appDir.length || ![fm fileExistsAtPath:appDir isDirectory:&isDir] || !isDir)
        return @"Assets.car 烘焙跳过：应用目录无效";

    NSMutableArray<NSString *> *relPaths = [NSMutableArray array];
    NSDirectoryEnumerator<NSString *> *en = [fm enumeratorAtPath:appDir];
    for (NSString *rel in en) {
        if (![rel.lastPathComponent isEqualToString:@"Assets.car"]) continue;
        if ([en.fileAttributes[NSFileType] isEqualToString:NSFileTypeRegular])
            [relPaths addObject:rel];
    }
    [relPaths sortUsingSelector:@selector(compare:)];

    long totalBaked = 0, totalSkipped = 0;
    long writtenFiles = 0, failedFiles = 0;
    NSMutableArray<NSString *> *detail = [NSMutableArray array];

    for (NSString *rel in relPaths) {
        NSString *path = [appDir stringByAppendingPathComponent:rel];
        FileStats st;
        BOOL ok = NO;
        @try {
            try {
                NSData *data = [NSData dataWithContentsOfFile:path];
                if (data) {
                    std::string orig(reinterpret_cast<const char *>(data.bytes), data.length);
                    std::string work = orig;
                    processCarBytes(orig, work, st);
                    if (!st.changed) {
                        ok = YES;  // nothing to write back
                    } else if (work.size() == orig.size()) {
                        struct stat sb {};
                        mode_t mode = (stat(path.fileSystemRepresentation, &sb) == 0)
                                          ? (sb.st_mode & 07777) : 0644;
                        NSData *outData = [NSData dataWithBytes:work.data() length:work.size()];
                        if ([outData writeToFile:path atomically:YES]) {
                            chmod(path.fileSystemRepresentation, mode);
                            writtenFiles++;
                            ok = YES;
                        }
                    }
                }
            } catch (...) {
                ok = NO;  // this file is not written back; others continue
            }
        } @catch (NSException *) {
            ok = NO;
        }
        if (ok) {
            totalBaked += st.baked;
            totalSkipped += st.skipped;
        } else {
            failedFiles++;
            totalSkipped += st.slots;  // none of its slots were persisted
            st.baked = 0;
        }
        if (st.slots > 0 || !ok)
            [detail addObject:[NSString stringWithFormat:@"%@(烘焙%ld/跳过%ld%@)",
                               rel, st.baked, ok ? st.skipped : st.slots,
                               ok ? @"" : @"/写回失败"]];
    }

    NSString *summary = [NSString stringWithFormat:
        @"Assets.car %lu 个文件（写回 %ld 个，失败 %ld 个），SVG 槽位烘焙 %ld 个，"
        @"跳过 %ld 个（塞不回原槽/解析失败/无改动/非 SVG）",
        (unsigned long)relPaths.count, writtenFiles, failedFiles, totalBaked, totalSkipped];
    if (detail.count)
        summary = [summary stringByAppendingFormat:@"；明细：%@",
                   [detail componentsJoinedByString:@", "]];
    return summary;
}

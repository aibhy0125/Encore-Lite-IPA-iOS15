#pragma once
#include <string>
#include <vector>
#include <cstdint>

namespace zipio {

// Extract entries under `prefix` (entry full path preserved) into destRoot.
// Validates sizes, CRC32, paths, symlinks and free space.
void extractPrefix(const std::string &zipPath, const std::string &prefix, const std::string &destRoot);

// Verify output IPA against staged .app directory: exact file list + CRC32 + sizes.
void verifyIpa(const std::string &ipaPath, const std::string &appRoot);

std::string sha256Hex(const std::string &filePath);

} // namespace zipio

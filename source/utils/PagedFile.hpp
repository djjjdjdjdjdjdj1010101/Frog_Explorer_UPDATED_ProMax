#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

class PagedFile {
 public:
  static constexpr size_t kPageSize = 4096;  // 4 KB window

  static bool readPage(const std::string &path, uint64_t pageIndex,
                       std::vector<uint8_t> &outBytes, uint64_t &outTotalSize,
                       std::string &outError);

  static bool writeAtOffset(const std::string &path, uint64_t offset,
                            const std::vector<uint8_t> &bytes,
                            std::string &outError);

  static bool replaceRange(const std::string &path, uint64_t offset,
                           size_t oldLength, const std::vector<uint8_t> &newBytes,
                           std::string &outError);

  static bool looksLikeText(const std::string &path,
                            const std::vector<uint8_t> &sampleBytes);
};
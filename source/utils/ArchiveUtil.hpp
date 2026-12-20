#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>

struct ArchiveResult {
  bool success = false;
  bool cancelled = false;
  uint32_t filesExtracted = 0;
  std::string errorMessage;
};

class ArchiveUtil {
 public:
  static bool isSupportedArchive(const std::string &path);
  static ArchiveResult unpack(
      const std::string &archivePath, const std::string &toPath,
      const std::atomic<bool> &cancelRequested,
      const std::function<void(uint64_t, uint64_t)> &progressCb);
};
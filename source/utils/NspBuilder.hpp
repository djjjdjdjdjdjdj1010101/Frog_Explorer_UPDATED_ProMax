#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "KeySet.hpp"

struct NroMetadata {
  bool validNro = false;
  bool hasAset = false;
  bool hasEmbeddedNacp = false;
  bool hasEmbeddedIcon = false;

  std::string title;
  std::string author;
  std::string version;
  std::vector<uint8_t> nacpRaw;  // 0x4000 bytes when present
  std::vector<uint8_t> iconJpg;
};

struct ForwarderConfig {
  std::string nroPath;
  std::string nroArgv;
  std::string outputNspPath;
  std::string title;
  std::string author;
  std::string version;
  uint64_t titleId = 0;
  std::string keysPath = "sdmc:/switch/prod.keys";
  std::string exefsMainPath;
  std::string exefsNpdmPath;
  std::vector<uint8_t> baseNacp;
  std::vector<uint8_t> iconJpg;
};

struct ForwarderBuildResult {
  bool success = false;
  bool cancelled = false;
  std::string outputPath;
  std::string summary;
  std::string errorMessage;
};

class NspBuilder {
 public:
  static bool parseNroMetadata(const std::string &nroPath,
                               NroMetadata &outMeta, std::string &outError);

  static uint64_t deriveDefaultTitleId(const std::string &nroPath);

  static bool findForwarderExefs(std::string &outMainPath,
                                 std::string &outNpdmPath);

  static bool loadFallbackIcon(std::vector<uint8_t> &outJpg);

  static ForwarderBuildResult buildNsp(
      const ForwarderConfig &cfg, const SwitchKeySet &keys,
      const std::atomic<bool> &cancelRequested,
      const std::function<void(int)> &progressPercentCb);
};
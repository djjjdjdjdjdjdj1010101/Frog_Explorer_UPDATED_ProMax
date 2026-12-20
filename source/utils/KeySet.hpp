#pragma once

#include <array>
#include <cstdint>
#include <string>

struct SwitchKeySet {
  bool loaded = false;
  bool hasHeaderKey = false;
  std::array<uint8_t, 32> headerKey{};

  static constexpr size_t kMaxKeyGen = 32;
  std::array<bool, kMaxKeyGen> hasKeyAreaKeyApp{};
  std::array<std::array<uint8_t, 16>, kMaxKeyGen> keyAreaKeyApp{};

  int selectedKeyGen = -1;

  bool loadFromFile(const std::string &path, std::string &outError);
  bool hasRequiredForwarderKeys(std::string &outMissing) const;
};
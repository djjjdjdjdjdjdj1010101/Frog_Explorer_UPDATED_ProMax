#include "KeySet.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <fstream>
#include <sstream>

#include "PathUtil.hpp"

namespace {

std::string trimAscii(std::string s) {
  auto isWs = [](unsigned char c) { return std::isspace(c) != 0; };
  while (!s.empty() && isWs(static_cast<unsigned char>(s.front()))) {
    s.erase(s.begin());
  }
  while (!s.empty() && isWs(static_cast<unsigned char>(s.back()))) {
    s.pop_back();
  }
  return s;
}

std::string toLowerAscii(std::string s) {
  std::transform(s.begin(), s.end(), s.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return s;
}

bool parseHexBytes(const std::string &hex, uint8_t *out, size_t expectedLen) {
  if (hex.size() != expectedLen * 2) return false;
  for (size_t i = 0; i < expectedLen; i++) {
    char c1 = hex[i * 2];
    char c2 = hex[i * 2 + 1];
    if (!std::isxdigit(static_cast<unsigned char>(c1)) ||
        !std::isxdigit(static_cast<unsigned char>(c2))) {
      return false;
    }
    unsigned int val = 0;
    sscanf(hex.c_str() + i * 2, "%2x", &val);
    out[i] = static_cast<uint8_t>(val & 0xFF);
  }
  return true;
}

}  // namespace

bool SwitchKeySet::loadFromFile(const std::string &path,
                                std::string &outError) {
  *this = SwitchKeySet{};

  std::string normPath = PathUtil::normalizeSdmcPath(path);
  std::ifstream file(normPath);
  if (!file.is_open()) {
    outError = "Missing key file: " + normPath +
               "\nDump your console keys using Lockpick_RCM.";
    return false;
  }

  std::string line;
  while (std::getline(file, line)) {
    size_t commentPos = line.find('#');
    if (commentPos != std::string::npos) line.resize(commentPos);
    commentPos = line.find(';');
    if (commentPos != std::string::npos) line.resize(commentPos);

    size_t eqPos = line.find('=');
    if (eqPos == std::string::npos) continue;

    std::string keyName = toLowerAscii(trimAscii(line.substr(0, eqPos)));
    std::string hexVal = trimAscii(line.substr(eqPos + 1));

    if (keyName == "header_key") {
      if (parseHexBytes(hexVal, this->headerKey.data(),
                        this->headerKey.size())) {
        this->hasHeaderKey = true;
      }
    } else if (keyName.rfind("key_area_key_application_", 0) == 0) {
      std::string idxStr =
          keyName.substr(std::string("key_area_key_application_").size());
      if (idxStr.size() == 2 &&
          std::isxdigit(static_cast<unsigned char>(idxStr[0])) &&
          std::isxdigit(static_cast<unsigned char>(idxStr[1]))) {
        unsigned int idx = 0;
        sscanf(idxStr.c_str(), "%2x", &idx);
        if (idx < kMaxKeyGen) {
          if (parseHexBytes(hexVal, this->keyAreaKeyApp[idx].data(), 16)) {
            this->hasKeyAreaKeyApp[idx] = true;
          }
        }
      }
    }
  }

  // Prefer key_area_key_application_00 for maximum firmware compatibility;
  // otherwise pick lowest available generation.
  for (size_t i = 0; i < kMaxKeyGen; i++) {
    if (this->hasKeyAreaKeyApp[i]) {
      this->selectedKeyGen = static_cast<int>(i);
      break;
    }
  }

  std::string missing;
  if (!hasRequiredForwarderKeys(missing)) {
    outError = "Incomplete keys in " + normPath + ":\n" + missing;
    return false;
  }

  this->loaded = true;
  return true;
}

bool SwitchKeySet::hasRequiredForwarderKeys(std::string &outMissing) const {
  outMissing.clear();
  if (!this->hasHeaderKey) {
    outMissing += "- header_key\n";
  }
  if (this->selectedKeyGen < 0) {
    outMissing += "- key_area_key_application_00 (or any _XX)\n";
  }
  return outMissing.empty();
}
#pragma once

#include <string>
#include <switch.h>

inline void printToEmu(const std::string &str) {
  svcOutputDebugString(str.c_str(), str.size());
}
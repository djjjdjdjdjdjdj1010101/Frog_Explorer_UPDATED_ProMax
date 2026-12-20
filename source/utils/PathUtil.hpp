#pragma once

#include <string>

class PathUtil {
 public:
  static std::string normalizeSdmcPath(const std::string &path);
  static bool isRoot(const std::string &path);
  static std::string parentPath(const std::string &path);
  static std::string joinPath(const std::string &base,
                              const std::string &child);
  static bool isValidFilename(const std::string &name);
  static std::string sanitizeFilename(const std::string &name);
  static bool sanitizeArchiveEntryPath(const char *rawPath,
                                       std::string &outRelativePath);
};
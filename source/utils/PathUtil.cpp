#include "PathUtil.hpp"

#include <algorithm>
#include <sstream>
#include <vector>

namespace {

bool isIllegalFatChar(unsigned char c) {
  if (c < 0x20) return true;
  switch (c) {
    case ':':
    case '*':
    case '?':
    case '"':
    case '<':
    case '>':
    case '|':
      return true;
    default:
      return false;
  }
}

std::string sanitizeSegment(const std::string &seg) {
  std::string out;
  out.reserve(seg.size());
  for (unsigned char c : seg) {
    out.push_back(isIllegalFatChar(c) ? '_' : static_cast<char>(c));
  }
  while (!out.empty() && (out.back() == ' ' || out.back() == '.')) {
    out.pop_back();
  }
  return out;
}

}  // namespace

std::string PathUtil::normalizeSdmcPath(const std::string &path) {
  if (path.empty() || path == "/" || path == "sdmc:" || path == "sdmc:/") {
    return "sdmc:/";
  }

  std::string work = path;
  std::replace(work.begin(), work.end(), '\\', '/');

  const std::string prefix = "sdmc:";
  if (work.compare(0, prefix.size(), prefix) == 0) {
    work = work.substr(prefix.size());
  }

  std::string collapsed;
  collapsed.reserve(work.size());
  bool prevSlash = false;
  for (char c : work) {
    if (c == '/') {
      if (!prevSlash) {
        collapsed.push_back('/');
        prevSlash = true;
      }
    } else {
      collapsed.push_back(c);
      prevSlash = false;
    }
  }

  if (collapsed.empty() || collapsed == "/") {
    return "sdmc:/";
  }
  if (collapsed.front() != '/') {
    collapsed.insert(collapsed.begin(), '/');
  }
  while (collapsed.size() > 1 && collapsed.back() == '/') {
    collapsed.pop_back();
  }

  return "sdmc:" + collapsed;
}

bool PathUtil::isRoot(const std::string &path) {
  return normalizeSdmcPath(path) == "sdmc:/";
}

std::string PathUtil::parentPath(const std::string &path) {
  std::string norm = normalizeSdmcPath(path);
  if (norm == "sdmc:/") {
    return "sdmc:/";
  }
  size_t slash = norm.find_last_of('/');
  if (slash == std::string::npos || slash <= 5) {
    return "sdmc:/";
  }
  return norm.substr(0, slash);
}

std::string PathUtil::joinPath(const std::string &base,
                               const std::string &child) {
  std::string normBase = normalizeSdmcPath(base);
  std::string cleanChild = child;
  std::replace(cleanChild.begin(), cleanChild.end(), '\\', '/');
  while (!cleanChild.empty() && cleanChild.front() == '/') {
    cleanChild.erase(cleanChild.begin());
  }
  if (cleanChild.empty()) {
    return normBase;
  }
  if (normBase == "sdmc:/") {
    return normalizeSdmcPath(normBase + cleanChild);
  }
  return normalizeSdmcPath(normBase + "/" + cleanChild);
}

bool PathUtil::isValidFilename(const std::string &name) {
  if (name.empty() || name == "." || name == "..") {
    return false;
  }
  for (unsigned char c : name) {
    if (c == '/' || c == '\\' || isIllegalFatChar(c)) {
      return false;
    }
  }
  return true;
}

std::string PathUtil::sanitizeFilename(const std::string &name) {
  std::string clean = sanitizeSegment(name);
  std::replace(clean.begin(), clean.end(), '/', '_');
  std::replace(clean.begin(), clean.end(), '\\', '_');
  if (clean.empty() || clean == "." || clean == "..") {
    return "extracted";
  }
  return clean;
}

bool PathUtil::sanitizeArchiveEntryPath(const char *rawPath,
                                        std::string &outRelativePath) {
  if (!rawPath || rawPath[0] == '\0') {
    return false;
  }

  std::string work(rawPath);
  std::replace(work.begin(), work.end(), '\\', '/');

  // Strip Windows drive letter (e.g., "C:/") or "sdmc:/"
  if (work.size() >= 2 && work[1] == ':') {
    work = work.substr(2);
  } else if (work.compare(0, 5, "sdmc:") == 0) {
    work = work.substr(5);
  }

  std::vector<std::string> parts;
  std::stringstream ss(work);
  std::string token;
  while (std::getline(ss, token, '/')) {
    if (token.empty() || token == ".") {
      continue;
    }
    if (token == "..") {
      return false;  // Reject path traversal (Zip-Slip)
    }
    std::string clean = sanitizeSegment(token);
    if (clean.empty() || clean == "." || clean == "..") {
      return false;
    }
    parts.push_back(clean);
  }

  if (parts.empty()) {
    return false;
  }

  outRelativePath.clear();
  for (size_t i = 0; i < parts.size(); ++i) {
    if (i > 0) outRelativePath.push_back('/');
    outRelativePath += parts[i];
  }
  return true;
}
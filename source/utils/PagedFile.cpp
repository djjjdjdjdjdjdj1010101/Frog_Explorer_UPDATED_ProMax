#include "PagedFile.hpp"

#include <sys/stat.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <memory>

#include "PathUtil.hpp"

namespace fs = std::filesystem;

namespace {

constexpr size_t kSpliceBufferSize = 64 * 1024;  // 64 KB streaming splice buffer

struct FileCloser {
  void operator()(FILE *fp) const {
    if (fp) {
      fclose(fp);
    }
  }
};

std::string toLowerAscii(std::string s) {
  std::transform(s.begin(), s.end(), s.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return s;
}

bool streamCopyBytes(FILE *src, FILE *dst, uint64_t byteCount, uint8_t *buf,
                     size_t bufSize, std::string &outError) {
  uint64_t remaining = byteCount;
  while (remaining > 0) {
    size_t chunk = static_cast<size_t>(std::min<uint64_t>(remaining, bufSize));
    size_t nRead = fread(buf, 1, chunk, src);
    if (nRead != chunk) {
      outError = ferror(src) ? ("Read error: " + std::string(strerror(errno)))
                             : "Unexpected end of file while splicing.";
      return false;
    }
    size_t nWritten = fwrite(buf, 1, nRead, dst);
    if (nWritten != nRead) {
      outError = "Write error: " + std::string(strerror(errno));
      return false;
    }
    remaining -= nRead;
  }
  return true;
}

}  // namespace

bool PagedFile::readPage(const std::string &path, uint64_t pageIndex,
                         std::vector<uint8_t> &outBytes,
                         uint64_t &outTotalSize, std::string &outError) {
  outBytes.clear();
  outTotalSize = 0;

  const std::string normPath = PathUtil::normalizeSdmcPath(path);
  struct stat st {};
  if (stat(normPath.c_str(), &st) != 0) {
    outError = "Cannot stat file: " + std::string(strerror(errno));
    return false;
  }
  if (S_ISDIR(st.st_mode)) {
    outError = "Path is a directory.";
    return false;
  }

  outTotalSize = (st.st_size > 0) ? static_cast<uint64_t>(st.st_size) : 0ULL;
  if (outTotalSize == 0) {
    return true;
  }

  const uint64_t maxPage = (outTotalSize - 1ULL) / kPageSize;
  const uint64_t clampedPage = std::min(pageIndex, maxPage);
  const uint64_t offset = clampedPage * kPageSize;
  const size_t toRead =
      static_cast<size_t>(std::min<uint64_t>(kPageSize, outTotalSize - offset));

  std::unique_ptr<FILE, FileCloser> fp(fopen(normPath.c_str(), "rb"));
  if (!fp) {
    outError = "Failed to open file: " + std::string(strerror(errno));
    return false;
  }

  if (fseek(fp.get(), static_cast<long>(offset), SEEK_SET) != 0) {
    outError = "Seek failed: " + std::string(strerror(errno));
    return false;
  }

  outBytes.resize(toRead);
  const size_t nRead = fread(outBytes.data(), 1, toRead, fp.get());
  if (ferror(fp.get())) {
    outBytes.clear();
    outError = "Read failed: " + std::string(strerror(errno));
    return false;
  }
  outBytes.resize(nRead);
  return true;
}

bool PagedFile::writeAtOffset(const std::string &path, uint64_t offset,
                              const std::vector<uint8_t> &bytes,
                              std::string &outError) {
  if (bytes.empty()) {
    return true;
  }

  const std::string normPath = PathUtil::normalizeSdmcPath(path);
  std::unique_ptr<FILE, FileCloser> fp(fopen(normPath.c_str(), "r+b"));
  if (!fp) {
    outError = "Failed to open file for writing: " + std::string(strerror(errno));
    return false;
  }

  if (fseek(fp.get(), static_cast<long>(offset), SEEK_SET) != 0) {
    outError = "Seek failed: " + std::string(strerror(errno));
    return false;
  }

  const size_t nWritten = fwrite(bytes.data(), 1, bytes.size(), fp.get());
  if (nWritten != bytes.size()) {
    outError = "Write failed: " + std::string(strerror(errno));
    return false;
  }

  if (fflush(fp.get()) != 0) {
    outError = "Flush failed: " + std::string(strerror(errno));
    return false;
  }
  return true;
}

bool PagedFile::replaceRange(const std::string &path, uint64_t offset,
                             size_t oldLength,
                             const std::vector<uint8_t> &newBytes,
                             std::string &outError) {
  const std::string normPath = PathUtil::normalizeSdmcPath(path);

  struct stat st {};
  if (stat(normPath.c_str(), &st) != 0) {
    outError = "Cannot stat file: " + std::string(strerror(errno));
    return false;
  }
  const uint64_t totalSize =
      (st.st_size > 0) ? static_cast<uint64_t>(st.st_size) : 0ULL;

  if (offset > totalSize) {
    outError = "Write offset is beyond end of file.";
    return false;
  }
  const uint64_t clampedOldLen =
      std::min<uint64_t>(oldLength, totalSize - offset);

  // Fast path: empty file append or same-length in-place patch
  if (totalSize == 0 && offset == 0) {
    std::unique_ptr<FILE, FileCloser> fp(fopen(normPath.c_str(), "wb"));
    if (!fp) {
      outError = "Failed to open file for writing: " + std::string(strerror(errno));
      return false;
    }
    if (!newBytes.empty()) {
      if (fwrite(newBytes.data(), 1, newBytes.size(), fp.get()) !=
          newBytes.size()) {
        outError = "Write failed: " + std::string(strerror(errno));
        return false;
      }
    }
    if (fflush(fp.get()) != 0) {
      outError = "Flush failed: " + std::string(strerror(errno));
      return false;
    }
    return true;
  }

  if (newBytes.size() == clampedOldLen) {
    return writeAtOffset(normPath, offset, newBytes, outError);
  }

  // Streaming splice via 64 KB fixed heap buffer (OOM-safe for any file size)
  const std::string tmpPath = normPath + ".frog_tmp";
  std::unique_ptr<uint8_t[]> buf(new (std::nothrow) uint8_t[kSpliceBufferSize]);
  if (!buf) {
    outError = "Out of memory allocating splice buffer.";
    return false;
  }

  {
    std::unique_ptr<FILE, FileCloser> src(fopen(normPath.c_str(), "rb"));
    if (!src) {
      outError = "Failed to open source file: " + std::string(strerror(errno));
      return false;
    }
    std::unique_ptr<FILE, FileCloser> dst(fopen(tmpPath.c_str(), "wb"));
    if (!dst) {
      outError = "Failed to create temporary file: " + std::string(strerror(errno));
      return false;
    }

    if (!streamCopyBytes(src.get(), dst.get(), offset, buf.get(),
                         kSpliceBufferSize, outError)) {
      dst.reset();
      std::error_code rmEc;
      fs::remove(tmpPath, rmEc);
      return false;
    }

    if (!newBytes.empty()) {
      if (fwrite(newBytes.data(), 1, newBytes.size(), dst.get()) !=
          newBytes.size()) {
        outError = "Write failed: " + std::string(strerror(errno));
        dst.reset();
        std::error_code rmEc;
        fs::remove(tmpPath, rmEc);
        return false;
      }
    }

    const uint64_t tailOffset = offset + clampedOldLen;
    if (tailOffset < totalSize) {
      if (fseek(src.get(), static_cast<long>(tailOffset), SEEK_SET) != 0) {
        outError = "Seek failed: " + std::string(strerror(errno));
        dst.reset();
        std::error_code rmEc;
        fs::remove(tmpPath, rmEc);
        return false;
      }
      if (!streamCopyBytes(src.get(), dst.get(), totalSize - tailOffset,
                           buf.get(), kSpliceBufferSize, outError)) {
        dst.reset();
        std::error_code rmEc;
        fs::remove(tmpPath, rmEc);
        return false;
      }
    }

    if (fflush(dst.get()) != 0) {
      outError = "Flush failed: " + std::string(strerror(errno));
      dst.reset();
      std::error_code rmEc;
      fs::remove(tmpPath, rmEc);
      return false;
    }
  }

  std::error_code ec;
  fs::rename(tmpPath, normPath, ec);
  if (ec) {
    // Some FAT32 devoptabs reject rename over existing destination
    std::error_code rmEc;
    fs::remove(normPath, rmEc);
    if (!rmEc) {
      ec.clear();
      fs::rename(tmpPath, normPath, ec);
    }
    if (ec) {
      outError = "Failed to replace file: " + ec.message();
      fs::remove(tmpPath, rmEc);
      return false;
    }
  }

  return true;
}

bool PagedFile::looksLikeText(const std::string &path,
                              const std::vector<uint8_t> &sampleBytes) {
  const std::string ext = toLowerAscii(fs::path(path).extension().string());
  if (ext == ".nro" || ext == ".bin" || ext == ".nacp" || ext == ".nca" ||
      ext == ".nsp" || ext == ".xci" || ext == ".zip" || ext == ".7z" ||
      ext == ".rar" || ext == ".tar" || ext == ".png" || ext == ".jpg" ||
      ext == ".jpeg" || ext == ".elf" || ext == ".nso" || ext == ".npdm" ||
      ext == ".dat" || ext == ".sav") {
    return false;
  }
  if (ext == ".txt" || ext == ".ini" || ext == ".cfg" || ext == ".conf" ||
      ext == ".json" || ext == ".log" || ext == ".md" || ext == ".xml" ||
      ext == ".toml" || ext == ".yaml" || ext == ".yml" || ext == ".csv" ||
      ext == ".c" || ext == ".cpp" || ext == ".h" || ext == ".hpp" ||
      ext == ".py" || ext == ".sh" || ext == ".mk") {
    return true;
  }

  if (sampleBytes.empty()) {
    return true;
  }

  size_t nonPrintable = 0;
  for (uint8_t b : sampleBytes) {
    if (b == 0x00) return false;
    if (b < 0x20 && b != '\n' && b != '\r' && b != '\t') {
      nonPrintable++;
    }
  }
  return (nonPrintable * 20) < sampleBytes.size();
}
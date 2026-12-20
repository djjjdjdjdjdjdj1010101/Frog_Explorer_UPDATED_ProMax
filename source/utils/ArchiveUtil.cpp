#include "ArchiveUtil.hpp"

#include <archive.h>
#include <archive_entry.h>
#include <sys/stat.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <memory>

#include "Emulator.hpp"
#include "PathUtil.hpp"

namespace fs = std::filesystem;

namespace {

constexpr size_t kStreamBufferSize = 128 * 1024;  // 128 KB fixed heap buffer

struct ArchiveReadDeleter {
  void operator()(struct archive *a) const {
    if (a) {
      archive_read_close(a);
      archive_read_free(a);
    }
  }
};

struct FileCloser {
  void operator()(FILE *fp) const {
    if (fp) {
      fclose(fp);
    }
  }
};

bool createDirectoriesRecursive(const std::string &dirPath) {
  std::string norm = PathUtil::normalizeSdmcPath(dirPath);
  if (norm == "sdmc:/") return true;
  std::error_code ec;
  if (fs::is_directory(norm, ec)) return true;
  if (fs::create_directories(norm, ec)) return true;
  return fs::is_directory(norm, ec);
}

std::string toLowerAscii(std::string s) {
  std::transform(s.begin(), s.end(), s.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return s;
}

}  // namespace

bool ArchiveUtil::isSupportedArchive(const std::string &path) {
  std::string ext = toLowerAscii(fs::path(path).extension().string());
  return ext == ".zip" || ext == ".7z" || ext == ".tar" || ext == ".rar" ||
         ext == ".gz" || ext == ".bz2" || ext == ".xz";
}

ArchiveResult ArchiveUtil::unpack(
    const std::string &archivePath, const std::string &toPath,
    const std::atomic<bool> &cancelRequested,
    const std::function<void(uint64_t, uint64_t)> &progressCb) {
  ArchiveResult result;

  std::string normArchive = PathUtil::normalizeSdmcPath(archivePath);
  std::string normDest = PathUtil::normalizeSdmcPath(toPath);

  struct stat st {};
  if (stat(normArchive.c_str(), &st) != 0 || st.st_size <= 0) {
    result.errorMessage = "Archive file is empty or unreadable.";
    return result;
  }
  const uint64_t totalArchiveBytes = static_cast<uint64_t>(st.st_size);

  if (!createDirectoriesRecursive(normDest)) {
    result.errorMessage = "Failed to create destination folder: " + normDest;
    return result;
  }

  std::unique_ptr<struct archive, ArchiveReadDeleter> a(archive_read_new());
  if (!a) {
    result.errorMessage = "Failed to allocate libarchive reader.";
    return result;
  }

  archive_read_support_filter_all(a.get());
  archive_read_support_format_all(a.get());

  if (archive_read_open_filename(a.get(), normArchive.c_str(),
                                 kStreamBufferSize) != ARCHIVE_OK) {
    const char *err = archive_error_string(a.get());
    result.errorMessage = err ? err : "Failed to open archive.";
    return result;
  }

  std::unique_ptr<uint8_t[]> buffer(new (std::nothrow) uint8_t[kStreamBufferSize]);
  if (!buffer) {
    result.errorMessage = "Out of memory allocating stream buffer.";
    return result;
  }

  struct archive_entry *entry = nullptr;
  for (;;) {
    if (cancelRequested.load()) {
      result.cancelled = true;
      return result;
    }

    int r = archive_read_next_header(a.get(), &entry);
    if (r == ARCHIVE_EOF) {
      break;
    }
    if (r < ARCHIVE_OK) {
      const char *err = archive_error_string(a.get());
      if (err) printToEmu(std::string("Archive header warning/error: ") + err);
    }
    if (r < ARCHIVE_WARN) {
      const char *err = archive_error_string(a.get());
      result.errorMessage = err ? err : "Corrupt or unsupported archive header.";
      return result;
    }

    std::string relPath;
    if (!PathUtil::sanitizeArchiveEntryPath(archive_entry_pathname(entry),
                                            relPath)) {
      // Skip unsafe (e.g. "../") or empty entries
      archive_read_data_skip(a.get());
      continue;
    }

    const std::string fullOutputPath = PathUtil::joinPath(normDest, relPath);
    const auto fileType = archive_entry_filetype(entry);

    if (fileType == AE_IFDIR) {
      if (!createDirectoriesRecursive(fullOutputPath)) {
        result.errorMessage = "Failed to create directory: " + relPath;
        return result;
      }
      continue;
    }

    if (fileType == AE_IFLNK) {
      // FAT32/exFAT on sdmc:/ does not support POSIX symlinks
      archive_read_data_skip(a.get());
      continue;
    }

    if (fileType != AE_IFREG) {
      archive_read_data_skip(a.get());
      continue;
    }

    const std::string parentDir = PathUtil::parentPath(fullOutputPath);
    if (!createDirectoriesRecursive(parentDir)) {
      result.errorMessage = "Failed to create parent directory for: " + relPath;
      return result;
    }

    std::unique_ptr<FILE, FileCloser> outFile(
        fopen(fullOutputPath.c_str(), "wb"));
    if (!outFile) {
      result.errorMessage =
          "Failed to write " + relPath + ": " + strerror(errno);
      return result;
    }

    for (;;) {
      if (cancelRequested.load()) {
        result.cancelled = true;
        return result;
      }

      la_ssize_t bytesRead =
          archive_read_data(a.get(), buffer.get(), kStreamBufferSize);
      if (bytesRead < 0) {
        const char *err = archive_error_string(a.get());
        result.errorMessage =
            err ? err : ("Decompression failed on: " + relPath);
        return result;
      }
      if (bytesRead == 0) {
        break;
      }

      size_t written = fwrite(buffer.get(), 1, static_cast<size_t>(bytesRead),
                              outFile.get());
      if (written != static_cast<size_t>(bytesRead)) {
        result.errorMessage =
            "Write failed on " + relPath + " (" + strerror(errno) + ")";
        return result;
      }

      if (progressCb) {
        la_int64_t compBytes = archive_filter_bytes(a.get(), -1);
        uint64_t done =
            compBytes > 0 ? static_cast<uint64_t>(compBytes) : 0ULL;
        if (done > totalArchiveBytes) done = totalArchiveBytes;
        progressCb(done, totalArchiveBytes);
      }
    }

    fflush(outFile.get());
    outFile.reset();
    result.filesExtracted++;

    if (progressCb) {
      la_int64_t compBytes = archive_filter_bytes(a.get(), -1);
      uint64_t done = compBytes > 0 ? static_cast<uint64_t>(compBytes) : 0ULL;
      if (done > totalArchiveBytes) done = totalArchiveBytes;
      progressCb(done, totalArchiveBytes);
    }
  }

  if (progressCb) {
    progressCb(totalArchiveBytes, totalArchiveBytes);
  }
  result.success = true;
  return result;
}
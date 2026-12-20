#include "FileEditorPage.hpp"

#include <borealis/swkbd.hpp>
#include <cctype>
#include <cinttypes>
#include <cstdio>
#include <filesystem>
#include <memory>
#include <stdexcept>
#include <vector>

#include "../utils/PagedFile.hpp"
#include "../utils/PathUtil.hpp"

namespace fs = std::filesystem;

namespace {

constexpr size_t kHexBytesPerRow = 8;
constexpr size_t kMaxTextWrapWidth = 64;

template <typename... Args>
std::string formatStr(const std::string &fmt, Args... args) {
  int size = snprintf(nullptr, 0, fmt.c_str(), args...) + 1;
  if (size <= 0) {
    return "";
  }
  std::unique_ptr<char[]> buf(new char[static_cast<size_t>(size)]);
  snprintf(buf.get(), static_cast<size_t>(size), fmt.c_str(), args...);
  return std::string(buf.get(), buf.get() + size - 1);
}

void showErrorDialog(const std::string &msg) {
  brls::Dialog *dialog = new brls::Dialog(msg);
  dialog->addButton("Continue", [dialog](brls::View *v) { dialog->close(); });
  dialog->open();
}

std::string sanitizeForDisplay(const uint8_t *data, size_t len) {
  std::string out;
  out.reserve(len);
  size_t i = 0;
  while (i < len) {
    uint8_t c = data[i];
    if (c == '\t') {
      out += "  ";
      i++;
    } else if (c >= 0x20 && c <= 0x7E) {
      out.push_back(static_cast<char>(c));
      i++;
    } else if ((c & 0xE0) == 0xC0 && i + 1 < len &&
               (data[i + 1] & 0xC0) == 0x80) {
      out.push_back(static_cast<char>(c));
      out.push_back(static_cast<char>(data[i + 1]));
      i += 2;
    } else if ((c & 0xF0) == 0xE0 && i + 2 < len &&
               (data[i + 1] & 0xC0) == 0x80 &&
               (data[i + 2] & 0xC0) == 0x80) {
      out.push_back(static_cast<char>(c));
      out.push_back(static_cast<char>(data[i + 1]));
      out.push_back(static_cast<char>(data[i + 2]));
      i += 3;
    } else if ((c & 0xF8) == 0xF0 && i + 3 < len &&
               (data[i + 1] & 0xC0) == 0x80 &&
               (data[i + 2] & 0xC0) == 0x80 &&
               (data[i + 3] & 0xC0) == 0x80) {
      out.push_back(static_cast<char>(c));
      out.push_back(static_cast<char>(data[i + 1]));
      out.push_back(static_cast<char>(data[i + 2]));
      out.push_back(static_cast<char>(data[i + 3]));
      i += 4;
    } else {
      out.push_back('.');
      i++;
    }
  }
  return out;
}

std::string formatHexRow(uint64_t rowOffset, const uint8_t *bytes, size_t count) {
  std::string line = formatStr("%08" PRIX64 ": ", rowOffset);
  for (size_t i = 0; i < kHexBytesPerRow; i++) {
    if (i < count) {
      line += formatStr("%02X ", bytes[i]);
    } else {
      line += "   ";
    }
    if (i == 3) line += " ";
  }
  line += "| ";
  for (size_t i = 0; i < count; i++) {
    uint8_t b = bytes[i];
    line.push_back((b >= 0x20 && b <= 0x7E) ? static_cast<char>(b) : '.');
  }
  return line;
}

std::string formatHexInputString(const uint8_t *bytes, size_t count) {
  std::string out;
  for (size_t i = 0; i < count; i++) {
    if (i > 0) out.push_back(' ');
    out += formatStr("%02X", bytes[i]);
  }
  return out;
}

bool parseHexString(const std::string &input, size_t expectedCount,
                    std::vector<uint8_t> &outBytes, std::string &outError) {
  std::string nibbles;
  nibbles.reserve(input.size());
  for (unsigned char c : input) {
    if (std::isspace(c)) continue;
    if (!std::isxdigit(c)) {
      outError = "Invalid hex character. Use only 0-9, A-F, and spaces.";
      return false;
    }
    nibbles.push_back(static_cast<char>(c));
  }

  if (nibbles.empty() || (nibbles.size() % 2) != 0) {
    outError = "Hex input must have an even number of hex digits.";
    return false;
  }

  const size_t parsedCount = nibbles.size() / 2;
  if (parsedCount != expectedCount) {
    outError = formatStr("Expected exactly %zu bytes (%zu hex digits), got %zu bytes.",
                         expectedCount, expectedCount * 2, parsedCount);
    return false;
  }

  outBytes.clear();
  outBytes.reserve(parsedCount);
  for (size_t i = 0; i < nibbles.size(); i += 2) {
    unsigned int val = 0;
    sscanf(nibbles.c_str() + i, "%2x", &val);
    outBytes.push_back(static_cast<uint8_t>(val & 0xFF));
  }
  return true;
}

bool parseOffsetString(const std::string &input, uint64_t &outOffset) {
  std::string trimmed;
  for (unsigned char c : input) {
    if (!std::isspace(c)) trimmed.push_back(static_cast<char>(c));
  }
  if (trimmed.empty()) return false;

  int base = 10;
  if (trimmed.size() > 2 && trimmed[0] == '0' &&
      (trimmed[1] == 'x' || trimmed[1] == 'X')) {
    base = 16;
  } else {
    for (unsigned char c : trimmed) {
      if ((c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
        base = 16;
        break;
      }
    }
  }

  char *endPtr = nullptr;
  unsigned long long parsed = std::strtoull(trimmed.c_str(), &endPtr, base);
  if (endPtr == trimmed.c_str() || *endPtr != '\0') {
    return false;
  }
  outOffset = static_cast<uint64_t>(parsed);
  return true;
}

struct TextLineSlice {
  uint64_t fileOffset = 0;
  size_t byteLength = 0;
  bool hasCR = false;
  bool hasLF = false;
  std::string rawEditable;
  std::string displayText;
};

std::vector<TextLineSlice> splitTextWindow(const std::vector<uint8_t> &bytes,
                                           uint64_t baseOffset) {
  std::vector<TextLineSlice> lines;
  if (bytes.empty()) return lines;

  size_t pos = 0;
  while (pos < bytes.size()) {
    size_t lineStart = pos;
    size_t contentEnd = pos;
    bool hasCR = false;
    bool hasLF = false;

    while (contentEnd < bytes.size() && bytes[contentEnd] != '\n' &&
           (contentEnd - lineStart) < kMaxTextWrapWidth) {
      contentEnd++;
    }

    size_t nextPos = contentEnd;
    if (nextPos < bytes.size() && bytes[nextPos] == '\n') {
      hasLF = true;
      nextPos++;
    }

    size_t textEnd = contentEnd;
    if (hasLF && textEnd > lineStart && bytes[textEnd - 1] == '\r') {
      hasCR = true;
      textEnd--;
    }

    TextLineSlice slice;
    slice.fileOffset = baseOffset + lineStart;
    slice.byteLength = nextPos - lineStart;
    slice.hasCR = hasCR;
    slice.hasLF = hasLF;
    slice.rawEditable = sanitizeForDisplay(bytes.data() + lineStart,
                                           textEnd - lineStart);
    slice.displayText = slice.rawEditable;
    if (slice.displayText.empty()) {
      slice.displayText = " ";
    }
    lines.push_back(std::move(slice));
    pos = nextPos;
  }

  return lines;
}

class FileEditorList : public brls::List {
 private:
  brls::AppletFrame *frame;
  std::string filePath;
  std::string fileName;
  bool hexMode = false;
  uint64_t currentPage = 0;
  uint64_t totalSize = 0;
  std::vector<uint8_t> pageBytes;

  uint64_t getTotalPages() const {
    if (this->totalSize == 0) return 1;
    return (this->totalSize + PagedFile::kPageSize - 1ULL) /
           PagedFile::kPageSize;
  }

  void goToPage(uint64_t targetPage, size_t focusRowIndex = 0) {
    const uint64_t totalPages = getTotalPages();
    if (targetPage >= totalPages) {
      targetPage = totalPages - 1;
    }
    this->currentPage = targetPage;
    reloadPage(focusRowIndex);
  }

  void openJumpOffsetSwkbd() {
    std::string initHex = formatStr("0x%" PRIX64,
                                    this->currentPage * PagedFile::kPageSize);
    brls::Swkbd::openForText(
        [this](std::string text) {
          uint64_t targetOffset = 0;
          if (!parseOffsetString(text, targetOffset)) {
            showErrorDialog(
                "Invalid offset. Enter decimal (e.g. 4096) or hex (e.g. 0x1000).");
            return;
          }
          if (this->totalSize > 0 && targetOffset >= this->totalSize) {
            targetOffset = this->totalSize - 1;
          } else if (this->totalSize == 0) {
            targetOffset = 0;
          }
          uint64_t targetPage = targetOffset / PagedFile::kPageSize;
          goToPage(targetPage, 0);
        },
        "Jump to byte offset (hex or decimal)",
        formatStr("File size: %" PRIu64 " bytes (0x%" PRIX64 ")",
                  this->totalSize, this->totalSize),
        32, initHex);
  }

  void reloadPage(size_t preferredFocusIndex = 0) {
    std::string err;
    if (!PagedFile::readPage(this->filePath, this->currentPage, this->pageBytes,
                             this->totalSize, err)) {
      showErrorDialog(err);
      return;
    }

    const uint64_t totalPages = getTotalPages();
    if (this->currentPage >= totalPages) {
      this->currentPage = totalPages - 1;
    }

    const uint64_t startOffset = this->currentPage * PagedFile::kPageSize;
    const uint64_t endOffset =
        this->pageBytes.empty()
            ? startOffset
            : startOffset + static_cast<uint64_t>(this->pageBytes.size() - 1);

    this->frame->setTitle(formatStr("%s: %s [%" PRIu64 "/%" PRIu64 "]",
                                    this->hexMode ? "Hex" : "Text",
                                    this->fileName.c_str(),
                                    this->currentPage + 1, totalPages));

    this->clear(false);

    std::string headerText =
        this->pageBytes.empty()
            ? formatStr("%s | Empty file (0 B)",
                        this->hexMode ? "HEX" : "TEXT")
            : formatStr("%s | 0x%" PRIX64 "-0x%" PRIX64 " (%zu B) | Total: %" PRIu64 " B",
                        this->hexMode ? "HEX" : "TEXT", startOffset, endOffset,
                        this->pageBytes.size(), this->totalSize);
    this->addView(new brls::Header(headerText, false));

    // Navigation & mode controls inside list
    if (totalPages > 1) {
      brls::ListItem *prevItem = new brls::ListItem(
          this->currentPage > 0
              ? formatStr("[< Prev 4 KB Page (Page %" PRIu64 ")]",
                          this->currentPage)
              : "[< Prev 4 KB Page (At start)]");
      prevItem->getClickEvent()->subscribe([this](brls::View *v) {
        if (this->currentPage > 0) {
          goToPage(this->currentPage - 1, 0);
        }
      });
      this->addView(prevItem);

      brls::ListItem *nextItem = new brls::ListItem(
          (this->currentPage + 1 < totalPages)
              ? formatStr("[Next 4 KB Page > (Page %" PRIu64 "/%" PRIu64 ")]",
                          this->currentPage + 2, totalPages)
              : "[Next 4 KB Page > (At end)]");
      nextItem->getClickEvent()->subscribe([this, totalPages](brls::View *v) {
        if (this->currentPage + 1 < totalPages) {
          goToPage(this->currentPage + 1, 0);
        }
      });
      this->addView(nextItem);

      brls::ListItem *jumpItem =
          new brls::ListItem("[Jump to Byte Offset...]");
      jumpItem->getClickEvent()->subscribe(
          [this](brls::View *v) { openJumpOffsetSwkbd(); });
      this->addView(jumpItem);
    }

    brls::ListItem *modeItem = new brls::ListItem(
        this->hexMode ? "[Switch to Text Mode]" : "[Switch to Hex Mode]");
    modeItem->getClickEvent()->subscribe([this](brls::View *v) {
      this->hexMode = !this->hexMode;
      reloadPage(0);
    });
    this->addView(modeItem);

    const size_t firstDataViewIndex = this->getViewsCount();

    if (this->pageBytes.empty()) {
      brls::ListItem *emptyItem = new brls::ListItem(
          this->hexMode ? "(Empty file - press A to write initial hex bytes)"
                        : "(Empty file - press A to write text)");
      emptyItem->getClickEvent()->subscribe([this](brls::View *v) {
        if (this->hexMode) {
          brls::Swkbd::openForText(
              [this](std::string text) {
                std::string nibbles;
                for (unsigned char c : text) {
                  if (!std::isspace(c)) nibbles.push_back(static_cast<char>(c));
                }
                if (nibbles.empty() || (nibbles.size() % 2) != 0) {
                  showErrorDialog("Enter an even number of hex digits.");
                  return;
                }
                for (unsigned char c : nibbles) {
                  if (!std::isxdigit(c)) {
                    showErrorDialog("Invalid hex character.");
                    return;
                  }
                }
                std::vector<uint8_t> parsed;
                std::string parseErr;
                if (!parseHexString(text, nibbles.size() / 2, parsed,
                                    parseErr)) {
                  showErrorDialog(parseErr);
                  return;
                }
                std::string wErr;
                if (!PagedFile::replaceRange(this->filePath, 0, 0, parsed,
                                             wErr)) {
                  showErrorDialog(wErr);
                  return;
                }
                reloadPage(0);
              },
              "Write initial hex bytes", "Example: 48 65 6C 6C 6F", 128, "");
        } else {
          brls::Swkbd::openForText(
              [this](std::string text) {
                std::vector<uint8_t> data(text.begin(), text.end());
                data.push_back('\n');
                std::string wErr;
                if (!PagedFile::replaceRange(this->filePath, 0, 0, data, wErr)) {
                  showErrorDialog(wErr);
                  return;
                }
                reloadPage(0);
              },
              "Write first line", "", 512, "");
        }
      });
      this->addView(emptyItem);
    } else if (this->hexMode) {
      for (size_t i = 0; i < this->pageBytes.size(); i += kHexBytesPerRow) {
        const size_t count =
            std::min(kHexBytesPerRow, this->pageBytes.size() - i);
        const uint64_t rowOffset = startOffset + static_cast<uint64_t>(i);
        const std::string rowLabel =
            formatHexRow(rowOffset, this->pageBytes.data() + i, count);
        const std::string initHex =
            formatHexInputString(this->pageBytes.data() + i, count);
        const size_t rowViewIndex = this->getViewsCount();

        brls::ListItem *rowItem = new brls::ListItem(rowLabel);
        rowItem->getClickEvent()->subscribe(
            [this, rowOffset, count, initHex, rowViewIndex](brls::View *v) {
              brls::Swkbd::openForText(
                  [this, rowOffset, count, rowViewIndex](std::string text) {
                    std::vector<uint8_t> newBytes;
                    std::string parseErr;
                    if (!parseHexString(text, count, newBytes, parseErr)) {
                      showErrorDialog(parseErr);
                      return;
                    }
                    std::string writeErr;
                    if (!PagedFile::writeAtOffset(this->filePath, rowOffset,
                                                  newBytes, writeErr)) {
                      showErrorDialog(writeErr);
                      return;
                    }
                    reloadPage(rowViewIndex);
                  },
                  formatStr("Edit %zu hex bytes at 0x%" PRIX64, count,
                            rowOffset),
                  "Spaces optional; byte count must match row", 64, initHex);
            });
        this->addView(rowItem);
      }
    } else {
      const auto lines = splitTextWindow(this->pageBytes, startOffset);
      for (const auto &line : lines) {
        const size_t rowViewIndex = this->getViewsCount();
        brls::ListItem *lineItem = new brls::ListItem(line.displayText);
        lineItem->getClickEvent()->subscribe([this, line,
                                              rowViewIndex](brls::View *v) {
          brls::Swkbd::openForText(
              [this, line, rowViewIndex](std::string text) {
                std::vector<uint8_t> newBytes(text.begin(), text.end());
                if (line.hasCR) newBytes.push_back('\r');
                if (line.hasLF) newBytes.push_back('\n');

                std::string writeErr;
                if (!PagedFile::replaceRange(this->filePath, line.fileOffset,
                                             line.byteLength, newBytes,
                                             writeErr)) {
                  showErrorDialog(writeErr);
                  return;
                }
                reloadPage(rowViewIndex);
              },
              formatStr("Edit text at offset 0x%" PRIX64, line.fileOffset),
              "Line break preserved automatically", 512, line.rawEditable);
        });
        this->addView(lineItem);
      }
    }

    size_t targetFocus = preferredFocusIndex;
    if (targetFocus == 0 || targetFocus >= this->getViewsCount()) {
      targetFocus = (firstDataViewIndex < this->getViewsCount())
                        ? firstDataViewIndex
                        : (this->getViewsCount() > 1 ? 1 : 0);
    }
    if (this->getViewsCount() > targetFocus && this->getChild(targetFocus)) {
      brls::Application::giveFocus(this->getChild(targetFocus));
    }
    willAppear(true);
  }

 public:
  FileEditorList(brls::AppletFrame *frame, const std::string &path,
                 FileEditorPage::Mode initialMode)
      : frame(frame),
        filePath(PathUtil::normalizeSdmcPath(path)),
        fileName(fs::path(this->filePath).filename().string()) {
    std::vector<uint8_t> sample;
    uint64_t sz = 0;
    std::string err;
    PagedFile::readPage(this->filePath, 0, sample, sz, err);

    if (initialMode == FileEditorPage::Mode::HEX) {
      this->hexMode = true;
    } else if (initialMode == FileEditorPage::Mode::TEXT) {
      this->hexMode = false;
    } else {
      this->hexMode = !PagedFile::looksLikeText(this->filePath, sample);
    }

    this->registerAction("Prev Page", brls::Key::L, [this]() {
      if (this->currentPage > 0) {
        goToPage(this->currentPage - 1, 0);
      }
      return true;
    });

    this->registerAction("Next Page", brls::Key::X, [this]() {
      if (this->currentPage + 1 < getTotalPages()) {
        goToPage(this->currentPage + 1, 0);
      }
      return true;
    });

    this->registerAction("Hex / Text", brls::Key::Y, [this]() {
      this->hexMode = !this->hexMode;
      reloadPage(0);
      return true;
    });

    reloadPage(0);
  }
};

}  // namespace

void FileEditorPage::open(const std::string &filePath, Mode initialMode) {
  std::string normPath = PathUtil::normalizeSdmcPath(filePath);
  std::error_code ec;
  if (!fs::is_regular_file(normPath, ec) || ec) {
    showErrorDialog("Cannot open file: " + normPath);
    return;
  }

  brls::AppletFrame *frame = new brls::AppletFrame(0, 0);
  FileEditorList *editorList = new FileEditorList(frame, normPath, initialMode);
  frame->setContentView(editorList);
  brls::Application::pushView(frame);
}
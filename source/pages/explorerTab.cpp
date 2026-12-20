#include "ExplorerTab.hpp"

#include <sys/stat.h>
#include <time.h>

#include <algorithm>
#include <borealis/swkbd.hpp>
#include <cctype>
#include <cinttypes>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <memory>
#include <stdexcept>
#include <vector>

#include "../components/StatusCell.hpp"
#include "../utils/ArchiveUtil.hpp"
#include "../utils/Emulator.hpp"
#include "../utils/MainThreadQueue.hpp"
#include "../utils/PathUtil.hpp"
#include "FileEditorPage.hpp"
#include "ForwarderPage.hpp"
#include "MainPage.hpp"

namespace fs = std::filesystem;

namespace {

struct TaskUIState {
  std::atomic<bool> closed{false};
  std::atomic<int> lastPercent{-1};
  brls::ProgressDisplay *prog = nullptr;
  brls::Dialog *dialog = nullptr;
};

bool hasNroExtension(const std::string &path) {
  std::string ext = fs::path(path).extension().string();
  std::transform(ext.begin(), ext.end(), ext.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return ext == ".nro";
}

void copyFile(const std::string &srcPath, const std::string &destPath) {
  std::ifstream src(srcPath, std::ios::binary);
  std::ofstream dest(destPath, std::ios::binary);
  if (!src || !dest) {
    throw std::runtime_error("Failed to open file for copy: " + srcPath);
  }
  dest << src.rdbuf();
  dest.flush();
  if (!dest) {
    throw std::runtime_error("Failed while writing copy: " + destPath);
  }
}

void copyDir(const std::string &srcPath, const std::string &destPath) {
  std::error_code ec;
  fs::create_directories(destPath, ec);
  if (ec) {
    throw std::runtime_error("Failed to create directory: " + destPath);
  }
  for (const auto &entry : fs::directory_iterator(srcPath, ec)) {
    if (ec) break;
    std::string newSrcPath =
        PathUtil::joinPath(srcPath, entry.path().filename().string());
    std::string newDestPath =
        PathUtil::joinPath(destPath, entry.path().filename().string());
    if (entry.is_directory(ec)) {
      copyDir(newSrcPath, newDestPath);
    } else if (entry.is_regular_file(ec)) {
      copyFile(newSrcPath, newDestPath);
    }
  }
}

#define DIM(x) (sizeof(x) / sizeof(*(x)))

static const char *kSizes[] = {"EiB", "PiB", "TiB", "GiB", "MiB", "KiB", "B"};
static const uint64_t kExbibytes =
    1024ULL * 1024ULL * 1024ULL * 1024ULL * 1024ULL * 1024ULL;

std::string calculateSize(uint64_t size) {
  char result[32];
  uint64_t multiplier = kExbibytes;

  for (size_t i = 0; i < DIM(kSizes); i++, multiplier /= 1024) {
    if (size < multiplier) continue;
    if (size % multiplier == 0) {
      snprintf(result, sizeof(result), "%" PRIu64 " %s", size / multiplier,
               kSizes[i]);
    } else {
      snprintf(result, sizeof(result), "%.1f %s",
               static_cast<double>(size) / multiplier, kSizes[i]);
    }
    return std::string(result);
  }
  return "0 B";
}

void getFileSize(const std::string &path, uint64_t &f_size, uint64_t &f_count,
                 uint64_t &d_count) {
  std::error_code ec;
  if (!fs::exists(path, ec) || ec) return;
  if (fs::is_directory(path, ec)) {
    for (const auto &entry : fs::directory_iterator(path, ec)) {
      if (ec) break;
      if (entry.is_regular_file(ec)) {
        uintmax_t sz = entry.file_size(ec);
        if (!ec) f_size += static_cast<uint64_t>(sz);
        f_count++;
      } else if (entry.is_directory(ec)) {
        getFileSize(entry.path().string(), f_size, f_count, d_count);
        d_count++;
      }
    }
  } else if (fs::is_regular_file(path, ec)) {
    uintmax_t sz = fs::file_size(path, ec);
    if (!ec) f_size += static_cast<uint64_t>(sz);
  }
}

std::string getFileType(const std::string &path) {
  std::error_code ec;
  if (!fs::exists(path, ec) || ec) return "Deleted";
  if (fs::is_directory(path, ec)) return "Folder";
  if (fs::is_regular_file(path, ec)) return "File";
  return "Other";
}

template <typename... Args>
std::string string_format(const std::string &format, Args... args) {
  int size = snprintf(nullptr, 0, format.c_str(), args...) + 1;
  if (size <= 0) {
    throw std::runtime_error("Error during formatting.");
  }
  std::unique_ptr<char[]> buf(new char[static_cast<size_t>(size)]);
  snprintf(buf.get(), static_cast<size_t>(size), format.c_str(), args...);
  return std::string(buf.get(), buf.get() + size - 1);
}

std::string timeStampToReadable(const time_t rawtime) {
  struct tm dt {};
  if (!localtime_r(&rawtime, &dt)) {
    return "Unknown";
  }
  char buffer[32];
  if (strftime(buffer, sizeof(buffer), "%Y-%m-%d %H:%M:%S", &dt) == 0) {
    return "Unknown";
  }
  return std::string(buffer);
}

struct DirEntryInfo {
  std::string path;
  std::string name;
  bool isDir = false;
  bool isRegFile = false;
};

std::vector<DirEntryInfo> sortFolderFirst(const std::string &path) {
  std::vector<DirEntryInfo> folders;
  std::vector<DirEntryInfo> files;
  std::error_code ec;

  for (const auto &entry : fs::directory_iterator(path, ec)) {
    if (ec) break;
    DirEntryInfo info;
    info.path = PathUtil::normalizeSdmcPath(entry.path().string());
    info.name = entry.path().filename().string();
    std::error_code entryEc;
    info.isDir = entry.is_directory(entryEc);
    info.isRegFile = entry.is_regular_file(entryEc);
    if (info.isDir) {
      folders.push_back(std::move(info));
    } else if (info.isRegFile || entry.is_symlink(entryEc)) {
      files.push_back(std::move(info));
    }
  }

  auto byName = [](const DirEntryInfo &a, const DirEntryInfo &b) {
    return a.name < b.name;
  };
  std::sort(folders.begin(), folders.end(), byName);
  std::sort(files.begin(), files.end(), byName);
  folders.insert(folders.end(), std::make_move_iterator(files.begin()),
                 std::make_move_iterator(files.end()));
  return folders;
}

}  // namespace

ExplorerTab::ExplorerTab(MainPage *root)
    : root(root),
      cancelFlag(std::make_shared<std::atomic<bool>>(false)),
      uiAlive(std::make_shared<std::atomic<bool>>(true)) {
  this->registerAction("Params", brls::Key::L, [this] {
    brls::AppletFrame *frame = new brls::AppletFrame(0, 0);
    brls::List *paramsList = new brls::List();

    if (!this->root->getBuffer().empty()) {
      brls::ListItem *pasteItem = new brls::ListItem("Paste");
      pasteItem->getClickEvent()->subscribe([this](brls::View *view) {
        if (this->isTaskRunning()) {
          brls::Dialog *busy =
              new brls::Dialog("Another operation is already in progress.");
          busy->addButton("Continue",
                          [busy](brls::View *v) { busy->close(); });
          busy->open();
          return;
        }

        const auto files = this->root->getBuffer();
        const MainPage::BufferType bt = this->root->getBufferType();
        const std::string destDir = this->currentPath;

        brls::Application::popView(brls::ViewAnimation::FADE, [this, files, bt,
                                                               destDir]() {
          this->joinFinishedWorker();
          this->cancelFlag = std::make_shared<std::atomic<bool>>(false);

          brls::ProgressSpinner *prog = new brls::ProgressSpinner();
          brls::Dialog *dialog = new brls::Dialog(prog);
          dialog->setCancelable(false);
          dialog->open();

          auto alive = this->uiAlive;
          auto cancel = this->cancelFlag;

          this->workerThread = std::thread([this, files, bt, destDir, dialog,
                                            alive, cancel]() {
            std::string errorMsg;
            for (const auto &src : files) {
              if (cancel->load()) break;
              try {
                std::string dest = PathUtil::joinPath(
                    destDir, fs::path(src).filename().string());
                if (bt == MainPage::BufferType::COPY) {
                  std::error_code ec;
                  if (fs::is_directory(src, ec)) {
                    copyDir(src, dest);
                  } else {
                    copyFile(src, dest);
                  }
                } else if (bt == MainPage::BufferType::MOVE) {
                  fs::rename(src, dest);
                }
              } catch (const std::exception &e) {
                errorMsg = e.what();
                break;
              }
            }

            MainThreadQueue::post([this, dialog, bt, errorMsg, alive]() {
              if (!alive->load()) return;
              dialog->close([this, bt, errorMsg, alive]() {
                if (!alive->load()) return;
                this->joinFinishedWorker();
                this->setFolder(this->currentPath);
                brls::Application::unblockInputs();
                if (bt == MainPage::BufferType::MOVE && errorMsg.empty()) {
                  this->root->setBufferType(MainPage::BufferType::NONE);
                  this->root->clearBuffer();
                }
                if (!errorMsg.empty()) {
                  brls::Dialog *err = new brls::Dialog(errorMsg);
                  err->addButton("Continue",
                                 [err](brls::View *v) { err->close(); });
                  err->open();
                }
              });
            });
          });
        });
      });
      paramsList->addView(pasteItem);
    }

    brls::ListItem *propertiesItem = new brls::ListItem("Properties");
    propertiesItem->getClickEvent()->subscribe(
        [this](brls::View *view) { openProperties(this->currentPath, true); });
    paramsList->addView(propertiesItem);

    frame->setTitle("Folder params");
    frame->setContentView(paramsList);
    brls::Application::pushView(frame);
    return true;
  });

  this->registerAction("Back", brls::Key::B, [this] {
    if (PathUtil::isRoot(this->currentPath)) {
      return true;
    }
    setFolder(PathUtil::parentPath(this->currentPath), this->currentPath);
    return true;
  });

  setFolder("sdmc:/");
}

ExplorerTab::~ExplorerTab() {
  if (this->uiAlive) {
    this->uiAlive->store(false);
  }
  if (this->cancelFlag) {
    this->cancelFlag->store(true);
  }
  if (this->workerThread.joinable()) {
    this->workerThread.join();
  }
}

bool ExplorerTab::isTaskRunning() { return this->workerThread.joinable(); }

void ExplorerTab::joinFinishedWorker() {
  if (this->workerThread.joinable()) {
    this->workerThread.join();
  }
}

void ExplorerTab::openProperties(std::string path, bool fromFolder) {
  std::string normPath = PathUtil::normalizeSdmcPath(path);
  std::string type = getFileType(normPath);

  brls::AppletFrame *propertiesFrame = new brls::AppletFrame(0, 0);
  brls::List *pList = new brls::List();
  pList->setMargins(50, 400, 0, 400);

  StatusCell *locationCell = new StatusCell(
      "Location",
      fromFolder ? PathUtil::parentPath(this->currentPath) : this->currentPath);

  uint64_t f_size = 0;
  uint64_t f_count = 0;
  uint64_t d_count = 0;

  if (this->selected.size() > 1) {
    for (const auto &item : this->selected) {
      getFileSize(item, f_size, f_count, d_count);
    }
    std::string sizeString = string_format(
        "%s (%" PRIu64 ") %" PRIu64 " files, %" PRIu64 " folders",
        calculateSize(f_size).c_str(), f_size, f_count, d_count);
    StatusCell *sizeCell = new StatusCell("Size", sizeString);
    pList->addView(locationCell);
    pList->addView(sizeCell);
  } else {
    if (this->selected.size() == 1) {
      normPath = this->selected.front();
      type = getFileType(normPath);
    }
    getFileSize(normPath, f_size, f_count, d_count);
    std::string sizeString =
        string_format("%s (%" PRIu64 ")", calculateSize(f_size).c_str(), f_size);
    if (type == "Folder") {
      sizeString += string_format(" %" PRIu64 " files, %" PRIu64 " folders",
                                  f_count, d_count);
    }

    struct stat buff {};
    const bool hasStat = (stat(normPath.c_str(), &buff) == 0);

    StatusCell *typeCell = new StatusCell("Type", type);
    StatusCell *sizeCell = new StatusCell("Size", sizeString);
    StatusCell *ctCell = new StatusCell(
        "Create time", hasStat ? timeStampToReadable(buff.st_ctime) : "Unknown");
    StatusCell *mtCell = new StatusCell(
        "Modified time",
        hasStat ? timeStampToReadable(buff.st_mtime) : "Unknown");
    StatusCell *atCell = new StatusCell(
        "Access time", hasStat ? timeStampToReadable(buff.st_atime) : "Unknown");

    pList->addView(typeCell);
    pList->addView(locationCell);
    pList->addView(sizeCell);
    pList->addView(ctCell);
    pList->addView(mtCell);
    pList->addView(atCell);
  }

  pList->addView(new brls::ListItem(""));
  std::string titlePath = PathUtil::isRoot(normPath)
                              ? "sdmc:/"
                              : fs::path(normPath).filename().string();
  propertiesFrame->setTitle(
      this->selected.size() > 1
          ? string_format("%zu files selected", this->selected.size())
          : titlePath);
  propertiesFrame->setContentView(pList);
  brls::Application::pushView(propertiesFrame);
}

void ExplorerTab::updateFileHint() {
  for (size_t i = 0; i < this->getViewsCount(); i++) {
    auto *item = this->getChild(i);
    if (!item) continue;
    if (!this->selected.empty()) {
      item->updateActionHint(brls::Key::X, "Selected file params");
    } else {
      item->updateActionHint(brls::Key::X, "File params");
    }
  }
}

void ExplorerTab::setFolder(std::string path, std::string previousPath) {
  std::string normPath = PathUtil::normalizeSdmcPath(path);
  std::error_code ec;
  if (!fs::is_directory(normPath, ec) || ec) {
    brls::Dialog *dialog = new brls::Dialog("Cannot open directory: " + normPath);
    dialog->addButton("Continue",
                      [dialog](brls::View *view) { dialog->close(); });
    dialog->open();
    return;
  }

  this->currentPath = normPath;
  this->clear(false);
  this->selected.clear();
  this->updateFileHint();
  this->addView(new brls::Header(
      PathUtil::isRoot(normPath) ? "SD Card (sdmc:/)" : normPath, false));

  if (!PathUtil::isRoot(normPath)) {
    brls::ListItem *backItem = new brls::ListItem("..");
    backItem->setThumbnail("romfs:/folder.png");
    backItem->getClickEvent()->subscribe([this, normPath](brls::View *view) {
      setFolder(PathUtil::parentPath(normPath), normPath);
    });
    this->addView(backItem);
  }

  const auto entries = sortFolderFirst(normPath);
  brls::View *focusTarget = nullptr;
  const std::string prevName =
      previousPath.empty() ? "" : fs::path(previousPath).filename().string();

  for (const auto &entry : entries) {
    brls::ListItem *dialogItem = new brls::ListItem(entry.name);
    const std::string entryPath = entry.path;
    const bool entryIsDir = entry.isDir;
    const bool entryIsRegFile = entry.isRegFile;

    dialogItem->getClickEvent()->subscribe(
        [this, entryPath, entryIsDir, entryIsRegFile](brls::View *view) {
          if (entryIsDir) {
            setFolder(entryPath);
          } else if (entryIsRegFile) {
            FileEditorPage::open(entryPath, FileEditorPage::Mode::AUTO);
          }
        });

    dialogItem->registerAction(
        "File params", brls::Key::X,
        [this, entryPath, entryIsDir, entryIsRegFile]() {
          brls::AppletFrame *frame = new brls::AppletFrame(0, 0);
          brls::List *paramsList = new brls::List();

          if (entryIsRegFile) {
            brls::ListItem *viewTextItem =
                new brls::ListItem("View / Edit (Text)");
            viewTextItem->getClickEvent()->subscribe(
                [entryPath](brls::View *view) {
                  brls::Application::popView(
                      brls::ViewAnimation::FADE, [entryPath]() {
                        FileEditorPage::open(entryPath,
                                             FileEditorPage::Mode::TEXT);
                      });
                });

            brls::ListItem *viewHexItem =
                new brls::ListItem("View / Edit (Hex)");
            viewHexItem->getClickEvent()->subscribe(
                [entryPath](brls::View *view) {
                  brls::Application::popView(
                      brls::ViewAnimation::FADE, [entryPath]() {
                        FileEditorPage::open(entryPath,
                                             FileEditorPage::Mode::HEX);
                      });
                });

            paramsList->addView(viewTextItem);
            paramsList->addView(viewHexItem);

            if (hasNroExtension(entryPath)) {
              brls::ListItem *fwdItem =
                  new brls::ListItem("Create NSP Forwarder...");
              fwdItem->getClickEvent()->subscribe(
                  [entryPath](brls::View *view) {
                    brls::Application::popView(
                        brls::ViewAnimation::FADE,
                        [entryPath]() { ForwarderPage::open(entryPath); });
                  });
              paramsList->addView(fwdItem);
            }
          }

          brls::ListItem *copyItem = new brls::ListItem("Copy");
          copyItem->getClickEvent()->subscribe(
              [this, frame, entryPath](brls::View *view) {
                this->root->clearBuffer();
                if (!this->selected.empty()) {
                  for (const auto &i : this->selected) {
                    this->root->pushToBuffer(i);
                  }
                } else {
                  this->root->pushToBuffer(entryPath);
                }
                this->root->setBufferType(MainPage::BufferType::COPY);
                frame->onCancel();
              });

          brls::ListItem *moveItem = new brls::ListItem("Move");
          moveItem->getClickEvent()->subscribe(
              [this, frame, entryPath](brls::View *view) {
                this->root->clearBuffer();
                if (!this->selected.empty()) {
                  for (const auto &i : this->selected) {
                    this->root->pushToBuffer(i);
                  }
                } else {
                  this->root->pushToBuffer(entryPath);
                }
                this->root->setBufferType(MainPage::BufferType::MOVE);
                frame->onCancel();
              });

          brls::ListItem *removeItem = new brls::ListItem("Remove");
          removeItem->getClickEvent()->subscribe(
              [this, frame, entryPath](brls::View *view) {
                frame->onCancel();
                std::error_code rmEc;
                if (!this->selected.empty()) {
                  for (const auto &i : this->selected) {
                    fs::remove_all(i, rmEc);
                  }
                } else {
                  fs::remove_all(entryPath, rmEc);
                }
                this->setFolder(this->currentPath);
              });

          paramsList->addView(copyItem);
          paramsList->addView(moveItem);

          if (this->selected.empty()) {
            brls::ListItem *renameItem = new brls::ListItem("Rename");
            renameItem->getClickEvent()->subscribe(
                [this, frame, entryPath](brls::View *view) {
                  brls::Swkbd::openForText(
                      [this, frame, entryPath](std::string text) {
                        if (text.empty()) return;
                        if (!PathUtil::isValidFilename(text)) {
                          brls::Dialog *dialog = new brls::Dialog(
                              "Invalid filename. Avoid / \\ : * ? \" < > | "
                              "and '..'");
                          dialog->addButton(
                              "Continue",
                              [dialog](brls::View *v) { dialog->close(); });
                          dialog->open();
                          return;
                        }
                        std::string dstPath = PathUtil::joinPath(
                            PathUtil::parentPath(entryPath), text);
                        if (entryPath != dstPath) {
                          std::error_code rnEc;
                          fs::rename(entryPath, dstPath, rnEc);
                          if (rnEc) {
                            brls::Dialog *dialog =
                                new brls::Dialog(rnEc.message());
                            dialog->addButton(
                                "Continue",
                                [dialog](brls::View *v) { dialog->close(); });
                            dialog->open();
                            return;
                          }
                        }
                        frame->onCancel();
                        this->setFolder(this->currentPath);
                      },
                      "Enter new name", "", 255,
                      fs::path(entryPath).filename().string());
                });
            paramsList->addView(renameItem);
          }

          paramsList->addView(removeItem);

          brls::ListItem *propertiesItem = new brls::ListItem("Properties");
          propertiesItem->getClickEvent()->subscribe(
              [this, entryPath](brls::View *view) {
                openProperties(entryPath, false);
              });
          paramsList->addView(propertiesItem);

          if (!entryIsDir && ArchiveUtil::isSupportedArchive(entryPath)) {
            auto startExtract = [this](const std::string &srcArchive,
                                       const std::string &destDir) {
              if (this->isTaskRunning()) {
                brls::Dialog *busy = new brls::Dialog(
                    "Another operation is already in progress.");
                busy->addButton("Continue",
                                [busy](brls::View *v) { busy->close(); });
                busy->open();
                return;
              }

              brls::Application::popView(
                  brls::ViewAnimation::FADE, [this, srcArchive, destDir]() {
                    this->joinFinishedWorker();
                    this->cancelFlag =
                        std::make_shared<std::atomic<bool>>(false);

                    auto uiState = std::make_shared<TaskUIState>();
                    uiState->prog = new brls::ProgressDisplay();
                    uiState->dialog = new brls::Dialog(uiState->prog);
                    uiState->dialog->setCancelable(false);

                    auto cancel = this->cancelFlag;
                    auto alive = this->uiAlive;

                    uiState->dialog->addButton(
                        "Cancel", [cancel](brls::View *v) {
                          cancel->store(true);
                        });
                    uiState->dialog->open();

                    this->workerThread = std::thread(
                        [this, srcArchive, destDir, uiState, cancel, alive]() {
                          auto progressCb = [uiState, alive](uint64_t done,
                                                             uint64_t total) {
                            int pct = 0;
                            if (total > 0) {
                              pct = static_cast<int>(std::min<uint64_t>(
                                  100, (done * 100ULL) / total));
                            }
                            int prev = uiState->lastPercent.load();
                            if (pct == prev) return;
                            uiState->lastPercent.store(pct);

                            MainThreadQueue::post([uiState, alive, pct]() {
                              if (!alive->load() || uiState->closed.load()) {
                                return;
                              }
                              uiState->prog->setProgress(pct, 100);
                            });
                          };

                          ArchiveResult res = ArchiveUtil::unpack(
                              srcArchive, destDir, *cancel, progressCb);

                          MainThreadQueue::post(
                              [this, uiState, alive, res]() {
                                if (!alive->load()) return;
                                uiState->closed.store(true);
                                uiState->dialog->close([this, alive, res]() {
                                  if (!alive->load()) return;
                                  this->joinFinishedWorker();
                                  this->setFolder(this->currentPath);
                                  brls::Application::unblockInputs();

                                  if (res.cancelled) {
                                    brls::Dialog *msg = new brls::Dialog(
                                        "Extraction cancelled.");
                                    msg->addButton("Continue",
                                                   [msg](brls::View *v) {
                                                     msg->close();
                                                   });
                                    msg->open();
                                  } else if (!res.success) {
                                    brls::Dialog *err = new brls::Dialog(
                                        "Extraction failed:\n" +
                                        res.errorMessage);
                                    err->addButton("Continue",
                                                   [err](brls::View *v) {
                                                     err->close();
                                                   });
                                    err->open();
                                  }
                                });
                              });
                        });
                  });
            };

            brls::ListItem *extractHereItem =
                new brls::ListItem("Extract here");
            extractHereItem->getClickEvent()->subscribe(
                [this, entryPath, startExtract](brls::View *view) {
                  startExtract(entryPath, this->currentPath);
                });

            std::string folderStem = PathUtil::sanitizeFilename(
                fs::path(entryPath).stem().string());
            brls::ListItem *extractToItem = new brls::ListItem(
                string_format("Extract to \"%s\"", folderStem.c_str()));
            extractToItem->getClickEvent()->subscribe(
                [this, entryPath, folderStem, startExtract](brls::View *view) {
                  startExtract(
                      entryPath,
                      PathUtil::joinPath(this->currentPath, folderStem));
                });

            paramsList->addView(extractHereItem);
            paramsList->addView(extractToItem);
          }

          frame->setTitle("File params");
          frame->setContentView(paramsList);
          brls::Application::pushView(frame);
          return true;
        });

    dialogItem->registerAction(
        "Select", brls::Key::Y, [this, dialogItem, entryPath]() {
          auto it = std::find(this->selected.begin(), this->selected.end(),
                              entryPath);
          if (it != this->selected.end()) {
            dialogItem->setChecked(false);
            this->selected.erase(it);
          } else {
            dialogItem->setChecked(true);
            this->selected.push_back(entryPath);
          }
          this->updateFileHint();
          return true;
        });

    if (entryIsDir) {
      dialogItem->setThumbnail("romfs:/folder.png");
    } else if (!entryIsRegFile) {
      dialogItem->setThumbnail("romfs:/folder.png");
    }

    this->addView(dialogItem);
    if (!prevName.empty() && prevName == entry.name) {
      focusTarget = dialogItem;
    }
  }

  if (this->getViewsCount() <= 1) {
    this->addView(new brls::ListItem("(Empty directory)"));
  }

  if (!focusTarget && this->getViewsCount() > 1) {
    focusTarget = this->getChild(1);
  }
  if (focusTarget) {
    brls::Application::giveFocus(focusTarget);
  }
  willAppear(true);
}
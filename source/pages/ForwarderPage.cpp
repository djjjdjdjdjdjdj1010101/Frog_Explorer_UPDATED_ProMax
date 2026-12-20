#include "ForwarderPage.hpp"

#include <atomic>
#include <borealis.hpp>
#include <borealis/swkbd.hpp>
#include <cctype>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <memory>
#include <thread>

#include "../components/StatusCell.hpp"
#include "../utils/KeySet.hpp"
#include "../utils/MainThreadQueue.hpp"
#include "../utils/NspBuilder.hpp"
#include "../utils/PathUtil.hpp"

namespace fs = std::filesystem;

namespace {

void showDialogMsg(const std::string &msg) {
  brls::Dialog *dialog = new brls::Dialog(msg);
  dialog->addButton("Continue", [dialog](brls::View *v) { dialog->close(); });
  dialog->open();
}

bool parseHexTitleId(const std::string &input, uint64_t &outTid) {
  std::string clean;
  for (unsigned char c : input) {
    if (!std::isspace(c)) clean.push_back(static_cast<char>(c));
  }
  if (clean.rfind("0x", 0) == 0 || clean.rfind("0X", 0) == 0) {
    clean = clean.substr(2);
  }
  if (clean.size() != 16) return false;
  for (unsigned char c : clean) {
    if (!std::isxdigit(c)) return false;
  }
  char *endPtr = nullptr;
  unsigned long long val = std::strtoull(clean.c_str(), &endPtr, 16);
  if (endPtr == clean.c_str() || *endPtr != '\0') return false;
  if (val < 0x0100000000000000ULL || val > 0x0FFFFFFFFFFFFFFFULL) {
    return false;
  }
  outTid = static_cast<uint64_t>(val);
  return true;
}

class ForwarderList : public brls::List {
 private:
  brls::AppletFrame *frame;
  ForwarderConfig config;
  SwitchKeySet keySet;
  std::string keyStatusStr;
  bool keysReady = false;
  bool exefsReady = false;
  std::string iconStatusStr;

  std::thread workerThread;
  std::shared_ptr<std::atomic<bool>> cancelFlag;
  std::shared_ptr<std::atomic<bool>> uiAlive;

  std::string defaultOutputPath() const {
    char tidHex[17];
    snprintf(tidHex, sizeof(tidHex), "%016" PRIX64, this->config.titleId);
    std::string safeName = PathUtil::sanitizeFilename(this->config.title);
    return PathUtil::joinPath("sdmc:/switch",
                              safeName + " [" + std::string(tidHex) + "].nsp");
  }

  void rebuildList() {
    this->clear(false);

    this->addView(new brls::Header("NRO Forwarder Prerequisites", false));
    StatusCell *keyCell = new StatusCell(
        "prod.keys (/switch/prod.keys)",
        this->keysReady ? "Loaded" : "Missing / Incomplete");
    keyCell->setValueColor(this->keysReady ? nvgRGB(80, 220, 120)
                                           : nvgRGB(240, 110, 90));
    this->addView(keyCell);

    StatusCell *exefsCell = new StatusCell(
        "Forwarder ExeFS (main + main.npdm)",
        this->exefsReady ? "Ready" : "Missing");
    exefsCell->setValueColor(this->exefsReady ? nvgRGB(80, 220, 120)
                                              : nvgRGB(240, 110, 90));
    this->addView(exefsCell);

    StatusCell *iconCell = new StatusCell("Icon Source", this->iconStatusStr);
    this->addView(iconCell);

    this->addView(new brls::Header("Forwarder Metadata", false));

    brls::ListItem *titleItem =
        new brls::ListItem("Title: " + this->config.title);
    titleItem->getClickEvent()->subscribe([this](brls::View *v) {
      brls::Swkbd::openForText(
          [this](std::string text) {
            if (text.empty()) return;
            this->config.title = text;
            this->config.outputNspPath = defaultOutputPath();
            rebuildList();
          },
          "Enter App Title", "", 64, this->config.title);
    });
    this->addView(titleItem);

    brls::ListItem *authorItem =
        new brls::ListItem("Author: " + this->config.author);
    authorItem->getClickEvent()->subscribe([this](brls::View *v) {
      brls::Swkbd::openForText(
          [this](std::string text) {
            if (text.empty()) return;
            this->config.author = text;
            rebuildList();
          },
          "Enter Author", "", 64, this->config.author);
    });
    this->addView(authorItem);

    brls::ListItem *versionItem =
        new brls::ListItem("Version: " + this->config.version);
    versionItem->getClickEvent()->subscribe([this](brls::View *v) {
      brls::Swkbd::openForText(
          [this](std::string text) {
            if (text.empty()) return;
            this->config.version = text;
            rebuildList();
          },
          "Enter Version", "", 15, this->config.version);
    });
    this->addView(versionItem);

    char tidHex[17];
    snprintf(tidHex, sizeof(tidHex), "%016" PRIX64, this->config.titleId);
    brls::ListItem *tidItem =
        new brls::ListItem("Title ID: " + std::string(tidHex));
    tidItem->getClickEvent()->subscribe([this, tidHex](brls::View *v) {
      brls::Swkbd::openForText(
          [this](std::string text) {
            uint64_t parsed = 0;
            if (!parseHexTitleId(text, parsed)) {
              showDialogMsg(
                  "Invalid Title ID. Enter 16 hex digits between\n"
                  "0100000000000000 and 0FFFFFFFFFFFFFFF.");
              return;
            }
            this->config.titleId = parsed;
            this->config.outputNspPath = defaultOutputPath();
            rebuildList();
          },
          "Enter 16-char Hex Title ID", "Example: 05123456789A0000", 18,
          std::string(tidHex));
    });
    this->addView(tidItem);

    this->addView(new brls::Header(
        "Output: " + this->config.outputNspPath, false));

    brls::ListItem *buildItem =
        new brls::ListItem("Generate NSP Forwarder");
    buildItem->getClickEvent()->subscribe([this](brls::View *v) {
      if (!this->keysReady) {
        showDialogMsg("Cannot generate NSP:\n" + this->keyStatusStr);
        return;
      }
      if (!this->exefsReady) {
        showDialogMsg(
            "Missing forwarder ExeFS stub.\n"
            "Place 'main' and 'main.npdm' in:\n"
            "sdmc:/switch/Frog_Explorer/forwarder/");
        return;
      }
      if (this->workerThread.joinable()) {
        showDialogMsg("NSP build already in progress.");
        return;
      }

      this->cancelFlag = std::make_shared<std::atomic<bool>>(false);
      brls::ProgressDisplay *prog = new brls::ProgressDisplay();
      brls::Dialog *dialog = new brls::Dialog(prog);
      dialog->setCancelable(false);

      auto cancel = this->cancelFlag;
      auto alive = this->uiAlive;
      auto closedFlag = std::make_shared<std::atomic<bool>>(false);
      dialog->addButton("Cancel",
                        [cancel](brls::View *btn) { cancel->store(true); });
      dialog->open();

      ForwarderConfig cfgCopy = this->config;
      SwitchKeySet keysCopy = this->keySet;

      this->workerThread = std::thread(
          [this, cfgCopy, keysCopy, prog, dialog, cancel, alive, closedFlag]() {
            auto progCb = [prog, alive, closedFlag](int pct) {
              MainThreadQueue::post([prog, alive, closedFlag, pct]() {
                if (!alive->load() || closedFlag->load()) return;
                prog->setProgress(pct, 100);
              });
            };

            ForwarderBuildResult res =
                NspBuilder::buildNsp(cfgCopy, keysCopy, *cancel, progCb);

            MainThreadQueue::post([this, dialog, alive, closedFlag, res]() {
              if (!alive->load()) return;
              closedFlag->store(true);
              dialog->close([this, alive, res]() {
                if (!alive->load()) return;
                if (this->workerThread.joinable()) {
                  this->workerThread.join();
                }
                brls::Application::unblockInputs();
                if (res.cancelled) {
                  showDialogMsg("NSP generation cancelled.");
                } else if (res.success) {
                  showDialogMsg("NSP created successfully:\n" +
                                res.outputPath + "\n\n" + res.summary);
                } else {
                  showDialogMsg("NSP build failed:\n" + res.errorMessage);
                }
              });
            });
          });
    });
    this->addView(buildItem);

    if (this->getViewsCount() > 5 && this->getChild(5)) {
      brls::Application::giveFocus(this->getChild(5));
    }
    willAppear(true);
  }

 public:
  ForwarderList(brls::AppletFrame *frame, const std::string &nroPath,
                const NroMetadata &meta)
      : frame(frame),
        cancelFlag(std::make_shared<std::atomic<bool>>(false)),
        uiAlive(std::make_shared<std::atomic<bool>>(true)) {
    this->config.nroPath = PathUtil::normalizeSdmcPath(nroPath);
    this->config.nroArgv = this->config.nroPath;
    this->config.title = meta.title.empty() ? "Homebrew" : meta.title;
    this->config.author = meta.author.empty() ? "Homebrew" : meta.author;
    this->config.version = meta.version.empty() ? "1.0.0" : meta.version;
    this->config.titleId =
        NspBuilder::deriveDefaultTitleId(this->config.nroPath);
    this->config.baseNacp = meta.nacpRaw;

    if (meta.hasEmbeddedIcon && !meta.iconJpg.empty()) {
      this->config.iconJpg = meta.iconJpg;
      this->iconStatusStr =
          "NRO ASET (" + std::to_string(meta.iconJpg.size() / 1024) + " KiB)";
    } else if (NspBuilder::loadFallbackIcon(this->config.iconJpg)) {
      this->iconStatusStr = "Fallback (borealis.jpg)";
    } else {
      this->iconStatusStr = "None";
    }

    this->config.outputNspPath = defaultOutputPath();

    this->keysReady =
        this->keySet.loadFromFile(this->config.keysPath, this->keyStatusStr);
    this->exefsReady = NspBuilder::findForwarderExefs(
        this->config.exefsMainPath, this->config.exefsNpdmPath);

    this->frame->setTitle("Create NSP Forwarder");
    rebuildList();
  }

  ~ForwarderList() override {
    if (this->uiAlive) this->uiAlive->store(false);
    if (this->cancelFlag) this->cancelFlag->store(true);
    if (this->workerThread.joinable()) {
      this->workerThread.join();
    }
  }
};

}  // namespace

void ForwarderPage::open(const std::string &nroPath) {
  NroMetadata meta;
  std::string err;
  if (!NspBuilder::parseNroMetadata(nroPath, meta, err)) {
    showDialogMsg(err);
    return;
  }

  brls::AppletFrame *frame = new brls::AppletFrame(0, 0);
  ForwarderList *list = new ForwarderList(frame, nroPath, meta);
  frame->setContentView(list);
  brls::Application::pushView(frame);
}
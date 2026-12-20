#include "TransferTab.hpp"

#include <borealis/swkbd.hpp>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>

#include "../utils/MainThreadQueue.hpp"

namespace {

std::string formatBytes(uint64_t bytes) {
  char buf[32];
  if (bytes >= 1024ULL * 1024ULL * 1024ULL) {
    snprintf(buf, sizeof(buf), "%.2f GiB",
             static_cast<double>(bytes) / (1024.0 * 1024.0 * 1024.0));
  } else if (bytes >= 1024ULL * 1024ULL) {
    snprintf(buf, sizeof(buf), "%.2f MiB",
             static_cast<double>(bytes) / (1024.0 * 1024.0));
  } else if (bytes >= 1024ULL) {
    snprintf(buf, sizeof(buf), "%.1f KiB",
             static_cast<double>(bytes) / 1024.0);
  } else {
    snprintf(buf, sizeof(buf), "%" PRIu64 " B", bytes);
  }
  return std::string(buf);
}

void showInfoDialog(const std::string &msg) {
  brls::Dialog *dialog = new brls::Dialog(msg);
  dialog->addButton("Continue", [dialog](brls::View *v) { dialog->close(); });
  dialog->open();
}

}  // namespace

TransferTab::TransferTab()
    : uiAlive(std::make_shared<std::atomic<bool>>(true)) {
  rebuildList();
}

TransferTab::~TransferTab() {
  if (this->uiAlive) {
    this->uiAlive->store(false);
  }
  this->ftpServer.stop();
  this->mtpServer.stop();
}

void TransferTab::updateStatusCells() {
  const auto ftpSnap = this->ftpServer.getSnapshot();
  if (this->ftpStatusCell) {
    this->ftpStatusCell->setValue(ftpSnap.statusText);
    if (ftpSnap.running) {
      this->ftpStatusCell->setValueColor(nvgRGB(80, 220, 120));
    } else {
      this->ftpStatusCell->resetValueColor();
    }
  }
  if (this->ftpStatsCell) {
    if (ftpSnap.running) {
      this->ftpStatsCell->setValue(
          "Clients: " + std::to_string(ftpSnap.activeClients) +
          " | Transferred: " + formatBytes(ftpSnap.bytesTransferred));
    } else {
      this->ftpStatsCell->setValue("Idle");
    }
  }

  const auto mtpSnap = this->mtpServer.getSnapshot();
  if (this->mtpStatusCell) {
    this->mtpStatusCell->setValue(mtpSnap.statusText);
    if (mtpSnap.unavailable) {
      this->mtpStatusCell->setValueColor(nvgRGB(240, 110, 90));
    } else if (mtpSnap.usbConfigured) {
      this->mtpStatusCell->setValueColor(nvgRGB(80, 220, 120));
    } else if (mtpSnap.running) {
      this->mtpStatusCell->setValueColor(nvgRGB(240, 200, 80));
    } else {
      this->mtpStatusCell->resetValueColor();
    }
  }
  if (this->mtpStatsCell) {
    if (mtpSnap.running) {
      this->mtpStatsCell->setValue("Transferred: " +
                                   formatBytes(mtpSnap.bytesTransferred));
    } else {
      this->mtpStatsCell->setValue("Idle");
    }
  }
}

void TransferTab::rebuildList() {
  this->clear(false);
  this->ftpStatusCell = nullptr;
  this->ftpStatsCell = nullptr;
  this->mtpStatusCell = nullptr;
  this->mtpStatsCell = nullptr;

  const bool ftpOn = this->ftpServer.isRunning();
  const bool mtpOn = this->mtpServer.isRunning();

  // --- FTP Section ---
  this->addView(new brls::Header("FTP File Server (Wi-Fi / LAN)", false));

  this->ftpStatusCell = new StatusCell("FTP Status", "Stopped");
  this->ftpStatsCell = new StatusCell("FTP Activity", "Idle");
  this->addView(this->ftpStatusCell);
  this->addView(this->ftpStatsCell);

  brls::ListItem *ftpToggleItem = new brls::ListItem(
      ftpOn ? "Stop FTP Server" : "Start FTP Server");
  ftpToggleItem->getClickEvent()->subscribe([this](brls::View *v) {
    if (this->ftpServer.isRunning()) {
      this->ftpServer.stop();
      rebuildList();
      return;
    }

    auto alive = this->uiAlive;
    std::string err;
    bool ok = this->ftpServer.start(
        this->ftpPort, this->ftpUser, this->ftpPass, err,
        [this, alive](const FtpServer::StatusSnapshot &) {
          MainThreadQueue::post([this, alive]() {
            if (!alive->load()) return;
            this->updateStatusCells();
          });
        });

    if (!ok) {
      showInfoDialog("FTP Server failed to start:\n" + err);
    }
    rebuildList();
  });
  this->addView(ftpToggleItem);

  brls::ListItem *ftpPortItem = new brls::ListItem(
      "FTP Port: " + std::to_string(this->ftpPort));
  ftpPortItem->getClickEvent()->subscribe([this](brls::View *v) {
    if (this->ftpServer.isRunning()) {
      showInfoDialog("Stop the FTP server before changing the port.");
      return;
    }
    brls::Swkbd::openForText(
        [this](std::string text) {
          if (text.empty()) return;
          char *endPtr = nullptr;
          long val = std::strtol(text.c_str(), &endPtr, 10);
          if (endPtr == text.c_str() || *endPtr != '\0' || val < 1 ||
              val > 65535) {
            showInfoDialog("Invalid port. Enter a number between 1 and 65535.");
            return;
          }
          this->ftpPort = static_cast<uint16_t>(val);
          rebuildList();
        },
        "Enter FTP Port (default 5000)", "Use >= 1024 on Ryujinx", 10,
        std::to_string(this->ftpPort));
  });
  this->addView(ftpPortItem);

  brls::ListItem *ftpAuthItem = new brls::ListItem(
      this->ftpUser.empty() ? "FTP Credentials: Anonymous"
                            : ("FTP Credentials: User \"" + this->ftpUser + "\""));
  ftpAuthItem->getClickEvent()->subscribe([this](brls::View *v) {
    if (this->ftpServer.isRunning()) {
      showInfoDialog("Stop the FTP server before changing credentials.");
      return;
    }
    if (!this->ftpUser.empty()) {
      this->ftpUser.clear();
      this->ftpPass.clear();
      rebuildList();
      return;
    }
    brls::Swkbd::openForText(
        [this](std::string userText) {
          if (userText.empty()) return;
          brls::Swkbd::openForText(
              [this, userText](std::string passText) {
                this->ftpUser = userText;
                this->ftpPass = passText;
                rebuildList();
              },
              "Enter FTP Password", "", 64, "");
        },
        "Enter FTP Username", "Leave blank or cancel for Anonymous", 64,
        "switch");
  });
  this->addView(ftpAuthItem);

  // --- USB MTP Section ---
  this->addView(new brls::Header("USB MTP Responder (SD Card)", false));

  this->mtpStatusCell = new StatusCell("USB MTP Status", "Stopped");
  this->mtpStatsCell = new StatusCell("USB MTP Activity", "Idle");
  this->addView(this->mtpStatusCell);
  this->addView(this->mtpStatsCell);

  brls::ListItem *mtpToggleItem = new brls::ListItem(
      mtpOn ? "Stop USB MTP Server" : "Start USB MTP Server");
  mtpToggleItem->getClickEvent()->subscribe([this](brls::View *v) {
    if (this->mtpServer.isRunning()) {
      this->mtpServer.stop();
      rebuildList();
      return;
    }

    auto alive = this->uiAlive;
    std::string err;
    bool ok = this->mtpServer.start(
        err, [this, alive](const UsbMtpServer::StatusSnapshot &) {
          MainThreadQueue::post([this, alive]() {
            if (!alive->load()) return;
            this->updateStatusCells();
          });
        });

    if (!ok) {
      showInfoDialog("USB MTP Unavailable:\n" + err);
    }
    rebuildList();
  });
  this->addView(mtpToggleItem);

  updateStatusCells();

  if (this->getViewsCount() > 3 && this->getChild(3)) {
    brls::Application::giveFocus(this->getChild(3));
  }
  willAppear(true);
}
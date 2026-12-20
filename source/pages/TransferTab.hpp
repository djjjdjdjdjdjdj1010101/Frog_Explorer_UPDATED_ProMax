#pragma once

#include <atomic>
#include <borealis.hpp>
#include <cstdint>
#include <memory>
#include <string>

#include "../components/StatusCell.hpp"
#include "../utils/FtpServer.hpp"
#include "../utils/UsbMtpServer.hpp"

class TransferTab : public brls::List {
 public:
  TransferTab();
  ~TransferTab() override;

 private:
  void rebuildList();
  void updateStatusCells();

  FtpServer ftpServer;
  UsbMtpServer mtpServer;

  uint16_t ftpPort = 5000;
  std::string ftpUser;
  std::string ftpPass;

  StatusCell *ftpStatusCell = nullptr;
  StatusCell *ftpStatsCell = nullptr;
  StatusCell *mtpStatusCell = nullptr;
  StatusCell *mtpStatsCell = nullptr;

  std::shared_ptr<std::atomic<bool>> uiAlive;
};
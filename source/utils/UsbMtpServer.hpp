#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <thread>

class UsbMtpServer {
 public:
  struct StatusSnapshot {
    bool running = false;
    bool usbConfigured = false;
    bool unavailable = false;
    uint64_t bytesTransferred = 0;
    std::string statusText = "Stopped";
  };

  using StatusCallback = std::function<void(const StatusSnapshot &)>;

  UsbMtpServer();
  ~UsbMtpServer();

  bool start(std::string &outError, StatusCallback cb = nullptr);
  void stop();

  bool isRunning() const;
  StatusSnapshot getSnapshot() const;

 private:
  void mtpLoop();
  void notifyStatus();

  std::atomic<bool> running{false};
  std::atomic<bool> stopRequested{false};
  std::atomic<bool> usbConfigured{false};
  std::atomic<uint64_t> bytesTransferred{0};

  mutable std::mutex stateMutex;
  StatusSnapshot snapshot;
  StatusCallback statusCallback;

  std::thread workerThread;
};
#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

class FtpServer {
 public:
  struct StatusSnapshot {
    bool running = false;
    uint16_t port = 5000;
    std::string ipAddress = "0.0.0.0";
    uint32_t activeClients = 0;
    uint64_t bytesTransferred = 0;
    std::string statusText = "Stopped";
  };

  using StatusCallback = std::function<void(const StatusSnapshot &)>;

  FtpServer();
  ~FtpServer();

  bool start(uint16_t port, const std::string &username,
             const std::string &password, std::string &outError,
             StatusCallback cb = nullptr);
  void stop();

  bool isRunning() const;
  StatusSnapshot getSnapshot() const;

 private:
  void serverLoop(uint16_t port, std::string username, std::string password);
  void handleClient(int ctrlFd, std::string username, std::string password);
  void notifyStatus();

  std::atomic<bool> running{false};
  std::atomic<bool> stopRequested{false};
  std::atomic<uint32_t> activeClients{0};
  std::atomic<uint64_t> bytesTransferred{0};

  int listenFd = -1;
  bool socketInitialized = false;

  mutable std::mutex stateMutex;
  StatusSnapshot snapshot;
  StatusCallback statusCallback;

  std::thread serverThread;
  std::mutex clientsMutex;
  std::vector<std::thread> clientThreads;
};
#include "FtpServer.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <switch.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cinttypes>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <memory>
#include <sstream>
#include <vector>

#include "PathUtil.hpp"

namespace fs = std::filesystem;

namespace {

constexpr size_t kFtpIoBufferSize = 64 * 1024;  // 64 KB fixed heap buffer
constexpr int kMaxFtpClients = 8;

struct SocketCloser {
  int fd = -1;
  explicit SocketCloser(int s = -1) : fd(s) {}
  ~SocketCloser() { reset(); }
  void reset(int newFd = -1) {
    if (fd >= 0) {
      close(fd);
    }
    fd = newFd;
  }
  int release() {
    int tmp = fd;
    fd = -1;
    return tmp;
  }
};

struct FileCloser {
  void operator()(FILE *fp) const {
    if (fp) fclose(fp);
  }
};

std::string toUpperAscii(std::string s) {
  std::transform(s.begin(), s.end(), s.begin(),
                 [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
  return s;
}

std::string trimCrLf(std::string s) {
  while (!s.empty() && (s.back() == '\r' || s.back() == '\n')) {
    s.pop_back();
  }
  return s;
}

std::string queryDeviceIp() {
  u32 ip = 0;
  Result rc = nifmInitialize(NifmServiceType_User);
  if (R_SUCCEEDED(rc)) {
    Result ipRc = nifmGetCurrentIpAddress(&ip);
    nifmExit();
    if (R_SUCCEEDED(ipRc) && ip != 0) {
      struct in_addr addr {};
      addr.s_addr = ip;
      char buf[INET_ADDRSTRLEN] = {};
      if (inet_ntop(AF_INET, &addr, buf, sizeof(buf))) {
        return std::string(buf);
      }
    }
  }
  return "127.0.0.1";
}

// Resolves FTP virtual path ("/switch/..") cleanly inside virtual root "/"
std::string resolveVirtualPath(const std::string &cwd, const std::string &arg,
                               bool sanitizeLeafForWrite, bool &outValid) {
  outValid = true;
  std::string raw = arg;
  std::replace(raw.begin(), raw.end(), '\\', '/');

  std::string combined;
  if (!raw.empty() && raw.front() == '/') {
    combined = raw;
  } else if (cwd == "/") {
    combined = "/" + raw;
  } else {
    combined = cwd + "/" + raw;
  }

  std::vector<std::string> parts;
  std::stringstream ss(combined);
  std::string seg;
  while (std::getline(ss, seg, '/')) {
    if (seg.empty() || seg == ".") {
      continue;
    }
    if (seg == "..") {
      if (!parts.empty()) parts.pop_back();
      continue;
    }
    if (sanitizeLeafForWrite) {
      if (!PathUtil::isValidFilename(seg)) {
        outValid = false;
        return "/";
      }
    }
    parts.push_back(seg);
  }

  if (parts.empty()) {
    return "/";
  }
  std::string out;
  for (const auto &p : parts) {
    out.push_back('/');
    out += p;
  }
  return out;
}

std::string virtualToSdmc(const std::string &virtualPath) {
  if (virtualPath.empty() || virtualPath == "/") {
    return "sdmc:/";
  }
  return PathUtil::normalizeSdmcPath("sdmc:" + virtualPath);
}

bool sendAll(int fd, const void *data, size_t len,
             const std::atomic<bool> &stopFlag) {
  const uint8_t *ptr = static_cast<const uint8_t *>(data);
  size_t sentTotal = 0;
  int flags = 0;
#ifdef MSG_NOSIGNAL
  flags = MSG_NOSIGNAL;
#endif
  while (sentTotal < len && !stopFlag.load()) {
    struct pollfd pfd {
      fd, POLLOUT, 0
    };
    int pr = poll(&pfd, 1, 100);
    if (pr < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (pr == 0) continue;
    ssize_t n = send(fd, ptr + sentTotal, len - sentTotal, flags);
    if (n <= 0) {
      if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
        continue;
      }
      return false;
    }
    sentTotal += static_cast<size_t>(n);
  }
  return sentTotal == len;
}

bool sendReply(int ctrlFd, const std::string &line,
               const std::atomic<bool> &stopFlag) {
  std::string msg = line + "\r\n";
  return sendAll(ctrlFd, msg.data(), msg.size(), stopFlag);
}

std::string formatUnixListLine(const fs::directory_entry &entry) {
  std::error_code ec;
  bool isDir = entry.is_directory(ec);
  uint64_t size = 0;
  if (!isDir && entry.is_regular_file(ec)) {
    uintmax_t sz = entry.file_size(ec);
    if (!ec) size = static_cast<uint64_t>(sz);
  }

  struct stat st {};
  time_t mtime = time(nullptr);
  if (stat(entry.path().c_str(), &st) == 0) {
    mtime = st.st_mtime;
    if (!isDir && S_ISREG(st.st_mode)) {
      size = static_cast<uint64_t>(st.st_size);
    }
  }

  struct tm tmVal {};
  char timeBuf[32] = "Jan 01 00:00";
  if (localtime_r(&mtime, &tmVal)) {
    strftime(timeBuf, sizeof(timeBuf), "%b %d %H:%M", &tmVal);
  }

  char line[512];
  snprintf(line, sizeof(line),
           "%s 1 switch switch %12" PRIu64 " %s %s\r\n",
           isDir ? "drwxr-xr-x" : "-rw-r--r--", size, timeBuf,
           entry.path().filename().string().c_str());
  return std::string(line);
}

std::string formatMlsdLine(const fs::directory_entry &entry) {
  std::error_code ec;
  bool isDir = entry.is_directory(ec);
  uint64_t size = 0;
  if (!isDir && entry.is_regular_file(ec)) {
    uintmax_t sz = entry.file_size(ec);
    if (!ec) size = static_cast<uint64_t>(sz);
  }

  struct stat st {};
  time_t mtime = time(nullptr);
  if (stat(entry.path().c_str(), &st) == 0) {
    mtime = st.st_mtime;
    if (!isDir && S_ISREG(st.st_mode)) {
      size = static_cast<uint64_t>(st.st_size);
    }
  }

  struct tm tmVal {};
  char modifyBuf[32] = "20200101000000";
  if (gmtime_r(&mtime, &tmVal)) {
    strftime(modifyBuf, sizeof(modifyBuf), "%Y%m%d%H%M%S", &tmVal);
  }

  char line[512];
  snprintf(line, sizeof(line), "type=%s;size=%" PRIu64 ";modify=%s; %s\r\n",
           isDir ? "dir" : "file", size, modifyBuf,
           entry.path().filename().string().c_str());
  return std::string(line);
}

}  // namespace

FtpServer::FtpServer() = default;

FtpServer::~FtpServer() { stop(); }

bool FtpServer::start(uint16_t port, const std::string &username,
                      const std::string &password, std::string &outError,
                      StatusCallback cb) {
  if (this->running.load()) {
    outError = "FTP server is already running.";
    return false;
  }
  stop();

  Result rc = socketInitializeDefault();
  if (R_FAILED(rc)) {
    char errBuf[96];
    snprintf(errBuf, sizeof(errBuf),
             "socketInitializeDefault() failed (0x%08X).", rc);
    outError = errBuf;
    return false;
  }
  this->socketInitialized = true;

  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) {
    outError = "Failed to create TCP socket: " + std::string(strerror(errno));
    socketExit();
    this->socketInitialized = false;
    return false;
  }

  int reuse = 1;
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

  struct sockaddr_in addr {};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_ANY);
  addr.sin_port = htons(port);

  if (bind(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) < 0) {
    outError = "Failed to bind FTP port " + std::to_string(port) + ": " +
               strerror(errno);
    close(fd);
    socketExit();
    this->socketInitialized = false;
    return false;
  }

  if (listen(fd, 8) < 0) {
    outError = "Failed to listen on FTP socket: " + std::string(strerror(errno));
    close(fd);
    socketExit();
    this->socketInitialized = false;
    return false;
  }

  this->listenFd = fd;
  this->stopRequested.store(false);
  this->activeClients.store(0);
  this->bytesTransferred.store(0);
  this->running.store(true);

  std::string ip = queryDeviceIp();
  {
    std::lock_guard<std::mutex> lock(this->stateMutex);
    this->statusCallback = std::move(cb);
    this->snapshot.running = true;
    this->snapshot.port = port;
    this->snapshot.ipAddress = ip;
    this->snapshot.activeClients = 0;
    this->snapshot.bytesTransferred = 0;
    this->snapshot.statusText =
        "Running (" + ip + ":" + std::to_string(port) + ")";
  }
  notifyStatus();

  this->serverThread =
      std::thread(&FtpServer::serverLoop, this, port, username, password);
  return true;
}

void FtpServer::stop() {
  this->stopRequested.store(true);

  if (this->listenFd >= 0) {
    shutdown(this->listenFd, SHUT_RDWR);
    close(this->listenFd);
    this->listenFd = -1;
  }

  if (this->serverThread.joinable()) {
    this->serverThread.join();
  }

  {
    std::lock_guard<std::mutex> lock(this->clientsMutex);
    for (auto &t : this->clientThreads) {
      if (t.joinable()) {
        t.join();
      }
    }
    this->clientThreads.clear();
  }

  if (this->socketInitialized) {
    socketExit();
    this->socketInitialized = false;
  }

  this->running.store(false);
  this->activeClients.store(0);
  {
    std::lock_guard<std::mutex> lock(this->stateMutex);
    this->snapshot.running = false;
    this->snapshot.activeClients = 0;
    this->snapshot.statusText = "Stopped";
  }
  notifyStatus();
}

bool FtpServer::isRunning() const { return this->running.load(); }

FtpServer::StatusSnapshot FtpServer::getSnapshot() const {
  std::lock_guard<std::mutex> lock(this->stateMutex);
  StatusSnapshot copy = this->snapshot;
  copy.running = this->running.load();
  copy.activeClients = this->activeClients.load();
  copy.bytesTransferred = this->bytesTransferred.load();
  return copy;
}

void FtpServer::notifyStatus() {
  StatusCallback cb;
  StatusSnapshot snap;
  {
    std::lock_guard<std::mutex> lock(this->stateMutex);
    cb = this->statusCallback;
    snap = this->snapshot;
    snap.running = this->running.load();
    snap.activeClients = this->activeClients.load();
    snap.bytesTransferred = this->bytesTransferred.load();
  }
  if (cb) {
    cb(snap);
  }
}

void FtpServer::serverLoop(uint16_t port, std::string username,
                           std::string password) {
  (void)port;
  while (!this->stopRequested.load()) {
    int lfd = this->listenFd;
    if (lfd < 0) break;

    struct pollfd pfd {
      lfd, POLLIN, 0
    };
    int pr = poll(&pfd, 1, 100);
    if (pr < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (pr == 0) continue;

    struct sockaddr_in clientAddr {};
    socklen_t clientLen = sizeof(clientAddr);
    int clientFd =
        accept(lfd, reinterpret_cast<struct sockaddr *>(&clientAddr), &clientLen);
    if (clientFd < 0) {
      if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
        continue;
      }
      break;
    }

    if (this->activeClients.load() >= kMaxFtpClients) {
      sendReply(clientFd, "421 Too many connections.", this->stopRequested);
      close(clientFd);
      continue;
    }

    this->activeClients.fetch_add(1);
    notifyStatus();

    std::lock_guard<std::mutex> lock(this->clientsMutex);
    this->clientThreads.emplace_back(&FtpServer::handleClient, this, clientFd,
                                     username, password);
  }
}

void FtpServer::handleClient(int ctrlFd, std::string username,
                             std::string password) {
  SocketCloser ctrlCloser(ctrlFd);
  SocketCloser pasvListenCloser;
  SocketCloser dataCloser;

  bool activeMode = false;
  struct sockaddr_in activeAddr {};
  bool authenticated = username.empty();
  std::string pendingUser;
  std::string cwd = "/";
  std::string renameFromReal;
  uint64_t restOffset = 0;

  auto openDataConnection = [&]() -> int {
    dataCloser.reset();
    if (pasvListenCloser.fd >= 0) {
      struct pollfd pfd {
        pasvListenCloser.fd, POLLIN, 0
      };
      int pr = poll(&pfd, 1, 5000);
      if (pr <= 0) {
        pasvListenCloser.reset();
        return -1;
      }
      struct sockaddr_in peer {};
      socklen_t peerLen = sizeof(peer);
      int dfd = accept(pasvListenCloser.fd,
                       reinterpret_cast<struct sockaddr *>(&peer), &peerLen);
      pasvListenCloser.reset();
      if (dfd >= 0) {
        dataCloser.reset(dfd);
      }
      return dataCloser.fd;
    }
    if (activeMode) {
      int dfd = socket(AF_INET, SOCK_STREAM, 0);
      if (dfd < 0) return -1;
      if (connect(dfd, reinterpret_cast<struct sockaddr *>(&activeAddr),
                  sizeof(activeAddr)) < 0) {
        close(dfd);
        return -1;
      }
      dataCloser.reset(dfd);
      return dataCloser.fd;
    }
    return -1;
  };

  sendReply(ctrlFd, "220 Frog Explorer FTP Server Ready", this->stopRequested);

  std::string recvAccum;
  char readBuf[1024];
  uint64_t lastUiReportBytes = this->bytesTransferred.load();

  while (!this->stopRequested.load()) {
    struct pollfd pfd {
      ctrlFd, POLLIN, 0
    };
    int pr = poll(&pfd, 1, 100);
    if (pr < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (pr == 0) continue;

    ssize_t n = recv(ctrlFd, readBuf, sizeof(readBuf), 0);
    if (n <= 0) {
      break;
    }
    recvAccum.append(readBuf, static_cast<size_t>(n));
    if (recvAccum.size() > 8192) {
      break;
    }

    size_t nlPos = std::string::npos;
    while ((nlPos = recvAccum.find('\n')) != std::string::npos) {
      std::string rawLine = trimCrLf(recvAccum.substr(0, nlPos));
      recvAccum.erase(0, nlPos + 1);
      if (rawLine.empty()) continue;

      std::string cmd;
      std::string arg;
      size_t sp = rawLine.find(' ');
      if (sp == std::string::npos) {
        cmd = toUpperAscii(rawLine);
      } else {
        cmd = toUpperAscii(rawLine.substr(0, sp));
        arg = rawLine.substr(sp + 1);
        while (!arg.empty() && arg.front() == ' ') arg.erase(arg.begin());
      }

      if (cmd == "USER") {
        pendingUser = arg;
        if (username.empty()) {
          authenticated = true;
          sendReply(ctrlFd, "230 Anonymous login ok.", this->stopRequested);
        } else {
          sendReply(ctrlFd, "331 Password required.", this->stopRequested);
        }
      } else if (cmd == "PASS") {
        if (username.empty() ||
            (pendingUser == username && arg == password)) {
          authenticated = true;
          sendReply(ctrlFd, "230 Login successful.", this->stopRequested);
        } else {
          authenticated = false;
          sendReply(ctrlFd, "530 Login incorrect.", this->stopRequested);
        }
      } else if (cmd == "QUIT") {
        sendReply(ctrlFd, "221 Goodbye.", this->stopRequested);
        goto client_done;
      } else if (cmd == "NOOP") {
        sendReply(ctrlFd, "200 NOOP ok.", this->stopRequested);
      } else if (cmd == "SYST") {
        sendReply(ctrlFd, "215 UNIX Type: L8", this->stopRequested);
      } else if (cmd == "FEAT") {
        std::string feat =
            "211-Features:\r\n UTF8\r\n SIZE\r\n MDTM\r\n MLSD\r\n REST STREAM\r\n PASV\r\n EPSV\r\n211 End\r\n";
        sendAll(ctrlFd, feat.data(), feat.size(), this->stopRequested);
      } else if (cmd == "OPTS") {
        sendReply(ctrlFd, "200 Options set.", this->stopRequested);
      } else if (cmd == "TYPE") {
        sendReply(ctrlFd, "200 Type set.", this->stopRequested);
      } else if (!authenticated) {
        sendReply(ctrlFd, "530 Please login with USER and PASS.",
                  this->stopRequested);
      } else if (cmd == "PWD" || cmd == "XPWD") {
        sendReply(ctrlFd, "257 \"" + cwd + "\" is current directory.",
                  this->stopRequested);
      } else if (cmd == "CDUP" || cmd == "XCUP") {
        bool valid = true;
        cwd = resolveVirtualPath(cwd, "..", false, valid);
        sendReply(ctrlFd, "250 Directory changed to " + cwd,
                  this->stopRequested);
      } else if (cmd == "CWD" || cmd == "XCWD") {
        bool valid = true;
        std::string targetVirt = resolveVirtualPath(cwd, arg, false, valid);
        std::string realPath = virtualToSdmc(targetVirt);
        std::error_code ec;
        if (valid && fs::is_directory(realPath, ec)) {
          cwd = targetVirt;
          sendReply(ctrlFd, "250 Directory changed to " + cwd,
                    this->stopRequested);
        } else {
          sendReply(ctrlFd, "550 Failed to change directory.",
                    this->stopRequested);
        }
      } else if (cmd == "PASV" || cmd == "EPSV") {
        pasvListenCloser.reset();
        activeMode = false;

        int dfd = socket(AF_INET, SOCK_STREAM, 0);
        if (dfd < 0) {
          sendReply(ctrlFd, "425 Cannot open passive socket.",
                    this->stopRequested);
          continue;
        }
        struct sockaddr_in bindAddr {};
        bindAddr.sin_family = AF_INET;
        bindAddr.sin_addr.s_addr = htonl(INADDR_ANY);
        bindAddr.sin_port = 0;

        if (bind(dfd, reinterpret_cast<struct sockaddr *>(&bindAddr),
                 sizeof(bindAddr)) < 0 ||
            listen(dfd, 1) < 0) {
          close(dfd);
          sendReply(ctrlFd, "425 Passive bind/listen failed.",
                    this->stopRequested);
          continue;
        }

        struct sockaddr_in actualAddr {};
        socklen_t actualLen = sizeof(actualAddr);
        getsockname(dfd, reinterpret_cast<struct sockaddr *>(&actualAddr),
                    &actualLen);
        uint16_t dataPort = ntohs(actualAddr.sin_port);
        pasvListenCloser.reset(dfd);

        if (cmd == "EPSV") {
          char msg[96];
          snprintf(msg, sizeof(msg),
                   "229 Entering Extended Passive Mode (|||%u|)", dataPort);
          sendReply(ctrlFd, msg, this->stopRequested);
        } else {
          struct sockaddr_in localCtrl {};
          socklen_t localLen = sizeof(localCtrl);
          getsockname(ctrlFd, reinterpret_cast<struct sockaddr *>(&localCtrl),
                      &localLen);
          uint32_t ipNet = localCtrl.sin_addr.s_addr;
          const uint8_t *b = reinterpret_cast<const uint8_t *>(&ipNet);
          char msg[128];
          snprintf(msg, sizeof(msg),
                   "227 Entering Passive Mode (%u,%u,%u,%u,%u,%u)", b[0], b[1],
                   b[2], b[3], (dataPort >> 8) & 0xFF, dataPort & 0xFF);
          sendReply(ctrlFd, msg, this->stopRequested);
        }
      } else if (cmd == "PORT") {
        pasvListenCloser.reset();
        unsigned int h1 = 0, h2 = 0, h3 = 0, h4 = 0, p1 = 0, p2 = 0;
        if (sscanf(arg.c_str(), "%u,%u,%u,%u,%u,%u", &h1, &h2, &h3, &h4, &p1,
                   &p2) == 6) {
          memset(&activeAddr, 0, sizeof(activeAddr));
          activeAddr.sin_family = AF_INET;
          uint8_t ipBytes[4] = {
              static_cast<uint8_t>(h1 & 0xFF), static_cast<uint8_t>(h2 & 0xFF),
              static_cast<uint8_t>(h3 & 0xFF), static_cast<uint8_t>(h4 & 0xFF)};
          memcpy(&activeAddr.sin_addr.s_addr, ipBytes, 4);
          activeAddr.sin_port =
              htons(static_cast<uint16_t>(((p1 & 0xFF) << 8) | (p2 & 0xFF)));
          activeMode = true;
          sendReply(ctrlFd, "200 PORT command successful.",
                    this->stopRequested);
        } else {
          sendReply(ctrlFd, "501 Invalid PORT syntax.", this->stopRequested);
        }
      } else if (cmd == "REST") {
        char *endPtr = nullptr;
        unsigned long long off = std::strtoull(arg.c_str(), &endPtr, 10);
        if (endPtr != arg.c_str() && *endPtr == '\0') {
          restOffset = static_cast<uint64_t>(off);
          sendReply(ctrlFd, "350 Restart position accepted.",
                    this->stopRequested);
        } else {
          sendReply(ctrlFd, "501 Invalid REST offset.", this->stopRequested);
        }
      } else if (cmd == "SIZE") {
        bool valid = true;
        std::string targetVirt = resolveVirtualPath(cwd, arg, false, valid);
        std::string realPath = virtualToSdmc(targetVirt);
        struct stat st {};
        if (valid && stat(realPath.c_str(), &st) == 0 && S_ISREG(st.st_mode)) {
          char msg[64];
          snprintf(msg, sizeof(msg), "213 %" PRIu64,
                   static_cast<uint64_t>(st.st_size));
          sendReply(ctrlFd, msg, this->stopRequested);
        } else {
          sendReply(ctrlFd, "550 File not found.", this->stopRequested);
        }
      } else if (cmd == "MDTM") {
        bool valid = true;
        std::string targetVirt = resolveVirtualPath(cwd, arg, false, valid);
        std::string realPath = virtualToSdmc(targetVirt);
        struct stat st {};
        if (valid && stat(realPath.c_str(), &st) == 0) {
          struct tm tmVal {};
          char tBuf[32] = "20200101000000";
          if (gmtime_r(&st.st_mtime, &tmVal)) {
            strftime(tBuf, sizeof(tBuf), "%Y%m%d%H%M%S", &tmVal);
          }
          sendReply(ctrlFd, std::string("213 ") + tBuf, this->stopRequested);
        } else {
          sendReply(ctrlFd, "550 File not found.", this->stopRequested);
        }
      } else if (cmd == "LIST" || cmd == "NLST" || cmd == "MLSD") {
        std::string targetArg = arg;
        if (!targetArg.empty() && targetArg.front() == '-') {
          // Strip flags like "LIST -la"
          size_t nextSp = targetArg.find(' ');
          targetArg = (nextSp == std::string::npos) ? ""
                                                    : targetArg.substr(nextSp + 1);
        }
        bool valid = true;
        std::string targetVirt =
            resolveVirtualPath(cwd, targetArg, false, valid);
        std::string realPath = virtualToSdmc(targetVirt);
        std::error_code ec;
        if (!valid || !fs::is_directory(realPath, ec)) {
          sendReply(ctrlFd, "550 Not a directory.", this->stopRequested);
          continue;
        }

        sendReply(ctrlFd, "150 Opening data connection.", this->stopRequested);
        int dfd = openDataConnection();
        if (dfd < 0) {
          sendReply(ctrlFd, "425 Can't open data connection.",
                    this->stopRequested);
          continue;
        }

        std::string listing;
        for (const auto &entry : fs::directory_iterator(realPath, ec)) {
          if (ec || this->stopRequested.load()) break;
          if (cmd == "NLST") {
            listing += entry.path().filename().string() + "\r\n";
          } else if (cmd == "MLSD") {
            listing += formatMlsdLine(entry);
          } else {
            listing += formatUnixListLine(entry);
          }
        }
        bool ok = sendAll(dfd, listing.data(), listing.size(),
                          this->stopRequested);
        dataCloser.reset();
        sendReply(ctrlFd,
                  ok ? "226 Transfer complete." : "426 Transfer aborted.",
                  this->stopRequested);
      } else if (cmd == "RETR") {
        bool valid = true;
        std::string targetVirt = resolveVirtualPath(cwd, arg, false, valid);
        std::string realPath = virtualToSdmc(targetVirt);
        std::unique_ptr<FILE, FileCloser> fp(
            valid ? fopen(realPath.c_str(), "rb") : nullptr);
        if (!fp) {
          restOffset = 0;
          sendReply(ctrlFd, "550 Failed to open file.", this->stopRequested);
          continue;
        }
        if (restOffset > 0) {
          fseek(fp.get(), static_cast<long>(restOffset), SEEK_SET);
          restOffset = 0;
        }

        std::unique_ptr<uint8_t[]> buf(
            new (std::nothrow) uint8_t[kFtpIoBufferSize]);
        if (!buf) {
          sendReply(ctrlFd, "451 Out of memory.", this->stopRequested);
          continue;
        }

        sendReply(ctrlFd, "150 Opening binary data connection.",
                  this->stopRequested);
        int dfd = openDataConnection();
        if (dfd < 0) {
          sendReply(ctrlFd, "425 Can't open data connection.",
                    this->stopRequested);
          continue;
        }

        bool transferOk = true;
        while (!this->stopRequested.load()) {
          size_t nRead = fread(buf.get(), 1, kFtpIoBufferSize, fp.get());
          if (nRead > 0) {
            if (!sendAll(dfd, buf.get(), nRead, this->stopRequested)) {
              transferOk = false;
              break;
            }
            uint64_t tot = this->bytesTransferred.fetch_add(nRead) + nRead;
            if (tot - lastUiReportBytes >= 256 * 1024) {
              lastUiReportBytes = tot;
              notifyStatus();
            }
          }
          if (nRead < kFtpIoBufferSize) {
            if (ferror(fp.get())) transferOk = false;
            break;
          }
        }
        dataCloser.reset();
        notifyStatus();
        sendReply(ctrlFd,
                  transferOk ? "226 Transfer complete."
                             : "426 Connection closed; transfer aborted.",
                  this->stopRequested);
      } else if (cmd == "STOR" || cmd == "APPE") {
        bool valid = true;
        std::string targetVirt = resolveVirtualPath(cwd, arg, true, valid);
        if (!valid || targetVirt == "/") {
          restOffset = 0;
          sendReply(ctrlFd, "553 Invalid filename.", this->stopRequested);
          continue;
        }
        std::string realPath = virtualToSdmc(targetVirt);
        const char *mode = (cmd == "APPE") ? "ab" : "wb";
        std::unique_ptr<FILE, FileCloser> fp(fopen(realPath.c_str(), mode));
        restOffset = 0;
        if (!fp) {
          sendReply(ctrlFd, "550 Cannot create file.", this->stopRequested);
          continue;
        }

        std::unique_ptr<uint8_t[]> buf(
            new (std::nothrow) uint8_t[kFtpIoBufferSize]);
        if (!buf) {
          sendReply(ctrlFd, "451 Out of memory.", this->stopRequested);
          continue;
        }

        sendReply(ctrlFd, "150 Ready to receive data.", this->stopRequested);
        int dfd = openDataConnection();
        if (dfd < 0) {
          sendReply(ctrlFd, "425 Can't open data connection.",
                    this->stopRequested);
          continue;
        }

        bool writeOk = true;
        while (!this->stopRequested.load()) {
          struct pollfd dpfd {
            dfd, POLLIN, 0
          };
          int dpr = poll(&dpfd, 1, 100);
          if (dpr < 0) {
            if (errno == EINTR) continue;
            writeOk = false;
            break;
          }
          if (dpr == 0) continue;

          ssize_t nRecv = recv(dfd, buf.get(), kFtpIoBufferSize, 0);
          if (nRecv < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
              continue;
            }
            writeOk = false;
            break;
          }
          if (nRecv == 0) {
            break;
          }
          if (fwrite(buf.get(), 1, static_cast<size_t>(nRecv), fp.get()) !=
              static_cast<size_t>(nRecv)) {
            writeOk = false;
            break;
          }
          uint64_t tot =
              this->bytesTransferred.fetch_add(static_cast<uint64_t>(nRecv)) +
              static_cast<uint64_t>(nRecv);
          if (tot - lastUiReportBytes >= 256 * 1024) {
            lastUiReportBytes = tot;
            notifyStatus();
          }
        }
        fflush(fp.get());
        dataCloser.reset();
        notifyStatus();
        sendReply(ctrlFd,
                  writeOk ? "226 Transfer complete." : "451 Write error.",
                  this->stopRequested);
      } else if (cmd == "MKD" || cmd == "XMKD") {
        bool valid = true;
        std::string targetVirt = resolveVirtualPath(cwd, arg, true, valid);
        std::string realPath = virtualToSdmc(targetVirt);
        std::error_code ec;
        if (valid && targetVirt != "/" && fs::create_directories(realPath, ec)) {
          sendReply(ctrlFd, "257 \"" + targetVirt + "\" created.",
                    this->stopRequested);
        } else {
          sendReply(ctrlFd, "550 Failed to create directory.",
                    this->stopRequested);
        }
      } else if (cmd == "DELE" || cmd == "RMD" || cmd == "XRMD") {
        bool valid = true;
        std::string targetVirt = resolveVirtualPath(cwd, arg, false, valid);
        std::string realPath = virtualToSdmc(targetVirt);
        std::error_code ec;
        if (valid && targetVirt != "/" && fs::exists(realPath, ec)) {
          fs::remove_all(realPath, ec);
          if (!ec) {
            sendReply(ctrlFd, "250 Removed.", this->stopRequested);
          } else {
            sendReply(ctrlFd, "550 Remove failed.", this->stopRequested);
          }
        } else {
          sendReply(ctrlFd, "550 Not found.", this->stopRequested);
        }
      } else if (cmd == "RNFR") {
        bool valid = true;
        std::string targetVirt = resolveVirtualPath(cwd, arg, false, valid);
        std::string realPath = virtualToSdmc(targetVirt);
        std::error_code ec;
        if (valid && targetVirt != "/" && fs::exists(realPath, ec)) {
          renameFromReal = realPath;
          sendReply(ctrlFd, "350 Ready for RNTO.", this->stopRequested);
        } else {
          renameFromReal.clear();
          sendReply(ctrlFd, "550 Source not found.", this->stopRequested);
        }
      } else if (cmd == "RNTO") {
        bool valid = true;
        std::string targetVirt = resolveVirtualPath(cwd, arg, true, valid);
        std::string realDst = virtualToSdmc(targetVirt);
        if (!renameFromReal.empty() && valid && targetVirt != "/") {
          std::error_code ec;
          fs::rename(renameFromReal, realDst, ec);
          renameFromReal.clear();
          if (!ec) {
            sendReply(ctrlFd, "250 Rename successful.", this->stopRequested);
          } else {
            sendReply(ctrlFd, "550 Rename failed.", this->stopRequested);
          }
        } else {
          renameFromReal.clear();
          sendReply(ctrlFd, "503 Bad RNFR/RNTO sequence or invalid name.",
                    this->stopRequested);
        }
      } else if (cmd == "ABOR") {
        dataCloser.reset();
        pasvListenCloser.reset();
        sendReply(ctrlFd, "226 ABOR successful.", this->stopRequested);
      } else {
        sendReply(ctrlFd, "502 Command not implemented.", this->stopRequested);
      }
    }
  }

client_done:
  this->activeClients.fetch_sub(1);
  notifyStatus();
}
#include "UsbMtpServer.hpp"

#include <malloc.h>
#include <switch.h>
#include <sys/stat.h>
#include <sys/statvfs.h>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <memory>
#include <unordered_map>
#include <vector>

#include "PathUtil.hpp"

namespace fs = std::filesystem;

namespace {

constexpr size_t kMtpIoBufSize = 64 * 1024;  // 64 KB 0x1000-aligned DMA buffer
constexpr u32 kMtpStorageId = 0x00010001;
constexpr u32 kMtpRootHandle = 0xFFFFFFFF;

// MTP Container Types
constexpr u16 kTypeCommand = 1;
constexpr u16 kTypeData = 2;
constexpr u16 kTypeResponse = 3;

// MTP Operations
constexpr u16 kOpGetDeviceInfo = 0x1001;
constexpr u16 kOpOpenSession = 0x1002;
constexpr u16 kOpCloseSession = 0x1003;
constexpr u16 kOpGetStorageIDs = 0x1004;
constexpr u16 kOpGetStorageInfo = 0x1005;
constexpr u16 kOpGetNumObjects = 0x1006;
constexpr u16 kOpGetObjectHandles = 0x1007;
constexpr u16 kOpGetObjectInfo = 0x1008;
constexpr u16 kOpGetObject = 0x1009;
constexpr u16 kOpDeleteObject = 0x100B;
constexpr u16 kOpSendObjectInfo = 0x100C;
constexpr u16 kOpSendObject = 0x100D;
constexpr u16 kOpGetPartialObject = 0x101B;

// MTP Responses
constexpr u16 kRespOk = 0x2001;
constexpr u16 kRespGeneralError = 0x2002;
constexpr u16 kRespSessionNotOpen = 0x2003;
constexpr u16 kRespInvalidTransaction = 0x2004;
constexpr u16 kRespOperationNotSupported = 0x2005;
constexpr u16 kRespInvalidObjectHandle = 0x2009;
constexpr u16 kRespAccessDenied = 0x200F;
constexpr u16 kRespInvalidStorageId = 0x2008;
constexpr u16 kRespSessionAlreadyOpen = 0x201E;

// MTP Formats
constexpr u16 kFmtUndefined = 0x3000;
constexpr u16 kFmtAssociation = 0x3001;

struct MtpHeader {
  u32 length;
  u16 type;
  u16 code;
  u32 transId;
} __attribute__((packed));

struct AlignedDeleter {
  void operator()(u8 *ptr) const {
    if (ptr) free(ptr);
  }
};

struct FileCloser {
  void operator()(FILE *fp) const {
    if (fp) fclose(fp);
  }
};

void appendU8(std::vector<u8> &out, u8 v) { out.push_back(v); }
void appendU16(std::vector<u8> &out, u16 v) {
  out.push_back(static_cast<u8>(v & 0xFF));
  out.push_back(static_cast<u8>((v >> 8) & 0xFF));
}
void appendU32(std::vector<u8> &out, u32 v) {
  for (int i = 0; i < 4; i++) {
    out.push_back(static_cast<u8>((v >> (i * 8)) & 0xFF));
  }
}
void appendU64(std::vector<u8> &out, u64 v) {
  for (int i = 0; i < 8; i++) {
    out.push_back(static_cast<u8>((v >> (i * 8)) & 0xFF));
  }
}

void appendMtpString(std::vector<u8> &out, const std::string &asciiUtf8) {
  if (asciiUtf8.empty()) {
    appendU8(out, 0);
    return;
  }
  size_t len = std::min<size_t>(asciiUtf8.size(), 254);
  appendU8(out, static_cast<u8>(len + 1));
  for (size_t i = 0; i < len; i++) {
    appendU16(out, static_cast<u8>(asciiUtf8[i]));
  }
  appendU16(out, 0);
}

std::string readMtpString(const u8 *data, size_t size, size_t &offset) {
  if (offset >= size) return "";
  u8 numChars = data[offset++];
  if (numChars == 0) return "";
  std::string out;
  for (u8 i = 0; i < numChars; i++) {
    if (offset + 2 > size) break;
    u16 ch = static_cast<u16>(data[offset]) |
             (static_cast<u16>(data[offset + 1]) << 8);
    offset += 2;
    if (ch != 0) {
      out.push_back(ch < 128 ? static_cast<char>(ch) : '_');
    }
  }
  return out;
}

u16 readU16(const u8 *p) {
  return static_cast<u16>(p[0]) | (static_cast<u16>(p[1]) << 8);
}

u32 readU32(const u8 *p) {
  return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8) |
         (static_cast<u32>(p[2]) << 16) | (static_cast<u32>(p[3]) << 24);
}

struct UsbDsContext {
  bool initialized = false;
  UsbDsInterface *intf = nullptr;
  UsbDsEndpoint *epIn = nullptr;
  UsbDsEndpoint *epOut = nullptr;
  UsbDsEndpoint *epIrq = nullptr;

  ~UsbDsContext() { cleanup(); }

  void cleanup() {
    if (epIn) {
      usbDsEndpoint_Close(epIn);
      epIn = nullptr;
    }
    if (epOut) {
      usbDsEndpoint_Close(epOut);
      epOut = nullptr;
    }
    if (epIrq) {
      usbDsEndpoint_Close(epIrq);
      epIrq = nullptr;
    }
    if (intf) {
      usbDsInterface_Close(intf);
      intf = nullptr;
    }
    if (initialized) {
      usbDsExit();
      initialized = false;
    }
  }

  Result setup(std::string &outError) {
    if (!hosversionAtLeast(5, 0, 0)) {
      outError = "USB MTP requires Horizon OS 5.0.0 or newer.";
      return MAKERESULT(Module_Libnx, LibnxError_IncompatSysVer);
    }

    Result rc = usbDsInitialize();
    if (R_FAILED(rc)) {
      char buf[160];
      snprintf(buf, sizeof(buf),
               "usbDsInitialize() failed (0x%08X).\n"
               "USB gadget mode is not supported in emulators like Ryujinx.",
               rc);
      outError = buf;
      return rc;
    }
    initialized = true;

    rc = usbDsClearDeviceData();
    if (R_FAILED(rc)) {
      outError = "usbDsClearDeviceData() failed.";
      return rc;
    }

    static const u16 langs[1] = {0x0409};
    rc = usbDsAddUsbLanguageStringDescriptor(nullptr, langs, 1);
    u8 iMan = 0, iProd = 0, iSer = 0;
    if (R_SUCCEEDED(rc)) rc = usbDsAddUsbStringDescriptor(&iMan, "Nintendo");
    if (R_SUCCEEDED(rc)) rc = usbDsAddUsbStringDescriptor(&iProd, "Nintendo Switch");
    if (R_SUCCEEDED(rc)) rc = usbDsAddUsbStringDescriptor(&iSer, "FrogExplorerMTP");
    if (R_FAILED(rc)) {
      outError = "Failed to register USB string descriptors.";
      return rc;
    }

    struct usb_device_descriptor devDesc = {
        .bLength = USB_DT_DEVICE_SIZE,
        .bDescriptorType = USB_DT_DEVICE,
        .bcdUSB = 0x0110,
        .bDeviceClass = 0x00,
        .bDeviceSubClass = 0x00,
        .bDeviceProtocol = 0x00,
        .bMaxPacketSize0 = 0x40,
        .idVendor = 0x057E,
        .idProduct = 0x2000,
        .bcdDevice = 0x0100,
        .iManufacturer = iMan,
        .iProduct = iProd,
        .iSerialNumber = iSer,
        .bNumConfigurations = 0x01,
    };

    rc = usbDsSetUsbDeviceDescriptor(UsbDeviceSpeed_Full, &devDesc);
    if (R_SUCCEEDED(rc)) {
      devDesc.bcdUSB = 0x0200;
      rc = usbDsSetUsbDeviceDescriptor(UsbDeviceSpeed_High, &devDesc);
    }
    if (R_SUCCEEDED(rc)) {
      devDesc.bcdUSB = 0x0300;
      devDesc.bMaxPacketSize0 = 0x09;
      rc = usbDsSetUsbDeviceDescriptor(UsbDeviceSpeed_Super, &devDesc);
    }
    if (R_FAILED(rc)) {
      outError = "Failed to set USB device descriptors.";
      return rc;
    }

    u8 bos[0x16] = {
        0x05, USB_DT_BOS, 0x16, 0x00, 0x02,
        0x07, USB_DT_DEVICE_CAPABILITY, 0x02, 0x02, 0x00, 0x00, 0x00,
        0x0A, USB_DT_DEVICE_CAPABILITY, 0x03, 0x00, 0x0E, 0x00, 0x03, 0x00, 0x00, 0x00};
    rc = usbDsSetBinaryObjectStore(bos, sizeof(bos));
    if (R_FAILED(rc)) {
      outError = "Failed to set USB BOS descriptor.";
      return rc;
    }

    rc = usbDsRegisterInterface(&intf);
    if (R_FAILED(rc)) {
      outError = "usbDsRegisterInterface() failed.";
      return rc;
    }

    struct usb_interface_descriptor ifDesc = {
        .bLength = USB_DT_INTERFACE_SIZE,
        .bDescriptorType = USB_DT_INTERFACE,
        .bInterfaceNumber = intf->interface_index,
        .bAlternateSetting = 0,
        .bNumEndpoints = 3,
        .bInterfaceClass = USB_CLASS_IMAGE,
        .bInterfaceSubClass = 0x01,
        .bInterfaceProtocol = 0x01,
        .iInterface = 0,
    };

    struct usb_endpoint_descriptor epInDesc = {
        .bLength = USB_DT_ENDPOINT_SIZE,
        .bDescriptorType = USB_DT_ENDPOINT,
        .bEndpointAddress = USB_ENDPOINT_IN,
        .bmAttributes = USB_TRANSFER_TYPE_BULK,
        .wMaxPacketSize = 0x40,
        .bInterval = 0,
    };
    struct usb_endpoint_descriptor epOutDesc = {
        .bLength = USB_DT_ENDPOINT_SIZE,
        .bDescriptorType = USB_DT_ENDPOINT,
        .bEndpointAddress = USB_ENDPOINT_OUT,
        .bmAttributes = USB_TRANSFER_TYPE_BULK,
        .wMaxPacketSize = 0x40,
        .bInterval = 0,
    };
    struct usb_endpoint_descriptor epIrqDesc = {
        .bLength = USB_DT_ENDPOINT_SIZE,
        .bDescriptorType = USB_DT_ENDPOINT,
        .bEndpointAddress = USB_ENDPOINT_IN,
        .bmAttributes = USB_TRANSFER_TYPE_INTERRUPT,
        .wMaxPacketSize = 0x40,
        .bInterval = 6,
    };
    struct usb_ss_endpoint_companion_descriptor ssCompBulk = {
        .bLength = sizeof(struct usb_ss_endpoint_companion_descriptor),
        .bDescriptorType = USB_DT_SS_ENDPOINT_COMPANION,
        .bMaxBurst = 0x0F,
        .bmAttributes = 0x00,
        .wBytesPerInterval = 0x00,
    };
    struct usb_ss_endpoint_companion_descriptor ssCompIrq = {
        .bLength = sizeof(struct usb_ss_endpoint_companion_descriptor),
        .bDescriptorType = USB_DT_SS_ENDPOINT_COMPANION,
        .bMaxBurst = 0x00,
        .bmAttributes = 0x00,
        .wBytesPerInterval = 0x40,
    };

    // Full Speed
    rc = usbDsInterface_AppendConfigurationData(intf, UsbDeviceSpeed_Full,
                                                &ifDesc, USB_DT_INTERFACE_SIZE);
    if (R_SUCCEEDED(rc))
      rc = usbDsInterface_AppendConfigurationData(intf, UsbDeviceSpeed_Full,
                                                  &epInDesc, USB_DT_ENDPOINT_SIZE);
    if (R_SUCCEEDED(rc))
      rc = usbDsInterface_AppendConfigurationData(intf, UsbDeviceSpeed_Full,
                                                  &epOutDesc, USB_DT_ENDPOINT_SIZE);
    if (R_SUCCEEDED(rc))
      rc = usbDsInterface_AppendConfigurationData(intf, UsbDeviceSpeed_Full,
                                                  &epIrqDesc, USB_DT_ENDPOINT_SIZE);

    // High Speed
    epInDesc.wMaxPacketSize = 0x200;
    epOutDesc.wMaxPacketSize = 0x200;
    if (R_SUCCEEDED(rc))
      rc = usbDsInterface_AppendConfigurationData(intf, UsbDeviceSpeed_High,
                                                  &ifDesc, USB_DT_INTERFACE_SIZE);
    if (R_SUCCEEDED(rc))
      rc = usbDsInterface_AppendConfigurationData(intf, UsbDeviceSpeed_High,
                                                  &epInDesc, USB_DT_ENDPOINT_SIZE);
    if (R_SUCCEEDED(rc))
      rc = usbDsInterface_AppendConfigurationData(intf, UsbDeviceSpeed_High,
                                                  &epOutDesc, USB_DT_ENDPOINT_SIZE);
    if (R_SUCCEEDED(rc))
      rc = usbDsInterface_AppendConfigurationData(intf, UsbDeviceSpeed_High,
                                                  &epIrqDesc, USB_DT_ENDPOINT_SIZE);

    // Super Speed
    epInDesc.wMaxPacketSize = 0x400;
    epOutDesc.wMaxPacketSize = 0x400;
    if (R_SUCCEEDED(rc))
      rc = usbDsInterface_AppendConfigurationData(intf, UsbDeviceSpeed_Super,
                                                  &ifDesc, USB_DT_INTERFACE_SIZE);
    if (R_SUCCEEDED(rc))
      rc = usbDsInterface_AppendConfigurationData(intf, UsbDeviceSpeed_Super,
                                                  &epInDesc, USB_DT_ENDPOINT_SIZE);
    if (R_SUCCEEDED(rc))
      rc = usbDsInterface_AppendConfigurationData(
          intf, UsbDeviceSpeed_Super, &ssCompBulk,
          USB_DT_SS_ENDPOINT_COMPANION_SIZE);
    if (R_SUCCEEDED(rc))
      rc = usbDsInterface_AppendConfigurationData(intf, UsbDeviceSpeed_Super,
                                                  &epOutDesc, USB_DT_ENDPOINT_SIZE);
    if (R_SUCCEEDED(rc))
      rc = usbDsInterface_AppendConfigurationData(
          intf, UsbDeviceSpeed_Super, &ssCompBulk,
          USB_DT_SS_ENDPOINT_COMPANION_SIZE);
    if (R_SUCCEEDED(rc))
      rc = usbDsInterface_AppendConfigurationData(intf, UsbDeviceSpeed_Super,
                                                  &epIrqDesc, USB_DT_ENDPOINT_SIZE);
    if (R_SUCCEEDED(rc))
      rc = usbDsInterface_AppendConfigurationData(
          intf, UsbDeviceSpeed_Super, &ssCompIrq,
          USB_DT_SS_ENDPOINT_COMPANION_SIZE);

    if (R_FAILED(rc)) {
      outError = "Failed to append USB MTP configuration descriptors.";
      return rc;
    }

    rc = usbDsInterface_RegisterEndpoint(intf, &epIn, epInDesc.bEndpointAddress);
    if (R_SUCCEEDED(rc))
      rc = usbDsInterface_RegisterEndpoint(intf, &epOut, epOutDesc.bEndpointAddress);
    if (R_SUCCEEDED(rc))
      rc = usbDsInterface_RegisterEndpoint(intf, &epIrq, epIrqDesc.bEndpointAddress);
    if (R_FAILED(rc)) {
      outError = "Failed to register USB MTP endpoints.";
      return rc;
    }

    usbDsEndpoint_SetZlt(epIn, true);
    rc = usbDsInterface_EnableInterface(intf);
    if (R_SUCCEEDED(rc)) rc = usbDsEnable();
    if (R_FAILED(rc)) {
      outError = "Failed to enable USB MTP interface.";
      return rc;
    }
    return 0;
  }
};

bool usbBulkRead(UsbDsEndpoint *epOut, u8 *alignedBuf, size_t maxLen,
                 u32 &outTransferred, const std::atomic<bool> &stopFlag) {
  outTransferred = 0;
  u32 urbId = 0;
  Result rc = usbDsEndpoint_PostBufferAsync(epOut, alignedBuf, maxLen, &urbId);
  if (R_FAILED(rc)) return false;

  while (!stopFlag.load()) {
    rc = eventWait(&epOut->CompletionEvent, 100000000ULL);
    if (R_SUCCEEDED(rc)) {
      eventClear(&epOut->CompletionEvent);
      UsbDsReportData report {};
      if (R_FAILED(usbDsEndpoint_GetReportData(epOut, &report))) return false;
      if (R_FAILED(usbDsParseReportData(&report, urbId, nullptr,
                                        &outTransferred))) {
        return false;
      }
      return true;
    }
    if (R_VALUE(rc) != KERNELRESULT(TimedOut)) {
      usbDsEndpoint_Cancel(epOut);
      eventClear(&epOut->CompletionEvent);
      return false;
    }
  }

  usbDsEndpoint_Cancel(epOut);
  eventWait(&epOut->CompletionEvent, 100000000ULL);
  eventClear(&epOut->CompletionEvent);
  return false;
}

bool usbBulkWrite(UsbDsEndpoint *epIn, u8 *alignedBuf, size_t len,
                  const std::atomic<bool> &stopFlag) {
  u32 urbId = 0;
  Result rc = usbDsEndpoint_PostBufferAsync(epIn, alignedBuf, len, &urbId);
  if (R_FAILED(rc)) return false;

  while (!stopFlag.load()) {
    rc = eventWait(&epIn->CompletionEvent, 100000000ULL);
    if (R_SUCCEEDED(rc)) {
      eventClear(&epIn->CompletionEvent);
      UsbDsReportData report {};
      if (R_FAILED(usbDsEndpoint_GetReportData(epIn, &report))) return false;
      u32 xfer = 0;
      if (R_FAILED(usbDsParseReportData(&report, urbId, nullptr, &xfer))) {
        return false;
      }
      return true;
    }
    if (R_VALUE(rc) != KERNELRESULT(TimedOut)) {
      usbDsEndpoint_Cancel(epIn);
      eventClear(&epIn->CompletionEvent);
      return false;
    }
  }

  usbDsEndpoint_Cancel(epIn);
  eventWait(&epIn->CompletionEvent, 100000000ULL);
  eventClear(&epIn->CompletionEvent);
  return false;
}

}  // namespace

UsbMtpServer::UsbMtpServer() = default;

UsbMtpServer::~UsbMtpServer() { stop(); }

bool UsbMtpServer::start(std::string &outError, StatusCallback cb) {
  if (this->running.load()) {
    outError = "USB MTP server is already running.";
    return false;
  }
  stop();

  // Probe & validate usbDsInitialize() synchronously so Ryujinx / missing
  // usb:ds immediately fails cleanly and pops a clear UI dialog.
  {
    UsbDsContext probe;
    Result rc = probe.setup(outError);
    if (R_FAILED(rc)) {
      std::lock_guard<std::mutex> lock(this->stateMutex);
      this->statusCallback = std::move(cb);
      this->snapshot.running = false;
      this->snapshot.usbConfigured = false;
      this->snapshot.unavailable = true;
      this->snapshot.statusText = "Unavailable (No usb:ds)";
      return false;
    }
    // probe destructor cleanly tears down before worker thread owns usb:ds
  }

  this->stopRequested.store(false);
  this->usbConfigured.store(false);
  this->bytesTransferred.store(0);
  this->running.store(true);

  {
    std::lock_guard<std::mutex> lock(this->stateMutex);
    this->statusCallback = std::move(cb);
    this->snapshot.running = true;
    this->snapshot.usbConfigured = false;
    this->snapshot.unavailable = false;
    this->snapshot.bytesTransferred = 0;
    this->snapshot.statusText = "Waiting for USB host...";
  }
  notifyStatus();

  this->workerThread = std::thread(&UsbMtpServer::mtpLoop, this);
  return true;
}

void UsbMtpServer::stop() {
  this->stopRequested.store(true);
  if (this->workerThread.joinable()) {
    this->workerThread.join();
  }
  this->running.store(false);
  this->usbConfigured.store(false);

  {
    std::lock_guard<std::mutex> lock(this->stateMutex);
    this->snapshot.running = false;
    this->snapshot.usbConfigured = false;
    if (!this->snapshot.unavailable) {
      this->snapshot.statusText = "Stopped";
    }
  }
  notifyStatus();
}

bool UsbMtpServer::isRunning() const { return this->running.load(); }

UsbMtpServer::StatusSnapshot UsbMtpServer::getSnapshot() const {
  std::lock_guard<std::mutex> lock(this->stateMutex);
  StatusSnapshot copy = this->snapshot;
  copy.running = this->running.load();
  copy.usbConfigured = this->usbConfigured.load();
  copy.bytesTransferred = this->bytesTransferred.load();
  return copy;
}

void UsbMtpServer::notifyStatus() {
  StatusCallback cb;
  StatusSnapshot snap;
  {
    std::lock_guard<std::mutex> lock(this->stateMutex);
    cb = this->statusCallback;
    snap = this->snapshot;
    snap.running = this->running.load();
    snap.usbConfigured = this->usbConfigured.load();
    snap.bytesTransferred = this->bytesTransferred.load();
  }
  if (cb) {
    cb(snap);
  }
}

void UsbMtpServer::mtpLoop() {
  UsbDsContext usb;
  std::string setupErr;
  if (R_FAILED(usb.setup(setupErr))) {
    this->running.store(false);
    {
      std::lock_guard<std::mutex> lock(this->stateMutex);
      this->snapshot.running = false;
      this->snapshot.unavailable = true;
      this->snapshot.statusText = "Unavailable";
    }
    notifyStatus();
    return;
  }

  std::unique_ptr<u8, AlignedDeleter> rxBuf(
      static_cast<u8 *>(memalign(0x1000, kMtpIoBufSize)));
  std::unique_ptr<u8, AlignedDeleter> txBuf(
      static_cast<u8 *>(memalign(0x1000, kMtpIoBufSize)));
  if (!rxBuf || !txBuf) {
    this->running.store(false);
    return;
  }

  bool sessionOpen = false;
  u32 nextHandle = 1;
  std::unordered_map<u32, std::string> handleToPath;
  std::unordered_map<std::string, u32> pathToHandle;
  std::string pendingSendPath;
  bool pendingSendIsDir = false;
  u64 pendingSendSize = 0;

  auto getOrCreateHandle = [&](const std::string &path) -> u32 {
    std::string norm = PathUtil::normalizeSdmcPath(path);
    if (norm == "sdmc:/") return kMtpRootHandle;
    auto it = pathToHandle.find(norm);
    if (it != pathToHandle.end()) return it->second;
    u32 h = nextHandle++;
    pathToHandle[norm] = h;
    handleToPath[h] = norm;
    return h;
  };

  auto sendMtpResponse = [&](u16 code, u32 transId,
                             const std::vector<u32> &params = {}) -> bool {
    std::vector<u8> pkt(sizeof(MtpHeader) + params.size() * 4, 0);
    MtpHeader hdr {
        static_cast<u32>(pkt.size()),
        kTypeResponse,
        code,
        transId,
    };
    memcpy(pkt.data(), &hdr, sizeof(hdr));
    for (size_t i = 0; i < params.size(); i++) {
      u32 v = params[i];
      memcpy(pkt.data() + sizeof(hdr) + i * 4, &v, 4);
    }
    memcpy(txBuf.get(), pkt.data(), pkt.size());
    return usbBulkWrite(usb.epIn, txBuf.get(), pkt.size(), this->stopRequested);
  };

  auto sendMtpData = [&](u16 opCode, u32 transId,
                         const std::vector<u8> &payload) -> bool {
    size_t totalLen = sizeof(MtpHeader) + payload.size();
    MtpHeader hdr {
        static_cast<u32>(totalLen),
        kTypeData,
        opCode,
        transId,
    };
    size_t firstChunk = std::min(kMtpIoBufSize - sizeof(hdr), payload.size());
    memcpy(txBuf.get(), &hdr, sizeof(hdr));
    if (firstChunk > 0) {
      memcpy(txBuf.get() + sizeof(hdr), payload.data(), firstChunk);
    }
    if (!usbBulkWrite(usb.epIn, txBuf.get(), sizeof(hdr) + firstChunk,
                      this->stopRequested)) {
      return false;
    }
    size_t sent = firstChunk;
    while (sent < payload.size() && !this->stopRequested.load()) {
      size_t chunk = std::min(kMtpIoBufSize, payload.size() - sent);
      memcpy(txBuf.get(), payload.data() + sent, chunk);
      if (!usbBulkWrite(usb.epIn, txBuf.get(), chunk, this->stopRequested)) {
        return false;
      }
      sent += chunk;
    }
    return true;
  };

  while (!this->stopRequested.load()) {
    Result readyRc = usbDsWaitReady(100000000ULL);
    if (R_FAILED(readyRc)) {
      if (this->usbConfigured.load()) {
        this->usbConfigured.store(false);
        sessionOpen = false;
        {
          std::lock_guard<std::mutex> lock(this->stateMutex);
          this->snapshot.statusText = "Waiting for USB host...";
        }
        notifyStatus();
      }
      continue;
    }

    if (!this->usbConfigured.load()) {
      this->usbConfigured.store(true);
      {
        std::lock_guard<std::mutex> lock(this->stateMutex);
        this->snapshot.statusText = "Connected (MTP Active)";
      }
      notifyStatus();
    }

    u32 xfer = 0;
    if (!usbBulkRead(usb.epOut, rxBuf.get(), kMtpIoBufSize, xfer,
                     this->stopRequested)) {
      continue;
    }
    if (xfer < sizeof(MtpHeader)) continue;

    MtpHeader cmdHdr {};
    memcpy(&cmdHdr, rxBuf.get(), sizeof(cmdHdr));
    if (cmdHdr.type != kTypeCommand) continue;

    u32 p[5] = {0, 0, 0, 0, 0};
    size_t numParams =
        std::min<size_t>(5, (xfer - sizeof(MtpHeader)) / sizeof(u32));
    for (size_t i = 0; i < numParams; i++) {
      p[i] = readU32(rxBuf.get() + sizeof(MtpHeader) + i * 4);
    }

    if (cmdHdr.code == kOpGetDeviceInfo) {
      std::vector<u8> d;
      appendU16(d, 100);  // StandardVersion 1.00
      appendU32(d, 6);    // MTP Vendor Extension ID
      appendU16(d, 100);  // MTP Version
      appendMtpString(d, "microsoft.com: 1.0;");
      appendU16(d, 0);    // FunctionalMode
      const u16 ops[] = {
          kOpGetDeviceInfo, kOpOpenSession,    kOpCloseSession,
          kOpGetStorageIDs, kOpGetStorageInfo, kOpGetNumObjects,
          kOpGetObjectHandles, kOpGetObjectInfo, kOpGetObject,
          kOpDeleteObject,  kOpSendObjectInfo, kOpSendObject,
          kOpGetPartialObject,
      };
      appendU32(d, static_cast<u32>(sizeof(ops) / sizeof(ops[0])));
      for (u16 op : ops) appendU16(d, op);
      appendU32(d, 0);  // EventsSupported
      appendU32(d, 0);  // DevicePropertiesSupported
      appendU32(d, 2);  // CaptureFormats
      appendU16(d, kFmtUndefined);
      appendU16(d, kFmtAssociation);
      appendU32(d, 2);  // PlaybackFormats
      appendU16(d, kFmtUndefined);
      appendU16(d, kFmtAssociation);
      appendMtpString(d, "Nintendo");
      appendMtpString(d, "Frog Explorer Switch");
      appendMtpString(d, "1.0");
      appendMtpString(d, "FROG0001");
      if (sendMtpData(cmdHdr.code, cmdHdr.transId, d)) {
        sendMtpResponse(kRespOk, cmdHdr.transId);
      }
    } else if (cmdHdr.code == kOpOpenSession) {
      if (sessionOpen) {
        sendMtpResponse(kRespSessionAlreadyOpen, cmdHdr.transId);
      } else {
        sessionOpen = true;
        sendMtpResponse(kRespOk, cmdHdr.transId);
      }
    } else if (cmdHdr.code == kOpCloseSession) {
      sessionOpen = false;
      sendMtpResponse(kRespOk, cmdHdr.transId);
    } else if (!sessionOpen) {
      sendMtpResponse(kRespSessionNotOpen, cmdHdr.transId);
    } else if (cmdHdr.code == kOpGetStorageIDs) {
      std::vector<u8> d;
      appendU32(d, 1);
      appendU32(d, kMtpStorageId);
      if (sendMtpData(cmdHdr.code, cmdHdr.transId, d)) {
        sendMtpResponse(kRespOk, cmdHdr.transId);
      }
    } else if (cmdHdr.code == kOpGetStorageInfo) {
      if (p[0] != kMtpStorageId) {
        sendMtpResponse(kRespInvalidStorageId, cmdHdr.transId);
        continue;
      }
      u64 maxCap = 0;
      u64 freeSpace = 0;
      struct statvfs svfs {};
      if (statvfs("sdmc:/", &svfs) == 0) {
        maxCap = static_cast<u64>(svfs.f_blocks) * svfs.f_frsize;
        freeSpace = static_cast<u64>(svfs.f_bavail) * svfs.f_frsize;
      }
      std::vector<u8> d;
      appendU16(d, 4);          // RemovableRAM
      appendU16(d, 2);          // GenericHierarchical
      appendU16(d, 0);          // ReadWrite
      appendU64(d, maxCap);
      appendU64(d, freeSpace);
      appendU32(d, 0xFFFFFFFF);
      appendMtpString(d, "SD Card");
      appendMtpString(d, "sdmc");
      if (sendMtpData(cmdHdr.code, cmdHdr.transId, d)) {
        sendMtpResponse(kRespOk, cmdHdr.transId);
      }
    } else if (cmdHdr.code == kOpGetNumObjects ||
               cmdHdr.code == kOpGetObjectHandles) {
      u32 parentHandle = p[2];
      std::string dirPath = "sdmc:/";
      if (parentHandle != 0 && parentHandle != kMtpRootHandle) {
        auto it = handleToPath.find(parentHandle);
        if (it == handleToPath.end()) {
          sendMtpResponse(kRespInvalidObjectHandle, cmdHdr.transId);
          continue;
        }
        dirPath = it->second;
      }
      std::vector<u32> handles;
      std::error_code ec;
      for (const auto &entry : fs::directory_iterator(dirPath, ec)) {
        if (ec) break;
        handles.push_back(getOrCreateHandle(entry.path().string()));
      }
      if (cmdHdr.code == kOpGetNumObjects) {
        sendMtpResponse(kRespOk, cmdHdr.transId,
                        {static_cast<u32>(handles.size())});
      } else {
        std::vector<u8> d;
        appendU32(d, static_cast<u32>(handles.size()));
        for (u32 h : handles) appendU32(d, h);
        if (sendMtpData(cmdHdr.code, cmdHdr.transId, d)) {
          sendMtpResponse(kRespOk, cmdHdr.transId);
        }
      }
    } else if (cmdHdr.code == kOpGetObjectInfo) {
      auto it = handleToPath.find(p[0]);
      if (it == handleToPath.end()) {
        sendMtpResponse(kRespInvalidObjectHandle, cmdHdr.transId);
        continue;
      }
      std::string objPath = it->second;
      std::error_code ec;
      bool isDir = fs::is_directory(objPath, ec);
      u32 sz32 = 0;
      if (!isDir) {
        uintmax_t sz = fs::file_size(objPath, ec);
        if (!ec) {
          sz32 = sz > 0xFFFFFFFFULL ? 0xFFFFFFFFU : static_cast<u32>(sz);
        }
      }
      std::string parentStr = PathUtil::parentPath(objPath);
      u32 parentH =
          (parentStr == "sdmc:/") ? 0 : getOrCreateHandle(parentStr);

      std::vector<u8> d;
      appendU32(d, kMtpStorageId);
      appendU16(d, isDir ? kFmtAssociation : kFmtUndefined);
      appendU16(d, 0);     // ProtectionStatus
      appendU32(d, sz32);  // ObjectCompressedSize
      appendU16(d, 0);     // ThumbFormat
      appendU32(d, 0);     // ThumbCompressedSize
      appendU32(d, 0);     // ThumbPixWidth
      appendU32(d, 0);     // ThumbPixHeight
      appendU32(d, 0);     // ImagePixWidth
      appendU32(d, 0);     // ImagePixHeight
      appendU32(d, 0);     // ImageBitDepth
      appendU32(d, parentH);
      appendU16(d, isDir ? 1 : 0);  // AssociationType
      appendU32(d, 0);              // AssociationDesc
      appendU32(d, 0);              // SequenceNumber
      appendMtpString(d, fs::path(objPath).filename().string());
      appendMtpString(d, "");       // DateCreated
      appendMtpString(d, "");       // DateModified
      appendMtpString(d, "");       // Keywords
      if (sendMtpData(cmdHdr.code, cmdHdr.transId, d)) {
        sendMtpResponse(kRespOk, cmdHdr.transId);
      }
    } else if (cmdHdr.code == kOpGetObject ||
               cmdHdr.code == kOpGetPartialObject) {
      auto it = handleToPath.find(p[0]);
      if (it == handleToPath.end()) {
        sendMtpResponse(kRespInvalidObjectHandle, cmdHdr.transId);
        continue;
      }
      std::unique_ptr<FILE, FileCloser> fp(fopen(it->second.c_str(), "rb"));
      if (!fp) {
        sendMtpResponse(kRespAccessDenied, cmdHdr.transId);
        continue;
      }
      struct stat st {};
      if (fstat(fileno(fp.get()), &st) != 0) {
        sendMtpResponse(kRespGeneralError, cmdHdr.transId);
        continue;
      }
      u64 totalSize = static_cast<u64>(st.st_size);
      u64 offset = (cmdHdr.code == kOpGetPartialObject) ? p[1] : 0;
      u64 maxBytes = (cmdHdr.code == kOpGetPartialObject) ? p[2] : totalSize;
      if (offset > totalSize) offset = totalSize;
      u64 sendSize = std::min(maxBytes, totalSize - offset);

      fseek(fp.get(), static_cast<long>(offset), SEEK_SET);
      MtpHeader dataHdr {
          static_cast<u32>(std::min<u64>(0xFFFFFFFFULL,
                                         sizeof(MtpHeader) + sendSize)),
          kTypeData,
          cmdHdr.code,
          cmdHdr.transId,
      };
      memcpy(txBuf.get(), &dataHdr, sizeof(dataHdr));
      size_t firstMax = kMtpIoBufSize - sizeof(dataHdr);
      size_t firstRead =
          fread(txBuf.get() + sizeof(dataHdr), 1,
                static_cast<size_t>(std::min<u64>(firstMax, sendSize)),
                fp.get());
      bool ok = usbBulkWrite(usb.epIn, txBuf.get(),
                             sizeof(dataHdr) + firstRead, this->stopRequested);
      u64 remaining = sendSize - firstRead;
      this->bytesTransferred.fetch_add(firstRead);

      while (ok && remaining > 0 && !this->stopRequested.load()) {
        size_t chunk =
            fread(txBuf.get(), 1,
                  static_cast<size_t>(std::min<u64>(kMtpIoBufSize, remaining)),
                  fp.get());
        if (chunk == 0) break;
        ok = usbBulkWrite(usb.epIn, txBuf.get(), chunk, this->stopRequested);
        remaining -= chunk;
        this->bytesTransferred.fetch_add(chunk);
      }
      notifyStatus();
      if (ok) {
        if (cmdHdr.code == kOpGetPartialObject) {
          sendMtpResponse(kRespOk, cmdHdr.transId,
                          {static_cast<u32>(sendSize)});
        } else {
          sendMtpResponse(kRespOk, cmdHdr.transId);
        }
      }
    } else if (cmdHdr.code == kOpSendObjectInfo) {
      u32 parentH = p[1];
      std::string parentDir = "sdmc:/";
      if (parentH != 0 && parentH != kMtpRootHandle) {
        auto it = handleToPath.find(parentH);
        if (it != handleToPath.end()) parentDir = it->second;
      }

      u32 dataXfer = 0;
      if (!usbBulkRead(usb.epOut, rxBuf.get(), kMtpIoBufSize, dataXfer,
                       this->stopRequested) ||
          dataXfer < sizeof(MtpHeader) + 52) {
        sendMtpResponse(kRespGeneralError, cmdHdr.transId);
        continue;
      }
      const u8 *objInfo = rxBuf.get() + sizeof(MtpHeader);
      size_t objInfoLen = dataXfer - sizeof(MtpHeader);
      u16 fmt = readU16(objInfo + 4);
      u32 objSize = readU32(objInfo + 8);
      size_t strOff = 52;
      std::string rawName = readMtpString(objInfo, objInfoLen, strOff);
      std::string cleanName = PathUtil::sanitizeFilename(rawName);
      pendingSendPath = PathUtil::joinPath(parentDir, cleanName);
      pendingSendIsDir = (fmt == kFmtAssociation);
      pendingSendSize = objSize;

      if (pendingSendIsDir) {
        std::error_code ec;
        fs::create_directories(pendingSendPath, ec);
      }
      u32 newH = getOrCreateHandle(pendingSendPath);
      sendMtpResponse(kRespOk, cmdHdr.transId, {kMtpStorageId, parentH, newH});
    } else if (cmdHdr.code == kOpSendObject) {
      if (pendingSendPath.empty() || pendingSendIsDir) {
        sendMtpResponse(kRespOk, cmdHdr.transId);
        continue;
      }
      std::unique_ptr<FILE, FileCloser> fp(fopen(pendingSendPath.c_str(), "wb"));
      u32 dataXfer = 0;
      if (!usbBulkRead(usb.epOut, rxBuf.get(), kMtpIoBufSize, dataXfer,
                       this->stopRequested) ||
          dataXfer < sizeof(MtpHeader) || !fp) {
        sendMtpResponse(kRespAccessDenied, cmdHdr.transId);
        continue;
      }
      MtpHeader dHdr {};
      memcpy(&dHdr, rxBuf.get(), sizeof(dHdr));
      u64 totalPayload = (dHdr.length >= sizeof(MtpHeader))
                             ? (dHdr.length - sizeof(MtpHeader))
                             : pendingSendSize;
      size_t firstData = dataXfer - sizeof(MtpHeader);
      if (firstData > 0) {
        fwrite(rxBuf.get() + sizeof(MtpHeader), 1, firstData, fp.get());
        this->bytesTransferred.fetch_add(firstData);
      }
      u64 received = firstData;
      while (received < totalPayload && !this->stopRequested.load()) {
        u32 chunk = 0;
        if (!usbBulkRead(usb.epOut, rxBuf.get(), kMtpIoBufSize, chunk,
                         this->stopRequested) ||
            chunk == 0) {
          break;
        }
        fwrite(rxBuf.get(), 1, chunk, fp.get());
        received += chunk;
        this->bytesTransferred.fetch_add(chunk);
      }
      fflush(fp.get());
      pendingSendPath.clear();
      notifyStatus();
      sendMtpResponse(kRespOk, cmdHdr.transId);
    } else if (cmdHdr.code == kOpDeleteObject) {
      auto it = handleToPath.find(p[0]);
      if (it == handleToPath.end()) {
        sendMtpResponse(kRespInvalidObjectHandle, cmdHdr.transId);
        continue;
      }
      std::error_code ec;
      fs::remove_all(it->second, ec);
      if (!ec) {
        pathToHandle.erase(it->second);
        handleToPath.erase(it);
        sendMtpResponse(kRespOk, cmdHdr.transId);
      } else {
        sendMtpResponse(kRespAccessDenied, cmdHdr.transId);
      }
    } else {
      sendMtpResponse(kRespOperationNotSupported, cmdHdr.transId);
    }
  }
}
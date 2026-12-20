#include "NspBuilder.hpp"

#include <switch.h>
#include <sys/stat.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cinttypes>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <memory>

#include "PathUtil.hpp"

namespace fs = std::filesystem;

namespace {

constexpr size_t kNcaSectorSize = 0x200;
constexpr size_t kNcaHeaderSize = 0x400;
constexpr size_t kNcaFsHeaderSize = 0x200;
constexpr size_t kNcaTotalHeaderSize = 0xC00;
constexpr size_t kPfs0HashBlockSize = 0x10000;
constexpr size_t kIvfcBlockSize = 0x4000;
constexpr uint32_t kIvfcBlockPower = 14;  // 1 << 14 == 0x4000
constexpr size_t kNacpSize = 0x4000;
constexpr size_t kMaxIconSize = 0x20000;

struct FileCloser {
  void operator()(FILE *fp) const {
    if (fp) fclose(fp);
  }
};

uint64_t alignUp(uint64_t val, uint64_t align) {
  return (val + align - 1ULL) & ~(align - 1ULL);
}

void writeU16LE(uint8_t *dst, uint16_t v) {
  dst[0] = static_cast<uint8_t>(v & 0xFF);
  dst[1] = static_cast<uint8_t>((v >> 8) & 0xFF);
}

void writeU32LE(uint8_t *dst, uint32_t v) {
  dst[0] = static_cast<uint8_t>(v & 0xFF);
  dst[1] = static_cast<uint8_t>((v >> 8) & 0xFF);
  dst[2] = static_cast<uint8_t>((v >> 16) & 0xFF);
  dst[3] = static_cast<uint8_t>((v >> 24) & 0xFF);
}

void writeU64LE(uint8_t *dst, uint64_t v) {
  for (int i = 0; i < 8; i++) {
    dst[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFF);
  }
}

void writeU64BE(uint8_t *dst, uint64_t v) {
  for (int i = 0; i < 8; i++) {
    dst[i] = static_cast<uint8_t>((v >> ((7 - i) * 8)) & 0xFF);
  }
}

uint16_t readU16LE(const uint8_t *p) {
  return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

uint32_t readU32LE(const uint8_t *p) {
  return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) |
         (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t readU64LE(const uint8_t *p) {
  uint64_t v = 0;
  for (int i = 0; i < 8; i++) {
    v |= static_cast<uint64_t>(p[i]) << (i * 8);
  }
  return v;
}

bool readFileBytes(const std::string &path, std::vector<uint8_t> &out,
                   std::string &outError) {
  std::unique_ptr<FILE, FileCloser> fp(fopen(path.c_str(), "rb"));
  if (!fp) {
    outError = "Cannot open file: " + path + " (" + strerror(errno) + ")";
    return false;
  }
  struct stat st {};
  if (fstat(fileno(fp.get()), &st) != 0 || st.st_size < 0) {
    outError = "Cannot stat file: " + path;
    return false;
  }
  out.resize(static_cast<size_t>(st.st_size));
  if (!out.empty()) {
    size_t n = fread(out.data(), 1, out.size(), fp.get());
    if (n != out.size()) {
      outError = "Failed reading file: " + path;
      return false;
    }
  }
  return true;
}

// Nintendo Switch NCA3 AES-128-XTS (big-endian sector tweak, 0x200 sectors)
void encryptNcaHeaderXts(uint8_t *buf, size_t len,
                         const std::array<uint8_t, 32> &headerKey) {
  Aes128Context ctxData{};
  Aes128Context ctxTweak{};
  aes128ContextCreate(&ctxData, headerKey.data(), true);
  aes128ContextCreate(&ctxTweak, headerKey.data() + 16, true);

  const size_t numSectors = len / kNcaSectorSize;
  for (size_t sector = 0; sector < numSectors; sector++) {
    uint8_t tweak[16] = {};
    writeU64BE(tweak + 8, static_cast<uint64_t>(sector));
    uint8_t T[16] = {};
    aes128EncryptBlock(&ctxTweak, T, tweak);

    uint8_t *secPtr = buf + sector * kNcaSectorSize;
    for (size_t blk = 0; blk < kNcaSectorSize / 16; blk++) {
      uint8_t *p = secPtr + blk * 16;
      uint8_t xored[16];
      for (int i = 0; i < 16; i++) xored[i] = p[i] ^ T[i];
      uint8_t enc[16];
      aes128EncryptBlock(&ctxData, enc, xored);
      for (int i = 0; i < 16; i++) p[i] = enc[i] ^ T[i];

      // Multiply T by alpha (x) in GF(2^128)
      uint8_t carry = (T[15] & 0x80) ? 1 : 0;
      for (int i = 15; i > 0; i--) {
        T[i] = static_cast<uint8_t>((T[i] << 1) | (T[i - 1] >> 7));
      }
      T[0] = static_cast<uint8_t>(T[0] << 1);
      if (carry) T[0] ^= 0x87;
    }
  }
}

// Switch NCA section AES-128-CTR (offset is absolute byte offset in NCA)
void cryptNcaSectionCtr(uint8_t *data, size_t len, const uint8_t key[16],
                        uint64_t sectionCtr, uint64_t absNcaOffset) {
  Aes128Context ctx{};
  aes128ContextCreate(&ctx, key, true);

  uint8_t ctr[16] = {};
  writeU64BE(ctr, sectionCtr);
  writeU64BE(ctr + 8, absNcaOffset >> 4);

  size_t pos = 0;
  size_t blockByteOffset = static_cast<size_t>(absNcaOffset & 0xF);
  while (pos < len) {
    uint8_t keystream[16];
    aes128EncryptBlock(&ctx, keystream, ctr);

    size_t chunk = std::min(16 - blockByteOffset, len - pos);
    for (size_t i = 0; i < chunk; i++) {
      data[pos + i] ^= keystream[blockByteOffset + i];
    }
    pos += chunk;
    blockByteOffset = 0;

    // Increment 128-bit big-endian counter
    for (int i = 15; i >= 0; i--) {
      if (++ctr[i] != 0) break;
    }
  }
}

void deriveDeterministicKey(uint64_t titleId, uint8_t tag, uint8_t outKey[16]) {
  uint8_t seed[16];
  writeU64LE(seed, titleId);
  writeU64LE(seed + 8, static_cast<uint64_t>(tag) * 0x9E3779B97F4A7C15ULL);
  uint8_t hash[32];
  sha256CalculateHash(hash, seed, sizeof(seed));
  memcpy(outKey, hash, 16);
}

// Build a standard Switch PFS0 container from named byte buffers
struct NamedBlob {
  std::string name;
  std::vector<uint8_t> data;
};

std::vector<uint8_t> buildPfs0(const std::vector<NamedBlob> &files) {
  std::vector<uint8_t> stringTable;
  std::vector<uint64_t> nameOffsets;
  for (const auto &f : files) {
    nameOffsets.push_back(stringTable.size());
    stringTable.insert(stringTable.end(), f.name.begin(), f.name.end());
    stringTable.push_back('\0');
  }
  while ((0x10 + files.size() * 0x18 + stringTable.size()) % 0x20 != 0) {
    stringTable.push_back('\0');
  }

  const size_t headerSize =
      0x10 + files.size() * 0x18 + stringTable.size();
  uint64_t totalDataSize = 0;
  for (const auto &f : files) {
    totalDataSize += f.data.size();
  }

  std::vector<uint8_t> out(headerSize + totalDataSize, 0);
  memcpy(out.data(), "PFS0", 4);
  writeU32LE(out.data() + 4, static_cast<uint32_t>(files.size()));
  writeU32LE(out.data() + 8, static_cast<uint32_t>(stringTable.size()));
  writeU32LE(out.data() + 12, 0);

  uint64_t curDataOffset = 0;
  for (size_t i = 0; i < files.size(); i++) {
    uint8_t *ent = out.data() + 0x10 + i * 0x18;
    writeU64LE(ent + 0x00, curDataOffset);
    writeU64LE(ent + 0x08, files[i].data.size());
    writeU32LE(ent + 0x10, static_cast<uint32_t>(nameOffsets[i]));
    writeU32LE(ent + 0x14, 0);

    if (!files[i].data.empty()) {
      memcpy(out.data() + headerSize + curDataOffset, files[i].data.data(),
             files[i].data.size());
      curDataOffset += files[i].data.size();
    }
  }
  memcpy(out.data() + 0x10 + files.size() * 0x18, stringTable.data(),
         stringTable.size());
  return out;
}

uint32_t romfsCalcPathHash(uint32_t parentOfs, const char *name,
                           size_t nameLen, uint32_t tableLen) {
  uint32_t hash = parentOfs ^ 123456789U;
  for (size_t i = 0; i < nameLen; i++) {
    hash = (hash >> 5) | (hash << 27);
    hash ^= static_cast<uint8_t>(name[i]);
  }
  return hash % tableLen;
}

uint32_t romfsHashTableLen(uint32_t numEntries) {
  if (numEntries < 3) return 3;
  if (numEntries < 19) return numEntries | 1;
  uint32_t count = numEntries;
  while ((count % 2) == 0 || (count % 3) == 0 || (count % 5) == 0 ||
         (count % 7) == 0 || (count % 11) == 0 || (count % 13) == 0 ||
         (count % 17) == 0) {
    count++;
  }
  return count;
}

// Build flat Switch RomFS image containing root directory and specified files
std::vector<uint8_t> buildFlatRomfs(const std::vector<NamedBlob> &files) {
  constexpr uint64_t kRomfsHeaderSize = 0x50;
  constexpr uint64_t kDataStart = 0x200;
  constexpr uint32_t kEmpty = 0xFFFFFFFFU;

  // File data starts at 0x200, aligned to 0x10 per file
  std::vector<uint64_t> fileDataOffsets;
  uint64_t curDataRel = 0;
  for (const auto &f : files) {
    curDataRel = alignUp(curDataRel, 0x10);
    fileDataOffsets.push_back(curDataRel);
    curDataRel += f.data.size();
  }
  const uint64_t dataEndAbs = alignUp(kDataStart + curDataRel, 0x10);

  // Build DirMetaTable (only root dir entry: 0x18 bytes)
  const uint32_t dirHashCount = romfsHashTableLen(1);
  std::vector<uint32_t> dirHashTable(dirHashCount, kEmpty);
  dirHashTable[romfsCalcPathHash(0, "", 0, dirHashCount)] = 0;

  std::vector<uint8_t> dirMeta(0x18, 0);
  writeU32LE(dirMeta.data() + 0x00, 0);                            // parent
  writeU32LE(dirMeta.data() + 0x04, kEmpty);                       // sibling
  writeU32LE(dirMeta.data() + 0x08, kEmpty);                       // child dir
  writeU32LE(dirMeta.data() + 0x0C, files.empty() ? kEmpty : 0);   // child file
  writeU32LE(dirMeta.data() + 0x10, kEmpty);                       // next hash
  writeU32LE(dirMeta.data() + 0x14, 0);                            // name size

  // Build FileMetaTable & FileHashTable
  const uint32_t fileHashCount =
      romfsHashTableLen(static_cast<uint32_t>(files.size()));
  std::vector<uint32_t> fileHashTable(fileHashCount, kEmpty);
  std::vector<uint8_t> fileMeta;
  std::vector<uint32_t> entryOffsets;

  for (size_t i = 0; i < files.size(); i++) {
    uint32_t entryOfs = static_cast<uint32_t>(fileMeta.size());
    entryOffsets.push_back(entryOfs);
    uint32_t nameLen = static_cast<uint32_t>(files[i].name.size());
    size_t paddedName = alignUp(nameLen, 4);
    fileMeta.resize(entryOfs + 0x20 + paddedName, 0);

    uint8_t *ent = fileMeta.data() + entryOfs;
    writeU32LE(ent + 0x00, 0);                     // parent = root
    writeU32LE(ent + 0x04, kEmpty);                // sibling patched below
    writeU64LE(ent + 0x08, fileDataOffsets[i]);
    writeU64LE(ent + 0x10, files[i].data.size());
    writeU32LE(ent + 0x18, kEmpty);                // hash chain patched below
    writeU32LE(ent + 0x1C, nameLen);
    memcpy(ent + 0x20, files[i].name.data(), nameLen);
  }

  for (size_t i = 0; i < files.size(); i++) {
    uint32_t siblingOfs =
        (i + 1 < files.size()) ? entryOffsets[i + 1] : kEmpty;
    writeU32LE(fileMeta.data() + entryOffsets[i] + 0x04, siblingOfs);

    uint32_t bucket = romfsCalcPathHash(0, files[i].name.data(),
                                        files[i].name.size(), fileHashCount);
    uint32_t prevHead = fileHashTable[bucket];
    writeU32LE(fileMeta.data() + entryOffsets[i] + 0x18, prevHead);
    fileHashTable[bucket] = entryOffsets[i];
  }

  const uint64_t dirHashOfs = dataEndAbs;
  const uint64_t dirHashSz = dirHashCount * sizeof(uint32_t);
  const uint64_t dirMetaOfs = dirHashOfs + dirHashSz;
  const uint64_t dirMetaSz = dirMeta.size();
  const uint64_t fileHashOfs = dirMetaOfs + dirMetaSz;
  const uint64_t fileHashSz = fileHashCount * sizeof(uint32_t);
  const uint64_t fileMetaOfs = fileHashOfs + fileHashSz;
  const uint64_t fileMetaSz = fileMeta.size();
  const uint64_t totalSize = fileMetaOfs + fileMetaSz;

  std::vector<uint8_t> romfs(totalSize, 0);
  writeU64LE(romfs.data() + 0x00, kRomfsHeaderSize);
  writeU64LE(romfs.data() + 0x08, dirHashOfs);
  writeU64LE(romfs.data() + 0x10, dirHashSz);
  writeU64LE(romfs.data() + 0x18, dirMetaOfs);
  writeU64LE(romfs.data() + 0x20, dirMetaSz);
  writeU64LE(romfs.data() + 0x28, fileHashOfs);
  writeU64LE(romfs.data() + 0x30, fileHashSz);
  writeU64LE(romfs.data() + 0x38, fileMetaOfs);
  writeU64LE(romfs.data() + 0x40, fileMetaSz);
  writeU64LE(romfs.data() + 0x48, kDataStart);

  for (size_t i = 0; i < files.size(); i++) {
    if (!files[i].data.empty()) {
      memcpy(romfs.data() + kDataStart + fileDataOffsets[i],
             files[i].data.data(), files[i].data.size());
    }
  }
  for (size_t i = 0; i < dirHashCount; i++) {
    writeU32LE(romfs.data() + dirHashOfs + i * 4, dirHashTable[i]);
  }
  memcpy(romfs.data() + dirMetaOfs, dirMeta.data(), dirMeta.size());
  for (size_t i = 0; i < fileHashCount; i++) {
    writeU32LE(romfs.data() + fileHashOfs + i * 4, fileHashTable[i]);
  }
  memcpy(romfs.data() + fileMetaOfs, fileMeta.data(), fileMeta.size());
  return romfs;
}

std::vector<uint8_t> hashBlocksSha256(const uint8_t *data, size_t len,
                                      size_t blockSize) {
  size_t numBlocks = (len + blockSize - 1) / blockSize;
  if (numBlocks == 0) numBlocks = 1;
  std::vector<uint8_t> hashes(numBlocks * 32, 0);
  for (size_t i = 0; i < numBlocks; i++) {
    size_t offset = i * blockSize;
    size_t chunk = (offset < len) ? std::min(blockSize, len - offset) : 0;
    std::vector<uint8_t> padded(blockSize, 0);
    if (chunk > 0) memcpy(padded.data(), data + offset, chunk);
    sha256CalculateHash(hashes.data() + i * 32, padded.data(), blockSize);
  }
  return hashes;
}

// Build NCA PFS0 section body + fill FsHeader
std::vector<uint8_t> buildNcaPfs0Section(const std::vector<uint8_t> &pfs0Raw,
                                         uint8_t fsHeader[kNcaFsHeaderSize],
                                         uint64_t sectionCtr) {
  const size_t numBlocks =
      std::max<size_t>(1, (pfs0Raw.size() + kPfs0HashBlockSize - 1) /
                              kPfs0HashBlockSize);
  std::vector<uint8_t> hashTable(numBlocks * 32, 0);
  for (size_t i = 0; i < numBlocks; i++) {
    size_t off = i * kPfs0HashBlockSize;
    size_t chunk = std::min(kPfs0HashBlockSize, pfs0Raw.size() - off);
    sha256CalculateHash(hashTable.data() + i * 32, pfs0Raw.data() + off, chunk);
  }

  uint8_t masterHash[32];
  sha256CalculateHash(masterHash, hashTable.data(), hashTable.size());

  const uint64_t pfs0Offset = alignUp(hashTable.size(), kNcaSectorSize);
  const uint64_t sectionSize =
      alignUp(pfs0Offset + pfs0Raw.size(), kNcaSectorSize);

  std::vector<uint8_t> section(sectionSize, 0);
  memcpy(section.data(), hashTable.data(), hashTable.size());
  memcpy(section.data() + pfs0Offset, pfs0Raw.data(), pfs0Raw.size());

  memset(fsHeader, 0, kNcaFsHeaderSize);
  writeU16LE(fsHeader + 0x00, 2);   // Version = 2
  fsHeader[0x02] = 0x01;            // FsType = PFS0
  fsHeader[0x03] = 0x02;            // HashType = PFS0 HierarchicalSha256
  fsHeader[0x04] = 0x03;            // CryptType = AES-CTR
  memcpy(fsHeader + 0x08, masterHash, 32);
  writeU32LE(fsHeader + 0x28, static_cast<uint32_t>(kPfs0HashBlockSize));
  writeU32LE(fsHeader + 0x2C, 2);   // Always 2
  writeU64LE(fsHeader + 0x30, 0);   // Hash table offset
  writeU64LE(fsHeader + 0x38, hashTable.size());
  writeU64LE(fsHeader + 0x40, pfs0Offset);
  writeU64LE(fsHeader + 0x48, pfs0Raw.size());
  writeU64LE(fsHeader + 0x140, sectionCtr);

  return section;
}

// Build NCA IVFC RomFS section body + fill FsHeader
std::vector<uint8_t> buildNcaRomfsSection(const std::vector<uint8_t> &romfsRaw,
                                          uint8_t fsHeader[kNcaFsHeaderSize],
                                          uint64_t sectionCtr) {
  std::vector<uint8_t> level6 = romfsRaw;
  level6.resize(alignUp(std::max<size_t>(1, level6.size()), kIvfcBlockSize), 0);

  std::vector<uint8_t> level5 =
      hashBlocksSha256(level6.data(), level6.size(), kIvfcBlockSize);
  level5.resize(alignUp(level5.size(), kIvfcBlockSize), 0);

  std::vector<uint8_t> level4 =
      hashBlocksSha256(level5.data(), level5.size(), kIvfcBlockSize);
  level4.resize(alignUp(level4.size(), kIvfcBlockSize), 0);

  std::vector<uint8_t> level3 =
      hashBlocksSha256(level4.data(), level4.size(), kIvfcBlockSize);
  level3.resize(alignUp(level3.size(), kIvfcBlockSize), 0);

  std::vector<uint8_t> level2 =
      hashBlocksSha256(level3.data(), level3.size(), kIvfcBlockSize);
  level2.resize(alignUp(level2.size(), kIvfcBlockSize), 0);

  std::vector<uint8_t> level1 =
      hashBlocksSha256(level2.data(), level2.size(), kIvfcBlockSize);
  level1.resize(alignUp(level1.size(), kIvfcBlockSize), 0);

  // Master hash covers unpadded level1 hash count (level2 block count * 32)
  size_t masterHashInputSize = (level2.size() / kIvfcBlockSize) * 32;
  uint8_t masterHash[32];
  sha256CalculateHash(masterHash, level1.data(), masterHashInputSize);

  const uint64_t ofs1 = 0;
  const uint64_t ofs2 = ofs1 + level1.size();
  const uint64_t ofs3 = ofs2 + level2.size();
  const uint64_t ofs4 = ofs3 + level3.size();
  const uint64_t ofs5 = ofs4 + level4.size();
  const uint64_t ofs6 = ofs5 + level5.size();
  const uint64_t totalSize = alignUp(ofs6 + level6.size(), kNcaSectorSize);

  std::vector<uint8_t> section(totalSize, 0);
  memcpy(section.data() + ofs1, level1.data(), level1.size());
  memcpy(section.data() + ofs2, level2.data(), level2.size());
  memcpy(section.data() + ofs3, level3.data(), level3.size());
  memcpy(section.data() + ofs4, level4.data(), level4.size());
  memcpy(section.data() + ofs5, level5.data(), level5.size());
  memcpy(section.data() + ofs6, level6.data(), level6.size());

  const uint64_t offsets[6] = {ofs1, ofs2, ofs3, ofs4, ofs5, ofs6};
  const uint64_t sizes[6] = {level1.size(), level2.size(), level3.size(),
                             level4.size(), level5.size(), level6.size()};

  memset(fsHeader, 0, kNcaFsHeaderSize);
  writeU16LE(fsHeader + 0x00, 2);   // Version = 2
  fsHeader[0x02] = 0x00;            // FsType = RomFS
  fsHeader[0x03] = 0x03;            // HashType = IVFC HierarchicalIntegrity
  fsHeader[0x04] = 0x03;            // CryptType = AES-CTR

  uint8_t *ivfc = fsHeader + 0x08;
  memcpy(ivfc + 0x00, "IVFC", 4);
  writeU32LE(ivfc + 0x04, 0x00020000);
  writeU32LE(ivfc + 0x08, static_cast<uint32_t>(masterHashInputSize));
  writeU32LE(ivfc + 0x0C, 7);
  for (int i = 0; i < 6; i++) {
    uint8_t *lvl = ivfc + 0x10 + i * 24;
    writeU64LE(lvl + 0x00, offsets[i]);
    writeU64LE(lvl + 0x08, sizes[i]);
    writeU32LE(lvl + 0x10, kIvfcBlockPower);
    writeU32LE(lvl + 0x14, 0);
  }
  memcpy(ivfc + 0xC0, masterHash, 32);
  writeU64LE(fsHeader + 0x140, sectionCtr);

  return section;
}

struct BuiltSection {
  std::vector<uint8_t> plaintextBody;
  std::array<uint8_t, kNcaFsHeaderSize> fsHeader{};
  uint64_t sectionCtr = 0;
};

struct BuiltNca {
  std::string filename;  // "<32 hex>.nca" or "<32 hex>.cnmt.nca"
  std::vector<uint8_t> rawBytes;
  uint8_t sha256[32]{};
  uint8_t contentId[16]{};
};

void setCryptoGenerationFields(uint8_t *hdr, int keyGen) {
  if (keyGen <= 0) {
    hdr[0x206] = 0;
    hdr[0x220] = 0;
  } else if (keyGen == 1) {
    hdr[0x206] = 0;
    hdr[0x220] = 2;
  } else if (keyGen == 2) {
    hdr[0x206] = 2;
    hdr[0x220] = 3;
  } else {
    hdr[0x206] = 2;
    hdr[0x220] = static_cast<uint8_t>(keyGen + 1);
  }
}

BuiltNca assembleAndEncryptNca(uint8_t contentType, uint64_t titleId,
                               const SwitchKeySet &keys,
                               std::vector<BuiltSection> &sections,
                               bool isMetaCnmt) {
  uint8_t decKeyArea2[16];
  deriveDeterministicKey(titleId, static_cast<uint8_t>(contentType + 1),
                         decKeyArea2);

  uint8_t encKeyArea2[16];
  Aes128Context kaekCtx{};
  aes128ContextCreate(
      &kaekCtx, keys.keyAreaKeyApp[keys.selectedKeyGen].data(), true);
  aes128EncryptBlock(&kaekCtx, encKeyArea2, decKeyArea2);

  uint64_t totalSize = kNcaTotalHeaderSize;
  for (const auto &sec : sections) {
    totalSize += sec.plaintextBody.size();
  }

  std::vector<uint8_t> nca(totalSize, 0);
  uint8_t *hdr = nca.data();
  memcpy(hdr + 0x200, "NCA3", 4);
  hdr[0x204] = 0x00;  // DistributionType = Download
  hdr[0x205] = contentType;
  setCryptoGenerationFields(hdr, keys.selectedKeyGen);
  hdr[0x207] = 0x00;  // KeyAreaEncryptionKeyIndex = Application
  writeU64LE(hdr + 0x208, totalSize);
  writeU64LE(hdr + 0x210, titleId);
  writeU32LE(hdr + 0x218, 0);
  writeU32LE(hdr + 0x21C, 0x000C1100);  // SDK version 0.12.17.0
  memcpy(hdr + 0x320, encKeyArea2, 16);

  uint64_t curOfs = kNcaTotalHeaderSize;
  for (size_t i = 0; i < sections.size() && i < 4; i++) {
    uint64_t endOfs = curOfs + sections[i].plaintextBody.size();

    uint8_t *ent = hdr + 0x240 + i * 16;
    writeU32LE(ent + 0x00, static_cast<uint32_t>(curOfs / kNcaSectorSize));
    writeU32LE(ent + 0x04, static_cast<uint32_t>(endOfs / kNcaSectorSize));
    ent[0x08] = 0x01;

    uint8_t *fsDst = hdr + kNcaHeaderSize + i * kNcaFsHeaderSize;
    memcpy(fsDst, sections[i].fsHeader.data(), kNcaFsHeaderSize);
    sha256CalculateHash(hdr + 0x280 + i * 32, fsDst, kNcaFsHeaderSize);

    memcpy(nca.data() + curOfs, sections[i].plaintextBody.data(),
           sections[i].plaintextBody.size());
    cryptNcaSectionCtr(nca.data() + curOfs, sections[i].plaintextBody.size(),
                       decKeyArea2, sections[i].sectionCtr, curOfs);
    curOfs = endOfs;
  }

  encryptNcaHeaderXts(nca.data(), kNcaTotalHeaderSize, keys.headerKey);

  BuiltNca out;
  sha256CalculateHash(out.sha256, nca.data(), nca.size());
  memcpy(out.contentId, out.sha256, 16);

  char hexId[33];
  for (int i = 0; i < 16; i++) {
    snprintf(hexId + i * 2, 3, "%02x", out.contentId[i]);
  }
  out.filename =
      std::string(hexId) + (isMetaCnmt ? ".cnmt.nca" : ".nca");
  out.rawBytes = std::move(nca);
  return out;
}

bool patchOrBuildNpdm(const std::string &npdmPath, uint64_t titleId,
                      std::vector<uint8_t> &outNpdm) {
  std::string err;
  if (!npdmPath.empty() && readFileBytes(npdmPath, outNpdm, err) &&
      outNpdm.size() >= 0x80 && memcmp(outNpdm.data(), "META", 4) == 0) {
    uint32_t aci0Ofs = readU32LE(outNpdm.data() + 0x70);
    uint32_t aci0Size = readU32LE(outNpdm.data() + 0x74);
    uint32_t acidOfs = readU32LE(outNpdm.data() + 0x78);
    uint32_t acidSize = readU32LE(outNpdm.data() + 0x7C);

    if (aci0Ofs + 0x20 <= outNpdm.size() && aci0Size >= 0x20 &&
        memcmp(outNpdm.data() + aci0Ofs, "ACI0", 4) == 0) {
      writeU64LE(outNpdm.data() + aci0Ofs + 0x10, titleId);
    }
    if (acidOfs + 0x230 <= outNpdm.size() && acidSize >= 0x230 &&
        memcmp(outNpdm.data() + acidOfs, "ACID", 4) == 0) {
      // Zero ACID RSA signature & patch title_id_range_min / max
      memset(outNpdm.data() + acidOfs, 0, 0x100);
      writeU64LE(outNpdm.data() + acidOfs + 0x220, titleId);
      writeU64LE(outNpdm.data() + acidOfs + 0x228, titleId);
    }
    return true;
  }
  return false;
}

std::vector<uint8_t> buildFinalNacp(const ForwarderConfig &cfg) {
  std::vector<uint8_t> nacp(kNacpSize, 0);
  if (cfg.baseNacp.size() == kNacpSize) {
    nacp = cfg.baseNacp;
  }

  for (size_t i = 0; i < 16; i++) {
    uint8_t *lang = nacp.data() + i * 0x300;
    memset(lang, 0, 0x300);
    std::string t = cfg.title.substr(0, 0x1FF);
    std::string a = cfg.author.substr(0, 0xFF);
    memcpy(lang, t.data(), t.size());
    memcpy(lang + 0x200, a.data(), a.size());
  }

  memset(nacp.data() + 0x3060, 0, 0x10);
  std::string ver = cfg.version.substr(0, 0x0F);
  memcpy(nacp.data() + 0x3060, ver.data(), ver.size());

  writeU64LE(nacp.data() + 0x3038, cfg.titleId);  // PresenceGroupId
  writeU64LE(nacp.data() + 0x3070, cfg.titleId + 0x1000);  // AddOnContentBaseId
  writeU64LE(nacp.data() + 0x3078, cfg.titleId);  // SaveDataOwnerId
  writeU64LE(nacp.data() + 0x30B0, cfg.titleId);  // LocalCommunicationId[0]
  nacp[0x3025] = 0x00;  // StartupUserAccount = None
  nacp[0x3034] = 0x02;  // Screenshot = Enabled (or 0)
  nacp[0x3035] = 0x02;  // VideoCapture = Automatic
  return nacp;
}

std::vector<uint8_t> buildApplicationCnmt(uint64_t titleId,
                                          const BuiltNca &programNca,
                                          const BuiltNca &controlNca) {
  // PackagedContentMetaHeader (0x20) + ApplicationMetaExtendedHeader (0x10) +
  // 2 * PackagedContentInfo (2 * 0x38) + Digest (0x20) = 0xC0 bytes
  std::vector<uint8_t> cnmt(0xC0, 0);

  // PackagedContentMetaHeader
  writeU64LE(cnmt.data() + 0x00, titleId);
  writeU32LE(cnmt.data() + 0x08, 0);      // Version
  cnmt[0x0C] = 0x80;                      // ContentMetaType = Application
  cnmt[0x0D] = 0x00;
  writeU16LE(cnmt.data() + 0x0E, 0x10);   // ExtendedHeaderSize
  writeU16LE(cnmt.data() + 0x10, 2);      // ContentCount (Program + Control)
  writeU16LE(cnmt.data() + 0x12, 0);      // ContentMetaCount

  // ApplicationMetaExtendedHeader (0x20..0x2F)
  writeU64LE(cnmt.data() + 0x20, titleId + 0x800);  // PatchId

  auto writeContentInfo = [&](size_t ofs, const BuiltNca &nca, u8 type) {
    memcpy(cnmt.data() + ofs + 0x00, nca.sha256, 32);
    memcpy(cnmt.data() + ofs + 0x20, nca.contentId, 16);
    uint64_t sz = nca.rawBytes.size();
    for (int i = 0; i < 6; i++) {
      cnmt[ofs + 0x30 + i] = static_cast<uint8_t>((sz >> (i * 8)) & 0xFF);
    }
    cnmt[ofs + 0x36] = type;  // 1 = Program, 3 = Control
    cnmt[ofs + 0x37] = 0;
  };

  writeContentInfo(0x30, programNca, 1);
  writeContentInfo(0x68, controlNca, 3);

  // Digest at 0xA0 (SHA-256 of CNMT content 0x00..0x9F)
  sha256CalculateHash(cnmt.data() + 0xA0, cnmt.data(), 0xA0);
  return cnmt;
}

}  // namespace

bool NspBuilder::parseNroMetadata(const std::string &nroPath,
                                  NroMetadata &outMeta, std::string &outError) {
  outMeta = NroMetadata{};
  std::string norm = PathUtil::normalizeSdmcPath(nroPath);

  std::unique_ptr<FILE, FileCloser> fp(fopen(norm.c_str(), "rb"));
  if (!fp) {
    outError = "Cannot open NRO file: " + norm;
    return false;
  }

  struct stat st {};
  if (fstat(fileno(fp.get()), &st) != 0 || st.st_size < 0x80) {
    outError = "File is too small to be a valid NRO.";
    return false;
  }
  const uint64_t fileSize = static_cast<uint64_t>(st.st_size);

  uint8_t nroHdr[0x80] = {};
  if (fread(nroHdr, 1, sizeof(nroHdr), fp.get()) != sizeof(nroHdr)) {
    outError = "Failed to read NRO header.";
    return false;
  }
  if (memcmp(nroHdr + 0x10, "NRO0", 4) != 0) {
    outError = "Invalid NRO magic (expected NRO0 at 0x10).";
    return false;
  }
  outMeta.validNro = true;
  outMeta.title = fs::path(norm).stem().string();
  outMeta.author = "Homebrew";
  outMeta.version = "1.0.0";

  const uint32_t imageSize = readU32LE(nroHdr + 0x18);
  if (imageSize >= 0x80 && static_cast<uint64_t>(imageSize) + 0x38 <= fileSize) {
    uint8_t asetHdr[0x38] = {};
    if (fseek(fp.get(), static_cast<long>(imageSize), SEEK_SET) == 0 &&
        fread(asetHdr, 1, sizeof(asetHdr), fp.get()) == sizeof(asetHdr) &&
        memcmp(asetHdr, "ASET", 4) == 0) {
      outMeta.hasAset = true;
      const uint64_t iconOfs = readU64LE(asetHdr + 0x08);
      const uint64_t iconSz = readU64LE(asetHdr + 0x10);
      const uint64_t nacpOfs = readU64LE(asetHdr + 0x18);
      const uint64_t nacpSz = readU64LE(asetHdr + 0x20);

      if (iconSz > 4 && iconSz <= kMaxIconSize &&
          static_cast<uint64_t>(imageSize) + iconOfs + iconSz <= fileSize) {
        std::vector<uint8_t> jpg(static_cast<size_t>(iconSz));
        if (fseek(fp.get(), static_cast<long>(imageSize + iconOfs), SEEK_SET) ==
                0 &&
            fread(jpg.data(), 1, jpg.size(), fp.get()) == jpg.size() &&
            jpg[0] == 0xFF && jpg[1] == 0xD8) {
          outMeta.iconJpg = std::move(jpg);
          outMeta.hasEmbeddedIcon = true;
        }
      }

      if (nacpSz >= kNacpSize &&
          static_cast<uint64_t>(imageSize) + nacpOfs + kNacpSize <= fileSize) {
        std::vector<uint8_t> nacp(kNacpSize);
        if (fseek(fp.get(), static_cast<long>(imageSize + nacpOfs), SEEK_SET) ==
                0 &&
            fread(nacp.data(), 1, kNacpSize, fp.get()) == kNacpSize) {
          outMeta.nacpRaw = nacp;
          outMeta.hasEmbeddedNacp = true;

          // Extract AmericanEnglish / first non-empty language title & author
          for (size_t i = 0; i < 16; i++) {
            const char *tPtr =
                reinterpret_cast<const char *>(nacp.data() + i * 0x300);
            const char *aPtr =
                reinterpret_cast<const char *>(nacp.data() + i * 0x300 + 0x200);
            size_t tLen = strnlen(tPtr, 0x200);
            if (tLen > 0) {
              outMeta.title.assign(tPtr, tLen);
              size_t aLen = strnlen(aPtr, 0x100);
              if (aLen > 0) outMeta.author.assign(aPtr, aLen);
              break;
            }
          }
          const char *vPtr =
              reinterpret_cast<const char *>(nacp.data() + 0x3060);
          size_t vLen = strnlen(vPtr, 0x10);
          if (vLen > 0) outMeta.version.assign(vPtr, vLen);
        }
      }
    }
  }

  return true;
}

uint64_t NspBuilder::deriveDefaultTitleId(const std::string &nroPath) {
  std::string norm = PathUtil::normalizeSdmcPath(nroPath);
  uint8_t hash[32];
  sha256CalculateHash(hash, norm.data(), norm.size());
  uint64_t tid = 0x0500000000000000ULL;
  uint64_t middle = 0;
  for (int i = 0; i < 5; i++) {
    middle = (middle << 8) | hash[i];
  }
  // Keep in valid Switch application TitleID range 0x05xxxxxxxxxx0000
  tid |= (middle << 16);
  return tid;
}

bool NspBuilder::findForwarderExefs(std::string &outMainPath,
                                    std::string &outNpdmPath) {
  const char *candidates[][2] = {
      {"romfs:/forwarder/main", "romfs:/forwarder/main.npdm"},
      {"sdmc:/switch/Frog_Explorer/forwarder/main",
       "sdmc:/switch/Frog_Explorer/forwarder/main.npdm"},
      {"sdmc:/switch/forwarder/main", "sdmc:/switch/forwarder/main.npdm"},
  };
  for (const auto &pair : candidates) {
    std::error_code ec;
    if (fs::is_regular_file(pair[0], ec)) {
      outMainPath = pair[0];
      outNpdmPath = fs::is_regular_file(pair[1], ec) ? pair[1] : "";
      return true;
    }
  }
  return false;
}

bool NspBuilder::loadFallbackIcon(std::vector<uint8_t> &outJpg) {
  std::string err;
  if (readFileBytes("romfs:/icon/borealis.jpg", outJpg, err) &&
      outJpg.size() <= kMaxIconSize) {
    return true;
  }
  outJpg.clear();
  return false;
}

ForwarderBuildResult NspBuilder::buildNsp(
    const ForwarderConfig &cfg, const SwitchKeySet &keys,
    const std::atomic<bool> &cancelRequested,
    const std::function<void(int)> &progressPercentCb) {
  ForwarderBuildResult res;
  auto report = [&](int pct) {
    if (progressPercentCb) progressPercentCb(pct);
  };

  if (!keys.loaded) {
    res.errorMessage = "Encryption keys not loaded from /switch/prod.keys.";
    return res;
  }
  if (cfg.titleId < 0x0100000000000000ULL ||
      cfg.titleId > 0x0FFFFFFFFFFFFFFFULL) {
    res.errorMessage =
        "Title ID must be between 0100000000000000 and 0FFFFFFFFFFFFFFF.";
    return res;
  }

  report(5);
  std::vector<uint8_t> exefsMain;
  std::string err;
  if (!readFileBytes(cfg.exefsMainPath, exefsMain, err) || exefsMain.empty()) {
    res.errorMessage = "Failed to load forwarder ExeFS 'main':\n" + err;
    return res;
  }

  std::vector<uint8_t> exefsNpdm;
  if (!patchOrBuildNpdm(cfg.exefsNpdmPath, cfg.titleId, exefsNpdm)) {
    res.errorMessage =
        "Missing or invalid forwarder 'main.npdm' next to 'main'.\n"
        "Place main and main.npdm in sdmc:/switch/Frog_Explorer/forwarder/.";
    return res;
  }

  if (cancelRequested.load()) {
    res.cancelled = true;
    return res;
  }

  // 1. Build Program NCA (Section 0 = ExeFS PFS0, Section 1 = RomFS nextNroPath/nextArgv)
  report(20);
  std::vector<NamedBlob> exefsFiles = {
      {"main", std::move(exefsMain)},
      {"main.npdm", std::move(exefsNpdm)},
  };
  std::vector<uint8_t> exefsPfs0 = buildPfs0(exefsFiles);

  std::string nroPathArg = PathUtil::normalizeSdmcPath(cfg.nroPath);
  std::string argvStr = cfg.nroArgv.empty() ? nroPathArg : cfg.nroArgv;
  std::vector<NamedBlob> progRomfsFiles = {
      {"nextArgv", std::vector<uint8_t>(argvStr.begin(), argvStr.end())},
      {"nextNroPath",
       std::vector<uint8_t>(nroPathArg.begin(), nroPathArg.end())},
  };
  std::vector<uint8_t> progRomfs = buildFlatRomfs(progRomfsFiles);

  std::vector<BuiltSection> progSections(2);
  progSections[0].sectionCtr = 1;
  progSections[0].plaintextBody = buildNcaPfs0Section(
      exefsPfs0, progSections[0].fsHeader.data(), progSections[0].sectionCtr);
  progSections[1].sectionCtr = 2;
  progSections[1].plaintextBody = buildNcaRomfsSection(
      progRomfs, progSections[1].fsHeader.data(), progSections[1].sectionCtr);

  BuiltNca programNca =
      assembleAndEncryptNca(0x00, cfg.titleId, keys, progSections, false);

  if (cancelRequested.load()) {
    res.cancelled = true;
    return res;
  }

  // 2. Build Control NCA (Section 0 = RomFS containing control.nacp + icon_AmericanEnglish.dat)
  report(50);
  std::vector<uint8_t> finalNacp = buildFinalNacp(cfg);
  std::vector<NamedBlob> ctrlRomfsFiles;
  ctrlRomfsFiles.push_back({"control.nacp", std::move(finalNacp)});
  if (!cfg.iconJpg.empty()) {
    ctrlRomfsFiles.push_back({"icon_AmericanEnglish.dat", cfg.iconJpg});
  }
  std::vector<uint8_t> ctrlRomfs = buildFlatRomfs(ctrlRomfsFiles);

  std::vector<BuiltSection> ctrlSections(1);
  ctrlSections[0].sectionCtr = 1;
  ctrlSections[0].plaintextBody = buildNcaRomfsSection(
      ctrlRomfs, ctrlSections[0].fsHeader.data(), ctrlSections[0].sectionCtr);

  BuiltNca controlNca =
      assembleAndEncryptNca(0x02, cfg.titleId, keys, ctrlSections, false);

  if (cancelRequested.load()) {
    res.cancelled = true;
    return res;
  }

  // 3. Build Meta NCA (Section 0 = PFS0 containing <titleId>.cnmt)
  report(75);
  std::vector<uint8_t> cnmtBytes =
      buildApplicationCnmt(cfg.titleId, programNca, controlNca);
  char cnmtName[40];
  snprintf(cnmtName, sizeof(cnmtName), "Application_%016" PRIx64 ".cnmt",
           cfg.titleId);
  std::vector<uint8_t> metaPfs0 =
      buildPfs0({{std::string(cnmtName), std::move(cnmtBytes)}});

  std::vector<BuiltSection> metaSections(1);
  metaSections[0].sectionCtr = 1;
  metaSections[0].plaintextBody = buildNcaPfs0Section(
      metaPfs0, metaSections[0].fsHeader.data(), metaSections[0].sectionCtr);

  BuiltNca metaNca =
      assembleAndEncryptNca(0x01, cfg.titleId, keys, metaSections, true);

  if (cancelRequested.load()) {
    res.cancelled = true;
    return res;
  }

  // 4. Pack all 3 NCAs into outer PFS0 (.nsp)
  report(90);
  std::vector<NamedBlob> nspEntries = {
      {programNca.filename, std::move(programNca.rawBytes)},
      {controlNca.filename, std::move(controlNca.rawBytes)},
      {metaNca.filename, std::move(metaNca.rawBytes)},
  };
  std::vector<uint8_t> nspBytes = buildPfs0(nspEntries);

  std::string outPath = PathUtil::normalizeSdmcPath(cfg.outputNspPath);
  std::error_code ec;
  fs::create_directories(PathUtil::parentPath(outPath), ec);

  std::unique_ptr<FILE, FileCloser> outFp(fopen(outPath.c_str(), "wb"));
  if (!outFp) {
    res.errorMessage =
        "Failed to write NSP: " + outPath + " (" + strerror(errno) + ")";
    return res;
  }
  if (fwrite(nspBytes.data(), 1, nspBytes.size(), outFp.get()) !=
      nspBytes.size()) {
    res.errorMessage = "Write failed on NSP (" + std::string(strerror(errno)) + ")";
    return res;
  }
  fflush(outFp.get());

  report(100);
  res.success = true;
  res.outputPath = outPath;
  char sumBuf[256];
  snprintf(sumBuf, sizeof(sumBuf),
           "Title ID: %016" PRIX64 "\nNSP Size: %.1f KiB\nKeyGen: %02X",
           cfg.titleId, static_cast<double>(nspBytes.size()) / 1024.0,
           keys.selectedKeyGen);
  res.summary = sumBuf;
  return res;
}
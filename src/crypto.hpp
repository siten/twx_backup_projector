#pragma once

#include <boost/filesystem.hpp>

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

// SQLCipher cipher_compatibility 3, page 4096, PBKDF2-HMAC-SHA1, 64000 rounds.
// The passphrase is the ASCII string. This matches the verified pre-4.0 Backup.db.
void decrypt_sqlcipher3(const boost::filesystem::path& input_path, const boost::filesystem::path& destination,
                        std::string_view passphrase);

// Reusable AES-128-ECB range reader for BAK_*_TEXT / BAK_*_MEDIA files.
// Caches open file handles, file sizes, cipher context, and 1 MiB scratch buffers across slices.
class BakStreamReader {
 public:
  explicit BakStreamReader(std::string_view key16);
  ~BakStreamReader();
  BakStreamReader(const BakStreamReader&) = delete;
  BakStreamReader& operator=(const BakStreamReader&) = delete;

  void read_range(const boost::filesystem::path& input_path, std::uint64_t offset, std::uint64_t length,
                  const std::function<void(const std::uint8_t*, std::size_t)>& sink) const;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// Drop a single PKCS#7 tail. The indexed BAK range includes this tail.
std::vector<std::uint8_t> strip_pkcs7(std::vector<std::uint8_t> data);

// 128-byte RMFH header metadata.
struct RmfhHeader {
  std::uint16_t version = 0;
  std::uint8_t algorithm = 0;
  std::uint64_t key_id = 0;
  std::uint64_t file_size = 0;
};

RmfhHeader read_rmfh_header(const boost::filesystem::path& path);

// Stream one RMFH/RMFT body to destination (and optionally compute SHA-256 in the same pass).
// Fails if the GCM tag does not match.
void decrypt_rmfh_file(const boost::filesystem::path& input_path, const std::uint8_t* key, std::size_t key_size,
                       const boost::filesystem::path& destination, RmfhHeader* header,
                       std::string* sha256_out = nullptr);

// Decrypt an RMFH/RMFT body directly into memory. Fails if the GCM tag does not match.
std::vector<std::uint8_t> decrypt_rmfh_bytes(const boost::filesystem::path& input_path, const std::uint8_t* key,
                                             std::size_t key_size, RmfhHeader* header = nullptr);

// Verify RMFH/RMFT header, tail, and GCM tag without writing plaintext to disk.
void verify_rmfh_file(const boost::filesystem::path& input_path, const std::uint8_t* key, std::size_t key_size,
                      RmfhHeader* header = nullptr);

// Streaming SHA-256 helper.
class Sha256Hasher {
 public:
  Sha256Hasher();
  ~Sha256Hasher();
  Sha256Hasher(const Sha256Hasher&) = delete;
  Sha256Hasher& operator=(const Sha256Hasher&) = delete;

  void update(const void* data, std::size_t size);
  std::string finish_hex();

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

std::string sha256_hex(const std::uint8_t* data, std::size_t size);
std::string sha256_file(const boost::filesystem::path& path);

#include "crypto.hpp"

#include "common.hpp"

#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <boost/nowide/fstream.hpp>

#include <algorithm>
#include <array>
#include <cstring>
#include <iomanip>
#include <limits>
#include <map>
#include <sstream>
#include <stdexcept>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace {
constexpr std::size_t kPage = 4096;
constexpr std::size_t kReserve = 48;
constexpr std::size_t kIv = 16;
constexpr std::size_t kHmac = 20;
constexpr int kKdfRounds = 64000;

std::string hex_bytes(const unsigned char* data, std::size_t size) {
  std::ostringstream out;
  out << std::hex << std::setfill('0');
  for (std::size_t i = 0; i < size; ++i) out << std::setw(2) << static_cast<int>(data[i]);
  return out.str();
}

std::uint64_t read_u64_le(const std::uint8_t* data) {
  std::uint64_t value = 0;
  for (int i = 0; i < 8; ++i) value |= static_cast<std::uint64_t>(data[i]) << (8 * i);
  return value;
}

std::uint16_t read_u16_le(const std::uint8_t* data) {
  return static_cast<std::uint16_t>(data[0] | (data[1] << 8));
}

std::vector<std::uint8_t> pbkdf2(std::string_view password, const std::uint8_t* salt, std::size_t salt_size, int rounds) {
  std::vector<std::uint8_t> key(32);
  require(PKCS5_PBKDF2_HMAC(password.data(), static_cast<int>(password.size()), salt, static_cast<int>(salt_size), rounds,
                            EVP_sha1(), static_cast<int>(key.size()), key.data()) == 1,
          "PBKDF2 failed");
  return key;
}

void aes_cbc_decrypt(const std::uint8_t* key, const std::uint8_t* iv, const std::uint8_t* input, std::size_t size,
                     std::uint8_t* output) {
  require(size % 16 == 0, "AES-CBC size is not a multiple of 16");
  std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
  require(static_cast<bool>(ctx), "failed to create AES-CBC context");
  require(EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_cbc(), nullptr, key, iv) == 1, "AES-CBC init failed");
  require(EVP_CIPHER_CTX_set_padding(ctx.get(), 0) == 1, "failed to disable AES-CBC padding");
  int produced = 0;
  require(EVP_DecryptUpdate(ctx.get(), output, &produced, input, static_cast<int>(size)) == 1, "AES-CBC decrypt failed");
  int final_size = 0;
  require(EVP_DecryptFinal_ex(ctx.get(), output + produced, &final_size) == 1, "AES-CBC final failed");
  require(static_cast<std::size_t>(produced + final_size) == size, "AES-CBC output length mismatch");
}

void write_page(std::ostream& output, const std::uint8_t* page, std::size_t page_index, const std::vector<std::uint8_t>& enc_key,
                const std::vector<std::uint8_t>& hmac_key, std::vector<std::uint8_t>& plain, std::vector<std::uint8_t>& body) {
  const bool first = page_index == 0;
  const std::size_t start = first ? 16 : 0;
  constexpr std::size_t iv_at = kPage - kReserve;
  const std::size_t cipher_size = iv_at - start;
  std::array<std::uint8_t, kHmac> expect{};
  std::memcpy(expect.data(), page + iv_at + kIv, kHmac);

  std::vector<std::uint8_t> mac_input(page + start, page + iv_at + kIv);
  const auto page_number = static_cast<std::uint32_t>(page_index + 1);
  std::uint8_t number[4] = {
      static_cast<std::uint8_t>(page_number),
      static_cast<std::uint8_t>(page_number >> 8),
      static_cast<std::uint8_t>(page_number >> 16),
      static_cast<std::uint8_t>(page_number >> 24),
  };
  mac_input.insert(mac_input.end(), number, number + 4);
  std::array<std::uint8_t, EVP_MAX_MD_SIZE> mac{};
  unsigned int mac_len = 0;
  require(HMAC(EVP_sha1(), hmac_key.data(), static_cast<int>(hmac_key.size()), mac_input.data(), mac_input.size(), mac.data(),
               &mac_len) != nullptr,
          "HMAC computation failed");
  require(mac_len >= kHmac && std::memcmp(mac.data(), expect.data(), kHmac) == 0,
          "Backup.db page " + std::to_string(page_index + 1) + " HMAC verification failed");

  aes_cbc_decrypt(enc_key.data(), page + iv_at, page + start, cipher_size, body.data());
  std::fill(plain.begin(), plain.end(), 0);
  if (first) {
    static constexpr char kHeader[] = "SQLite format 3";
    std::memcpy(plain.data(), kHeader, 16);
    std::memcpy(plain.data() + 16, body.data(), cipher_size);
  } else {
    std::memcpy(plain.data(), body.data(), cipher_size);
  }
  output.write(reinterpret_cast<const char*>(plain.data()), static_cast<std::streamsize>(plain.size()));
  require(static_cast<bool>(output), "failed to write decrypted page");
}

}  // namespace

void decrypt_sqlcipher3(const boost::filesystem::path& input_path, const boost::filesystem::path& destination,
                        std::string_view passphrase) {
  boost::nowide::ifstream input(host_open_path(input_path), std::ios::binary);
  require(static_cast<bool>(input), "failed to open file: " + path_text(input_path));
  input.seekg(0, std::ios::end);
  require(input.tellg() >= 0, "failed to get file size: " + path_text(input_path));
  const auto file_size = static_cast<std::uint64_t>(input.tellg());
  require(file_size >= kPage && file_size % kPage == 0,
          "Backup.db size is not a multiple of 4096: " + path_text(input_path));
  require(!passphrase.empty(), "passphrase is empty");

  std::vector<std::uint8_t> page(kPage);
  input.seekg(0);
  input.read(reinterpret_cast<char*>(page.data()), static_cast<std::streamsize>(page.size()));
  require(static_cast<bool>(input), "failed to read file: " + path_text(input_path));

  const auto enc_key = pbkdf2(passphrase, page.data(), 16, kKdfRounds);
  std::array<std::uint8_t, 16> hmac_salt{};
  for (std::size_t i = 0; i < hmac_salt.size(); ++i) hmac_salt[i] = static_cast<std::uint8_t>(page[i] ^ 0x3a);
  const auto hmac_key = pbkdf2(std::string_view(reinterpret_cast<const char*>(enc_key.data()), enc_key.size()),
                                hmac_salt.data(), hmac_salt.size(), 2);

  boost::nowide::ofstream output(host_open_path(destination), std::ios::binary);
  require(static_cast<bool>(output), "failed to create decrypted database: " + path_text(destination));
  std::vector<std::uint8_t> plain(kPage);
  std::vector<std::uint8_t> body(kPage);
  write_page(output, page.data(), 0, enc_key, hmac_key, plain, body);
  const auto pages = file_size / kPage;
  for (std::uint64_t page_index = 1; page_index < pages; ++page_index) {
    input.read(reinterpret_cast<char*>(page.data()), static_cast<std::streamsize>(page.size()));
    require(static_cast<bool>(input), "failed to read file: " + path_text(input_path));
    write_page(output, page.data(), static_cast<std::size_t>(page_index), enc_key, hmac_key, plain, body);
  }
}

struct BakStreamReader::Impl {
  static constexpr std::size_t kChunk = 1 << 20;

  struct OpenFile {
    boost::nowide::ifstream stream;
    std::uint64_t size = 0;
  };

  std::vector<std::uint8_t> cipher;
  std::vector<std::uint8_t> plain;
  std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx{nullptr, EVP_CIPHER_CTX_free};
  std::map<std::string, OpenFile> files;

  explicit Impl(std::string_view key16)
      : cipher(kChunk), plain(kChunk + EVP_MAX_BLOCK_LENGTH), ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free) {
    require(key16.size() == 16, "BAK key must be 16 bytes");
    require(static_cast<bool>(ctx), "failed to create AES-ECB context");
    require(EVP_DecryptInit_ex(ctx.get(), EVP_aes_128_ecb(), nullptr,
                               reinterpret_cast<const std::uint8_t*>(key16.data()), nullptr) == 1,
            "AES-ECB init failed");
    require(EVP_CIPHER_CTX_set_padding(ctx.get(), 0) == 1, "failed to disable AES-ECB padding");
  }

  OpenFile& open(const boost::filesystem::path& input_path) {
    const auto key = path_text(input_path);
    const auto found = files.find(key);
    if (found != files.end()) return found->second;
    OpenFile entry;
    entry.stream.open(host_open_path(input_path), std::ios::binary);
    require(static_cast<bool>(entry.stream), "failed to open BAK file: " + key);
    entry.stream.seekg(0, std::ios::end);
    require(entry.stream.tellg() >= 0, "failed to get BAK size: " + key);
    entry.size = static_cast<std::uint64_t>(entry.stream.tellg());
    return files.emplace(key, std::move(entry)).first->second;
  }
};

BakStreamReader::BakStreamReader(std::string_view key16) : impl_(std::make_unique<Impl>(key16)) {}

BakStreamReader::~BakStreamReader() = default;

void BakStreamReader::read_range(const boost::filesystem::path& input_path, std::uint64_t offset, std::uint64_t length,
                                 const std::function<void(const std::uint8_t*, std::size_t)>& sink) const {
  require(length > 0 && length % 16 == 0 && offset % 16 == 0, "BAK slice offset or length is not a multiple of 16");
  require(offset <= static_cast<std::uint64_t>((std::numeric_limits<std::streamoff>::max)()),
          "BAK slice out of range: " + path_text(input_path));
  auto& file = impl_->open(input_path);
  require(offset <= file.size && length <= file.size - offset, "BAK slice out of range: " + path_text(input_path));
  file.stream.clear();
  file.stream.seekg(static_cast<std::streamoff>(offset));
  require(static_cast<bool>(file.stream), "failed to seek BAK slice: " + path_text(input_path));

  auto left = length;
  while (left > 0) {
    const auto chunk = static_cast<std::size_t>(std::min<std::uint64_t>(left, Impl::kChunk));
    file.stream.read(reinterpret_cast<char*>(impl_->cipher.data()), static_cast<std::streamsize>(chunk));
    require(static_cast<bool>(file.stream), "failed to read BAK slice: " + path_text(input_path));
    int produced = 0;
    require(EVP_DecryptUpdate(impl_->ctx.get(), impl_->plain.data(), &produced, impl_->cipher.data(),
                              static_cast<int>(chunk)) == 1,
            "AES-ECB decrypt failed");
    require(produced == static_cast<int>(chunk), "AES-ECB output length mismatch");
    sink(impl_->plain.data(), static_cast<std::size_t>(produced));
    left -= chunk;
  }
}

std::vector<std::uint8_t> strip_pkcs7(std::vector<std::uint8_t> data) {
  require(!data.empty(), "PKCS7 data is empty");
  const auto pad = data.back();
  require(pad >= 1 && pad <= 16 && data.size() >= pad, "invalid PKCS7 padding length");
  require(std::all_of(data.end() - pad, data.end(), [pad](std::uint8_t byte) { return byte == pad; }),
          "invalid PKCS7 padding bytes");
  data.resize(data.size() - pad);
  return data;
}

RmfhHeader read_rmfh_header(const boost::filesystem::path& path) {
  constexpr std::size_t kBlock = 128;
  static constexpr std::uint8_t kHead[] = {0x52, 0x4d, 0x46, 0x48, 0xcc, 0x9d, 0x3d, 0x60};
  boost::nowide::ifstream input(host_open_path(path), std::ios::binary);
  require(static_cast<bool>(input), "failed to open file: " + path_text(path));
  input.seekg(0, std::ios::end);
  require(input.tellg() >= 0, "failed to get file size: " + path_text(path));
  const auto size = static_cast<std::uint64_t>(input.tellg());
  require(size >= kBlock * 2, path_text(path) + " is not an RMFH file");
  input.seekg(0);
  std::uint8_t head[kBlock];
  input.read(reinterpret_cast<char*>(head), static_cast<std::streamsize>(kBlock));
  require(static_cast<bool>(input), "failed to read file: " + path_text(path));
  require(std::memcmp(head, kHead, sizeof(kHead)) == 0, path_text(path) + " is not an RMFH file");
  RmfhHeader header;
  header.version = read_u16_le(head + 8);
  header.algorithm = head[10];
  header.key_id = read_u64_le(head + 11);
  header.file_size = size;
  return header;
}

namespace {
template <typename OnSize, typename Sink>
void stream_rmfh_payload(const boost::filesystem::path& input_path, const std::uint8_t* key, std::size_t key_size,
                         RmfhHeader* header, OnSize&& on_payload_size, Sink&& sink) {
  constexpr std::size_t kBlock = 128;
  static constexpr std::uint8_t kHead[] = {0x52, 0x4d, 0x46, 0x48, 0xcc, 0x9d, 0x3d, 0x60};
  static constexpr std::uint8_t kTail[] = {0x52, 0x4d, 0x46, 0x54, 0xa7, 0x26, 0xb7, 0x33};
  boost::nowide::ifstream input(host_open_path(input_path), std::ios::binary);
  require(static_cast<bool>(input), "failed to open file: " + path_text(input_path));
  input.seekg(0, std::ios::end);
  require(input.tellg() >= 0, "failed to get file size: " + path_text(input_path));
  const auto size = static_cast<std::uint64_t>(input.tellg());
  require(size >= kBlock * 2, "RMFH file shorter than 256 bytes");
  std::uint8_t head[kBlock];
  std::uint8_t tail[kBlock];
  input.seekg(0);
  input.read(reinterpret_cast<char*>(head), static_cast<std::streamsize>(kBlock));
  input.seekg(static_cast<std::streamoff>(size - kBlock));
  input.read(reinterpret_cast<char*>(tail), static_cast<std::streamsize>(kBlock));
  require(static_cast<bool>(input), "failed to read file: " + path_text(input_path));
  require(std::memcmp(head, kHead, sizeof(kHead)) == 0, "not an RMFH file");
  require(std::memcmp(tail, kTail, sizeof(kTail)) == 0, "RMFT tail magic mismatch");
  const auto version = read_u16_le(head + 8);
  const auto algorithm = head[10];
  const auto key_id = read_u64_le(head + 11);
  require(version == 1 || version == 2, "unsupported RMFH version " + std::to_string(version));
  require(read_u16_le(tail + 8) == 1, "unsupported RMFT version");
  const std::size_t expect = algorithm == 1 ? 16 : algorithm == 2 ? 32 : 0;
  require(expect != 0, "unsupported RMFH algorithm " + std::to_string(algorithm));
  require(key_size == expect, "key size does not match RMFH algorithm");
  if (header != nullptr) {
    header->version = version;
    header->algorithm = algorithm;
    header->key_id = key_id;
    header->file_size = size;
  }

  std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
  require(static_cast<bool>(ctx), "failed to create AES-GCM context");
  const auto* cipher_type = algorithm == 1 ? EVP_aes_128_gcm() : EVP_aes_256_gcm();
  require(EVP_DecryptInit_ex(ctx.get(), cipher_type, nullptr, nullptr, nullptr) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1 &&
              EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key, head + 19) == 1,
          "AES-GCM init failed");

  const auto payload_size = size - 2 * kBlock;
  on_payload_size(payload_size);
  input.seekg(static_cast<std::streamoff>(kBlock));
  require(static_cast<bool>(input), "failed to seek RMFH payload: " + path_text(input_path));
  constexpr std::size_t kChunk = 1 << 20;
  std::vector<std::uint8_t> encrypted(kChunk);
  std::vector<std::uint8_t> plaintext(kChunk + EVP_MAX_BLOCK_LENGTH);
  auto remaining = payload_size;
  while (remaining > 0) {
    const auto chunk = static_cast<std::size_t>(std::min<std::uint64_t>(remaining, kChunk));
    input.read(reinterpret_cast<char*>(encrypted.data()), static_cast<std::streamsize>(chunk));
    require(static_cast<bool>(input), "failed to read file: " + path_text(input_path));
    int produced = 0;
    require(EVP_DecryptUpdate(ctx.get(), plaintext.data(), &produced, encrypted.data(), static_cast<int>(chunk)) == 1,
            "AES-GCM decrypt failed");
    if (produced > 0) sink(plaintext.data(), static_cast<std::size_t>(produced));
    remaining -= chunk;
  }
  require(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, 16, tail + 10) == 1, "failed to set GCM tag");
  int produced = 0;
  require(EVP_DecryptFinal_ex(ctx.get(), plaintext.data(), &produced) == 1, "RMFH GCM verification failed");
  if (produced > 0) sink(plaintext.data(), static_cast<std::size_t>(produced));
}
}  // namespace

void decrypt_rmfh_file(const boost::filesystem::path& input_path, const std::uint8_t* key, std::size_t key_size,
                       const boost::filesystem::path& destination, RmfhHeader* header, std::string* sha256_out) {
  boost::nowide::ofstream output(host_open_path(destination), std::ios::binary);
  require(static_cast<bool>(output), "failed to create file: " + path_text(destination));
  std::unique_ptr<Sha256Hasher> hasher;
  if (sha256_out != nullptr) hasher = std::make_unique<Sha256Hasher>();
  stream_rmfh_payload(
      input_path, key, key_size, header, [](std::uint64_t) {},
      [&](const std::uint8_t* data, std::size_t size) {
        if (hasher) hasher->update(data, size);
        output.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(size));
        require(static_cast<bool>(output), "failed to write file: " + path_text(destination));
      });
  output.flush();
  require(static_cast<bool>(output), "failed to write file: " + path_text(destination));
  if (hasher) *sha256_out = hasher->finish_hex();
}

std::vector<std::uint8_t> decrypt_rmfh_bytes(const boost::filesystem::path& input_path, const std::uint8_t* key,
                                             std::size_t key_size, RmfhHeader* header) {
  std::vector<std::uint8_t> out;
  stream_rmfh_payload(
      input_path, key, key_size, header,
      [&](std::uint64_t payload_size) {
        require(payload_size <= out.max_size(), "RMFH payload too large for memory");
        out.reserve(static_cast<std::size_t>(payload_size));
      },
      [&](const std::uint8_t* data, std::size_t size) { out.insert(out.end(), data, data + size); });
  return out;
}

void verify_rmfh_file(const boost::filesystem::path& input_path, const std::uint8_t* key, std::size_t key_size,
                      RmfhHeader* header) {
  stream_rmfh_payload(
      input_path, key, key_size, header, [](std::uint64_t) {}, [](const std::uint8_t*, std::size_t) {});
}

struct Sha256Hasher::Impl {
  std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx{EVP_MD_CTX_new(), EVP_MD_CTX_free};
};

Sha256Hasher::Sha256Hasher() : impl_(std::make_unique<Impl>()) {
  require(static_cast<bool>(impl_->ctx) && EVP_DigestInit_ex(impl_->ctx.get(), EVP_sha256(), nullptr) == 1,
          "SHA256 failed");
}

Sha256Hasher::~Sha256Hasher() = default;

void Sha256Hasher::update(const void* data, std::size_t size) {
  require(EVP_DigestUpdate(impl_->ctx.get(), data, size) == 1, "SHA256 failed");
}

std::string Sha256Hasher::finish_hex() {
  unsigned char digest[EVP_MAX_MD_SIZE];
  unsigned int length = 0;
  require(EVP_DigestFinal_ex(impl_->ctx.get(), digest, &length) == 1, "SHA256 failed");
  return hex_bytes(digest, length);
}

std::string sha256_hex(const std::uint8_t* data, std::size_t size) {
  unsigned char digest[EVP_MAX_MD_SIZE];
  unsigned int length = 0;
  static const std::uint8_t kEmpty = 0;
  require(EVP_Digest(size == 0 ? &kEmpty : data, size, digest, &length, EVP_sha256(), nullptr) == 1, "SHA256 failed");
  return hex_bytes(digest, length);
}

std::string sha256_file(const boost::filesystem::path& path) {
  Sha256Hasher hasher;
#ifdef _WIN32
  const auto opened = host_open_path(path);
  HANDLE raw = INVALID_HANDLE_VALUE;
  for (int attempt = 0; attempt < 6; ++attempt) {
    raw = CreateFileW(opened.wstring().c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                       nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (raw != INVALID_HANDLE_VALUE) break;
    const auto code = GetLastError();
    if ((code == ERROR_SHARING_VIOLATION || code == ERROR_LOCK_VIOLATION) && attempt + 1 < 6) {
      Sleep(200);
      continue;
    }
    throw std::runtime_error("failed to read attachment " + path_text(path) + " (" + std::to_string(code) + ")");
  }
  struct CloseHandleGuard {
    HANDLE handle = INVALID_HANDLE_VALUE;
    ~CloseHandleGuard() {
      if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle);
    }
  } guard;
  guard.handle = raw;
  LARGE_INTEGER size{};
  if (!GetFileSizeEx(raw, &size) || size.QuadPart < 0) {
    throw std::runtime_error("failed to read attachment " + path_text(path) + " (" + std::to_string(GetLastError()) + ")");
  }
  std::vector<std::uint8_t> buffer(1 << 20);
  auto left = static_cast<std::uint64_t>(size.QuadPart);
  while (left > 0) {
    const auto chunk = static_cast<DWORD>(std::min<std::uint64_t>(left, buffer.size()));
    DWORD got = 0;
    if (!ReadFile(raw, buffer.data(), chunk, &got, nullptr) || got == 0) {
      throw std::runtime_error("failed to read attachment " + path_text(path) + " (" + std::to_string(GetLastError()) + ")");
    }
    hasher.update(buffer.data(), got);
    left -= got;
  }
#else
  boost::nowide::ifstream input(host_open_path(path), std::ios::binary);
  require(static_cast<bool>(input), "failed to read attachment " + path_text(path));
  std::vector<std::uint8_t> buffer(1 << 20);
  while (input.read(reinterpret_cast<char*>(buffer.data()), static_cast<std::streamsize>(buffer.size()))) {
    hasher.update(buffer.data(), buffer.size());
  }
  const auto tail = input.gcount();
  if (tail > 0) hasher.update(buffer.data(), static_cast<std::size_t>(tail));
  require(input.eof(), "failed to read attachment " + path_text(path));
#endif
  return hasher.finish_hex();
}

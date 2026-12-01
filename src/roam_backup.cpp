#include "roam_backup.hpp"

#include "catalog_store.hpp"
#include "common.hpp"
#include "crypto.hpp"
#include "phone_store.hpp"
#include "proto_reader.hpp"
#include "twx_xml.hpp"

#include <spdlog/spdlog.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <functional>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <boost/nowide/fstream.hpp>

namespace {

using KeyMap = std::map<std::uint64_t, std::vector<std::uint8_t>>;

struct MediaRef {
  int media_type = 0;
  std::string media_id;
};

struct PendingMessage {
  BackupMessage record;
  std::vector<MediaRef> media;
  std::vector<std::uint8_t> raw;
  // backup_file id of the chat package that held this record. The phone path leaves it at 0.
  std::int64_t source_file_id = 0;
};

struct PackageBody {
  std::vector<PendingMessage> messages;
  bool structure_ok = false;
};

struct OpenedPlain {
  std::optional<std::vector<std::uint8_t>> plain;
  std::uint64_t key_id = 0;
  int version = 0;
  bool missing_key = false;
};

struct MediaPayload {
  std::string temp_file_path;
  std::uint64_t byte_size = 0;
  std::string sha256;
  // backup_file id that supplied these bytes (media_file or media_tar). 0 means none.
  std::int64_t source_file_id = 0;
  std::string source_locator;
};

struct ConversationDir {
  boost::filesystem::path dir;
  std::vector<boost::filesystem::path> packages;
};

int hex_value(char ch) {
  if (ch >= '0' && ch <= '9') return ch - '0';
  if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
  if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
  return -1;
}

std::vector<std::uint8_t> decode_hex(const std::string& text, const std::string& where) {
  require(text.size() % 2 == 0, where + "key hex length is odd");
  std::vector<std::uint8_t> bytes;
  bytes.reserve(text.size() / 2);
  for (std::size_t i = 0; i < text.size(); i += 2) {
    const auto high = hex_value(text[i]);
    const auto low = hex_value(text[i + 1]);
    require(high >= 0 && low >= 0, where + "key contains non-hex characters");
    bytes.push_back(static_cast<std::uint8_t>((high << 4) | low));
  }
  require(bytes.size() == 16 || bytes.size() == 32, where + "key must be 16 or 32 bytes");
  return bytes;
}

KeyMap load_keys(const boost::filesystem::path& path) {
  const auto bytes = read_file(path);
  std::string text(reinterpret_cast<const char*>(bytes.data()), bytes.size());
  KeyMap keys;
  std::size_t line_no = 0;
  std::size_t cursor = 0;
  while (cursor <= text.size()) {
    auto end = text.find('\n', cursor);
    if (end == std::string::npos) end = text.size();
    auto line = text.substr(cursor, end - cursor);
    cursor = end + 1;
    ++line_no;
    if (line_no == 1 && line.compare(0, 3, "\xef\xbb\xbf") == 0) line.erase(0, 3);
    if (!line.empty() && line.back() == '\r') line.pop_back();
    const auto comment = line.find('#');
    if (comment != std::string::npos) line.resize(comment);
    std::uint64_t id = 0;
    std::string hex;
    std::size_t used = 0;
    while (used < line.size() && (line[used] == ' ' || line[used] == '\t')) ++used;
    if (used >= line.size()) {
      if (cursor > text.size()) break;
      continue;
    }
    const auto where = "key file line " + std::to_string(line_no) + ": ";
    const auto id_end = line.find_first_of(" \t", used);
    require(id_end != std::string::npos, where + "expected key_id and hex_key");
    const auto id_text = line.substr(used, id_end - used);
    auto hex_begin = line.find_first_not_of(" \t", id_end);
    require(hex_begin != std::string::npos, where + "expected key_id and hex_key");
    auto hex_end = line.find_first_of(" \t", hex_begin);
    if (hex_end == std::string::npos) hex_end = line.size();
    require(line.find_first_not_of(" \t", hex_end) == std::string::npos, where + "expected key_id and hex_key");
    hex = line.substr(hex_begin, hex_end - hex_begin);
    require(id_text[0] != '-' && id_text[0] != '+', where + "key_id cannot have a sign");
    try {
      const int base = id_text.size() > 2 && id_text[0] == '0' && (id_text[1] == 'x' || id_text[1] == 'X') ? 16 : 10;
      std::size_t consumed = 0;
      id = std::stoull(id_text, &consumed, base);
      require(consumed == id_text.size(), where + "invalid key_id");
    } catch (const std::exception&) {
      throw std::runtime_error(where + "invalid key_id");
    }
    auto decoded = decode_hex(hex, where);
    require(keys.emplace(id, std::move(decoded)).second, where + "duplicate key_id");
    if (cursor > text.size()) break;
  }
  require(!keys.empty(), "no keys found in key file");
  return keys;
}

bool path_less(const boost::filesystem::path& left, const boost::filesystem::path& right) {
  return path_text(left) < path_text(right);
}

OpenedPlain open_package(const boost::filesystem::path& path, const KeyMap& keys) {
  OpenedPlain opened;
  const auto header = read_rmfh_header(path);
  opened.key_id = header.key_id;
  const auto found = keys.find(opened.key_id);
  if (found == keys.end()) {
    opened.missing_key = true;
    SPDLOG_WARN("{}: missing key {} (0x{:x}), skipped", path_text(path), opened.key_id, opened.key_id);
    return opened;
  }
  RmfhHeader decrypted_header;
  opened.plain = decrypt_rmfh_bytes(path, found->second.data(), found->second.size(), &decrypted_header);
  opened.version = decrypted_header.version;
  return opened;
}

PendingMessage parse_package_message(const std::vector<std::uint8_t>& bytes, const boost::filesystem::path& path) {
  PendingMessage parsed;
  parsed.record.status = 2;
  std::vector<std::string> ids;
  std::vector<int> types;
  ProtoReader reader(bytes.data(), bytes.size());
  ProtoField field;
  while (reader.next(field)) {
    if (field.id == 1 && field.wire == 0) {
      parsed.record.type = as_int32(field.varint);
    } else if (field.id == 2 && field.wire == 2) {
      parsed.record.from = proto_utf8(field.bytes, "sender");
    } else if (field.id == 3 && field.wire == 2) {
      parsed.record.to = proto_utf8(field.bytes, "receiver");
    } else if (field.id == 4 && field.wire == 2) {
      parsed.record.content = proto_utf8(field.bytes, "message content");
    } else if (field.id == 5 && field.wire == 0) {
      parsed.record.create_ms = field.varint;
    } else if (field.id == 6 && field.wire == 2) {
      parsed.record.msgsource = proto_utf8(field.bytes, "msgsource");
    } else if (field.id == 7 && field.wire == 0) {
      parsed.record.svr_id = field.varint;
    } else if (field.id == 8 && field.wire == 0) {
      parsed.record.seq = field.varint;
    } else if (field.id == 9 && field.wire == 2) {
      ids.push_back(proto_utf8(field.bytes, "media id"));
    } else if (field.id == 10 && field.wire == 0) {
      types.push_back(as_int32(field.varint));
    }
  }
  if (ids.size() != types.size()) {
    SPDLOG_WARN("{}: media id count does not match media type count; pairing shorter prefix", path_text(path));
  }
  const auto count = std::min(ids.size(), types.size());
  for (std::size_t i = 0; i < count; ++i) {
    if (ids[i].empty()) continue;
    MediaRef ref;
    ref.media_type = types[i];
    ref.media_id = std::move(ids[i]);
    parsed.media.push_back(std::move(ref));
  }
  if (parsed.record.type != 49 && is_stored_app_type(parsed.record.type)) parsed.record.type = 49;
  parsed.raw = bytes;
  return parsed;
}

PackageBody parse_package(const std::vector<std::uint8_t>& plain, const boost::filesystem::path& path) {
  PackageBody parsed;
  ProtoReader top(plain.data(), plain.size());
  ProtoField field;
  std::vector<std::uint8_t> body;
  int bodies = 0;
  int extras = 0;
  while (top.next(field)) {
    if (field.id == 1 && field.wire == 2) {
      if (bodies == 0) body = field.bytes;
      ++bodies;
    } else if (field.id == 2 && field.wire == 2) {
      ++extras;
    }
  }
  if (bodies != 1) {
    SPDLOG_WARN("{}: unexpected ChatPackage structure, skipped", path_text(path));
    return parsed;
  }
  ProtoReader nested(body.data(), body.size());
  while (nested.next(field)) {
    if (field.id == 1 && field.wire == 2) parsed.messages.push_back(parse_package_message(field.bytes, path));
  }
  if (parsed.messages.size() != static_cast<std::size_t>(extras)) {
    SPDLOG_WARN("{}: message count does not match attachment count, skipped", path_text(path));
    parsed.messages.clear();
    return parsed;
  }
  parsed.structure_ok = true;
  return parsed;
}

std::vector<ConversationDir> find_conversations(const boost::filesystem::path& root) {
  std::vector<ConversationDir> conversations;
  for (boost::filesystem::recursive_directory_iterator it(host_open_path(root)), end; it != end; ++it) {
    if (!boost::filesystem::is_directory(host_open_path(it->path()))) continue;
    if (path_text(it->path().filename()) != "ChatPackage") continue;
    ConversationDir conversation;
    conversation.dir = it->path().parent_path();
    for (boost::filesystem::directory_iterator child(host_open_path(it->path())), child_end; child != child_end;
         ++child) {
      if (boost::filesystem::is_regular_file(host_open_path(child->path()))) conversation.packages.push_back(child->path());
    }
    std::sort(conversation.packages.begin(), conversation.packages.end(), path_less);
    if (!conversation.packages.empty()) conversations.push_back(std::move(conversation));
    it.disable_recursion_pending();
  }
  std::sort(conversations.begin(), conversations.end(),
            [](const ConversationDir& left, const ConversationDir& right) { return path_less(left.dir, right.dir); });
  return conversations;
}

std::string account_name(const boost::filesystem::path& backup_dir) {
  std::string name;
  int directories = 0;
  for (boost::filesystem::directory_iterator it(host_open_path(backup_dir)), end; it != end; ++it) {
    if (!boost::filesystem::is_directory(host_open_path(it->path()))) continue;
    ++directories;
    name = path_text(it->path().filename());
  }
  require(directories == 1 && !name.empty(), "backup directory does not have a unique account subdirectory");
  return name;
}

std::uint64_t header_number(const std::uint8_t* data, std::size_t size) {
  if (size > 0 && (data[0] & 0x80) != 0) {
    std::uint64_t value = 0;
    for (std::size_t i = 1; i < size; ++i) value = (value << 8) | data[i];
    return value;
  }
  std::uint64_t value = 0;
  bool started = false;
  for (std::size_t i = 0; i < size; ++i) {
    const auto byte = data[i];
    if (byte == ' ' || byte == '\0') {
      if (started) break;
      continue;
    }
    require(byte >= '0' && byte <= '7', "tar size is not octal");
    started = true;
    value = (value << 3) | static_cast<std::uint64_t>(byte - '0');
  }
  return value;
}

std::string header_text(const char* data, std::size_t size) {
  std::size_t length = 0;
  while (length < size && data[length] != '\0') ++length;
  return std::string(data, length);
}

std::string member_name(const std::uint8_t* header) {
  const auto* text = reinterpret_cast<const char*>(header);
  auto name = header_text(text, 100);
  if (std::memcmp(header + 257, "ustar", 5) == 0) {
    const auto prefix = header_text(text + 345, 155);
    if (!prefix.empty()) name = prefix + "/" + name;
  }
  return name;
}

void seek_at(std::istream& input, std::uint64_t offset) {
  require(offset <= static_cast<std::uint64_t>((std::numeric_limits<std::streamoff>::max)()),
          "tar member exceeds file size");
  input.clear();
  input.seekg(static_cast<std::streamoff>(offset));
  require(static_cast<bool>(input), "tar member exceeds file size");
}

void copy_exact(std::istream& input, std::uint64_t length, const boost::filesystem::path& destination) {
  boost::nowide::ofstream output(host_open_path(destination), std::ios::binary);
  require(static_cast<bool>(output), "failed to create file: " + path_text(destination));
  std::vector<std::uint8_t> buffer(1 << 20);
  auto left = length;
  while (left > 0) {
    const auto chunk = static_cast<std::size_t>(std::min<std::uint64_t>(left, buffer.size()));
    input.read(reinterpret_cast<char*>(buffer.data()), static_cast<std::streamsize>(chunk));
    require(static_cast<bool>(input), "tar member exceeds file size");
    output.write(reinterpret_cast<const char*>(buffer.data()), static_cast<std::streamsize>(chunk));
    require(static_cast<bool>(output), "failed to write file");
    left -= chunk;
  }
}

void read_tar_file(const boost::filesystem::path& path, std::uint64_t tar_size, const std::set<std::string>& want,
                   TempFilePool* temp_pool, std::map<std::string, MediaPayload>& out, CatalogStore* analysis,
                   std::int64_t tar_file_id) {
  boost::nowide::ifstream input(host_open_path(path), std::ios::binary);
  require(static_cast<bool>(input), "failed to open file: " + path_text(path));
  static const std::uint8_t kZero[512] = {};
  std::uint64_t offset = 0;
  std::string long_name;
  bool use_long = false;
  std::uint8_t header[512];
  while (offset + 512 <= tar_size && out.size() < want.size()) {
    seek_at(input, offset);
    input.read(reinterpret_cast<char*>(header), 512);
    require(static_cast<bool>(input), "tar member exceeds file size");
    if (std::memcmp(header, kZero, 512) == 0) break;
    const auto size = header_number(header + 124, 12);
    require(size <= (std::numeric_limits<std::uint64_t>::max)() - 511, "tar member exceeds file size");
    require(offset <= tar_size && tar_size - offset >= 512 && size <= tar_size - offset - 512,
            "tar member exceeds file size");
    const auto padded = (size + 511) & ~std::uint64_t{511};
    require(padded <= tar_size - offset - 512, "tar member exceeds file size");
    const auto type = static_cast<char>(header[156]);
    std::string name = use_long ? std::move(long_name) : member_name(header);
    use_long = false;
    if (type == 'L') {
      require(size <= 1024 * 1024, "tar member name too long");
      std::string text(static_cast<std::size_t>(size), '\0');
      if (size > 0) {
        input.read(text.data(), static_cast<std::streamsize>(size));
        require(static_cast<bool>(input), "tar member exceeds file size");
      }
      while (!text.empty() && text.back() == '\0') text.pop_back();
      long_name = std::move(text);
      use_long = true;
    } else if ((type == '0' || type == '\0') && (name.empty() || name.back() != '/') && size > 0 && !name.empty() &&
               want.count(name) != 0 && out.count(name) == 0) {
      try {
        MediaPayload item;
        item.byte_size = size;
        item.source_file_id = tar_file_id;
        item.source_locator = name;
        if (analysis != nullptr) {
          item.sha256 = analysis->ingest_stream(input, size);
        } else {
          require(temp_pool != nullptr, "missing temporary file pool");
          const auto dest = temp_pool->next_path();
          copy_exact(input, size, dest);
          item.temp_file_path = path_text(dest);
        }
        out.emplace(name, std::move(item));
      } catch (const std::exception& error) {
        WARN_SKIPPED("tar media extract failed", path_text(path.filename()) + ":" + name, error);
      }
    }
    require(padded <= (std::numeric_limits<std::uint64_t>::max)() - 512, "tar member exceeds file size");
    require(offset <= (std::numeric_limits<std::uint64_t>::max)() - 512 - padded, "tar member exceeds file size");
    offset += 512 + padded;
  }
}

bool loose_wanted(const std::string& name, const std::set<std::string>& want) {
  if (want.count(name) != 0) return true;
  if (name.size() > 2 && ends_with(name, "_m")) return want.count(name.substr(0, name.size() - 2)) != 0;
  return false;
}

void take_loose(std::map<std::string, MediaPayload>& out, const std::set<std::string>& want, const std::string& name,
                MediaPayload payload) {
  if (payload.byte_size == 0 || (payload.temp_file_path.empty() && payload.sha256.empty())) return;
  if (want.count(name) != 0 && out.count(name) == 0) {
    out.emplace(name, std::move(payload));
    return;
  }
  if (name.size() > 2 && ends_with(name, "_m")) {
    const auto key = name.substr(0, name.size() - 2);
    if (want.count(key) != 0 && out.count(key) == 0) out.emplace(key, std::move(payload));
  }
}

std::string comparable_path(const boost::filesystem::path& path) {
  auto text = strip_extended_prefix(slash_path(host_open_path(path)));
  while (!text.empty() && text.back() == '/') text.pop_back();
#if defined(_WIN32)
  if (text.size() >= 2 && text[1] == ':' && text[0] >= 'a' && text[0] <= 'z') {
    text[0] = static_cast<char>(text[0] - 'a' + 'A');
  }
#endif
  return text;
}

std::string relative_to(const boost::filesystem::path& root, const boost::filesystem::path& file) {
  const auto base = comparable_path(root);
  const auto full = comparable_path(file);
  require(!base.empty() && full.size() > base.size() && full.compare(0, base.size(), base) == 0 &&
              full[base.size()] == '/',
          "file is outside backup directory");
  return full.substr(base.size() + 1);
}

std::map<std::string, MediaPayload> load_media(const boost::filesystem::path& directory,
                                               const std::set<std::string>& want, const KeyMap& keys,
                                               TempFilePool* temp_pool, CatalogStore* analysis = nullptr,
                                               const boost::filesystem::path* backup_root = nullptr,
                                               const boost::filesystem::path* scratch = nullptr) {
  std::map<std::string, MediaPayload> out;
  if (want.empty() || !boost::filesystem::is_directory(host_open_path(directory))) return out;
  std::vector<boost::filesystem::path> tars;
  std::vector<boost::filesystem::path> loose;
  for (boost::filesystem::directory_iterator it(host_open_path(directory)), end; it != end; ++it) {
    if (!boost::filesystem::is_regular_file(host_open_path(it->path()))) continue;
    const auto name = path_text(it->path().filename());
    if (ends_with(name, ".tar.enc")) {
      tars.push_back(it->path());
    } else if (loose_wanted(name, want)) {
      loose.push_back(it->path());
    }
  }
  std::sort(tars.begin(), tars.end(), path_less);
  std::sort(loose.begin(), loose.end(), path_less);
  for (const auto& tar : tars) {
    if (out.size() == want.size()) break;
    const auto header = read_rmfh_header(tar);
    const auto found = keys.find(header.key_id);
    if (found == keys.end()) {
      SPDLOG_WARN("{}: missing key {} (0x{:x}), skipped", path_text(tar), header.key_id, header.key_id);
      if (analysis != nullptr) {
        BackupFile backup_file;
        backup_file.relative_path =
            backup_root == nullptr ? path_text(tar.filename()) : relative_to(*backup_root, tar);
        backup_file.file_kind = "media_tar";
        backup_file.decrypt_ok = 0;
        backup_file.extra_json = "{\"key_id\":" + std::to_string(header.key_id) + "}";
        analysis->add_backup_file(backup_file);
      }
      continue;
    }
    TempFile owned;
    boost::filesystem::path plain_path;
    if (scratch != nullptr) {
      plain_path = *scratch;
    } else if (analysis != nullptr) {
      plain_path = analysis->scratch_file();
    } else {
      require(temp_pool != nullptr, "missing temporary file pool");
      owned.path = temp_pool->next_path();
      plain_path = owned.path;
    }
    std::int64_t tar_file_id = 0;
    try {
      RmfhHeader decrypted_header;
      decrypt_rmfh_file(tar, found->second.data(), found->second.size(), plain_path, &decrypted_header);
      const auto plain_size = boost::filesystem::file_size(host_open_path(plain_path));
      if (analysis != nullptr) {
        const auto relative = backup_root == nullptr ? path_text(tar.filename()) : relative_to(*backup_root, tar);
        BackupFile backup_file;
        backup_file.relative_path = relative;
        backup_file.file_kind = "media_tar";
        backup_file.format_version = std::to_string(decrypted_header.version);
        backup_file.auth_ok = 1;
        backup_file.decrypt_ok = 1;
        backup_file.plain_byte_size = static_cast<std::int64_t>(plain_size);
        tar_file_id = analysis->add_backup_file(backup_file);
        analysis->copy_native(plain_path, relative);
      }
      read_tar_file(plain_path, plain_size, want, temp_pool, out, analysis, tar_file_id);
      if (analysis != nullptr && tar_file_id > 0) analysis->update_backup_file_structure(tar_file_id, 1);
    } catch (const std::exception& error) {
      if (analysis != nullptr && tar_file_id > 0) analysis->update_backup_file_structure(tar_file_id, 0);
      WARN_SKIPPED("media tar processing failed", path_text(tar.filename()), error);
    }
  }
  for (const auto& file : loose) {
    if (out.size() == want.size()) break;
    try {
      const auto header = read_rmfh_header(file);
      const auto found = keys.find(header.key_id);
      if (found == keys.end()) {
        SPDLOG_WARN("{}: missing key {} (0x{:x}), skipped", path_text(file), header.key_id, header.key_id);
        if (analysis != nullptr) {
          BackupFile backup_file;
          backup_file.relative_path =
              backup_root == nullptr ? path_text(file.filename()) : relative_to(*backup_root, file);
          backup_file.file_kind = "media_file";
          backup_file.decrypt_ok = 0;
          backup_file.extra_json = "{\"key_id\":" + std::to_string(header.key_id) + "}";
          analysis->add_backup_file(backup_file);
        }
        continue;
      }
      const auto plain_path =
          analysis != nullptr ? (scratch != nullptr ? *scratch : analysis->scratch_file()) : temp_pool->next_path();
      RmfhHeader decrypted_header;
      MediaPayload payload;
      decrypt_rmfh_file(file, found->second.data(), found->second.size(), plain_path, &decrypted_header,
                        analysis != nullptr ? &payload.sha256 : nullptr);
      const auto plain_size = boost::filesystem::file_size(host_open_path(plain_path));
      payload.byte_size = plain_size;
      if (analysis != nullptr) {
        const auto relative = backup_root == nullptr ? path_text(file.filename()) : relative_to(*backup_root, file);
        BackupFile backup_file;
        backup_file.relative_path = relative;
        backup_file.file_kind = "media_file";
        backup_file.format_version = std::to_string(decrypted_header.version);
        backup_file.auth_ok = 1;
        backup_file.decrypt_ok = 1;
        backup_file.plain_byte_size = static_cast<std::int64_t>(plain_size);
        payload.source_file_id = analysis->add_backup_file(backup_file);
        analysis->copy_native(plain_path, relative);
        if (plain_size > 0) {
          analysis->commit_scratch_blob(plain_path, payload.sha256);
        } else {
          payload.sha256.clear();
          boost::system::error_code error;
          boost::filesystem::remove(host_open_path(plain_path), error);
        }
      } else if (plain_size > 0) {
        payload.temp_file_path = path_text(plain_path);
      }
      take_loose(out, want, path_text(file.filename()), std::move(payload));
    } catch (const std::exception& error) {
      WARN_SKIPPED("loose media processing failed", path_text(file.filename()), error);
    }
  }
  return out;
}

void attach_media(BackupMessage& message, const std::vector<MediaRef>& refs,
                  const std::map<std::string, MediaPayload>& blobs) {
  for (const auto& ref : refs) {
    const auto found = blobs.find(ref.media_id);
    if (found == blobs.end() || found->second.byte_size == 0) continue;
    MediaBlob blob;
    blob.media_type = ref.media_type;
    blob.media_id = ref.media_id;
    blob.temp_file_path = found->second.temp_file_path;
    blob.byte_size = found->second.byte_size;
    blob.sha256 = found->second.sha256;
    blob.source_file_id = found->second.source_file_id;
    blob.source_locator = found->second.source_locator;
    message.media.push_back(std::move(blob));
  }
}

std::set<std::string> wanted_ids(const std::vector<PendingMessage>& messages) {
  std::set<std::string> ids;
  for (const auto& item : messages) {
    for (const auto& ref : item.media) ids.insert(ref.media_id);
  }
  return ids;
}

void project_roam_catalog(const RoamInput& input, const KeyMap& keys,
                          const std::vector<ConversationDir>& conversations, const std::string& self) {
  CatalogInfo info;
  info.format = "roam";
  info.format_version = "rmfh";
  info.backup_name = backup_dir_name(input.backup_dir);
  info.account = self;
  info.export_native = input.export_native;
  CatalogStore store(input.output_dir, std::move(info));
  TempFile tar_scratch;
  tar_scratch.path = store.scratch_file();
  bool got_message = false;
  int failed_packages = 0;
  for (const auto& conversation : conversations) {
    std::vector<PendingMessage> todo;
    for (const auto& package : conversation.packages) {
      const auto relative = relative_to(input.backup_dir, package);
      OpenedPlain opened;
      try {
        opened = open_package(package, keys);
      } catch (const std::exception& error) {
        WARN_SKIPPED("chat package processing failed", path_text(package.filename()), error);
        ++failed_packages;
        continue;
      }
      if (!opened.plain) {
        if (opened.missing_key) {
          BackupFile backup_file;
          backup_file.relative_path = relative;
          backup_file.file_kind = "chat_package";
          backup_file.decrypt_ok = 0;
          backup_file.extra_json = "{\"key_id\":" + std::to_string(opened.key_id) + "}";
          store.add_backup_file(backup_file);
        }
        continue;
      }
      store.write_native(relative, opened.plain->data(), opened.plain->size());
      auto parsed = parse_package(*opened.plain, package);
      BackupFile backup_file;
      backup_file.relative_path = relative;
      backup_file.file_kind = "chat_package";
      backup_file.format_version = std::to_string(opened.version);
      backup_file.auth_ok = 1;
      backup_file.decrypt_ok = 1;
      backup_file.structure_ok = parsed.structure_ok ? 1 : 0;
      backup_file.plain_byte_size = static_cast<std::int64_t>(opened.plain->size());
      const auto source_file_id = store.add_backup_file(backup_file);
      if (!parsed.structure_ok) {
        store.add_unparsed_file(source_file_id, opened.plain->data(), opened.plain->size(), "container", "",
                                "unexpected ChatPackage structure");
      }
      for (auto& item : parsed.messages) {
        if (!has_valid_endpoints(item.record.from, item.record.to, self)) {
          SPDLOG_WARN("{}: cannot place message (type={}, svr_id={}), skipped", path_text(package.filename()),
                      item.record.type, item.record.svr_id);
          continue;
        }
        item.source_file_id = source_file_id;
        todo.push_back(std::move(item));
      }
    }
    if (!todo.empty()) got_message = true;
    const auto blobs = load_media(conversation.dir / "Media", wanted_ids(todo), keys, nullptr, &store,
                                  &input.backup_dir, &tar_scratch.path);
    for (auto& item : todo) {
      attach_media(item.record, item.media, blobs);
      MessageProvenance provenance;
      provenance.source_file_id = item.source_file_id;
      provenance.has_status = false;
      provenance.has_flag = false;
      provenance.raw = &item.raw;
      store.add_message(item.record, provenance);
    }
  }
  if (!got_message && failed_packages > 0) throw std::runtime_error("no writable messages read");
  store.commit();
}

}  // namespace

void project_roam(const RoamInput& input) {
  require(boost::filesystem::is_directory(host_open_path(input.backup_dir)),
          "backup directory does not exist: " + path_text(input.backup_dir));
  require_separate_dirs(input.backup_dir, input.output_dir);
  const auto keys = load_keys(input.key_file);
  const auto conversations = find_conversations(input.backup_dir);
  require(!conversations.empty(), "no ChatPackage found in directory");
  const auto self = account_name(input.backup_dir);
  if (input.analysis) {
    project_roam_catalog(input, keys, conversations, self);
    return;
  }

  // Fail-fast: verify ChatPackage GCM tags before creating output_dir/phone_store.db.
  int verified_packages = 0;
  int failed_packages = 0;
  for (const auto& conversation : conversations) {
    for (const auto& package : conversation.packages) {
      try {
        const auto header = read_rmfh_header(package);
        const auto found = keys.find(header.key_id);
        if (found == keys.end()) continue;
        verify_rmfh_file(package, found->second.data(), found->second.size());
        ++verified_packages;
      } catch (const std::exception& error) {
        WARN_SKIPPED("chat package processing failed", path_text(package.filename()), error);
        ++failed_packages;
      }
    }
  }
  if (verified_packages == 0 && failed_packages > 0) throw std::runtime_error("no readable ChatPackage found");

  OutputDirGuard guard(input.output_dir, input.output_dir / ".scratch");
  PhoneStore store(input.output_dir, self, false);
  TempFilePool temp_pool(input.output_dir / ".scratch");
  for (const auto& conversation : conversations) {
    std::vector<PendingMessage> messages;
    for (const auto& package : conversation.packages) {
      try {
        auto opened = open_package(package, keys);
        if (!opened.plain) continue;
        auto parsed = parse_package(*opened.plain, package);
        for (auto& msg : parsed.messages) messages.push_back(std::move(msg));
      } catch (const std::exception& error) {
        WARN_SKIPPED("chat package processing failed", path_text(package.filename()), error);
      }
    }
    std::vector<PendingMessage> todo;
    for (auto& msg : messages) {
      if (!has_valid_endpoints(msg.record.from, msg.record.to, self)) {
        SPDLOG_WARN("cannot place message (type={}, svr_id={}), skipped", msg.record.type, msg.record.svr_id);
        continue;
      }
      todo.push_back(std::move(msg));
    }
    const auto blobs = load_media(conversation.dir / "Media", wanted_ids(todo), keys, &temp_pool);
    for (auto& msg : todo) {
      attach_media(msg.record, msg.media, blobs);
      try {
        store.add_message(msg.record);
      } catch (const std::exception& error) {
        WARN_SKIPPED("message skipped", "svr_id=" + std::to_string(msg.record.svr_id), error);
      }
    }
    temp_pool.clear();
  }
  store.commit();
  guard.dismiss();
}

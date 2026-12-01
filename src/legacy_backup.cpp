#include "legacy_backup.hpp"

#include "catalog_store.hpp"
#include "common.hpp"
#include "crypto.hpp"
#include "phone_store.hpp"
#include "proto_reader.hpp"

#include <SQLiteCpp/SQLiteCpp.h>

#include <boost/nowide/fstream.hpp>

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <map>
#include <memory>
#include <set>
#include <stdexcept>
#include <utility>

namespace {

constexpr char kSqliteMagic[] = {'S', 'Q', 'L', 'i', 't', 'e', ' ', 'f', 'o', 'r', 'm', 'a', 't', ' ', '3', '\0'};

struct MediaSlice {
  std::uint64_t inner = 0;
  std::uint64_t length = 0;
  std::uint64_t total = 0;
  std::uint64_t offset = 0;
  std::string file;
};

struct TextSegment {
  std::uint64_t offset = 0;
  std::uint64_t length = 0;
  std::string username;
  std::string file;
};

struct LegacyMessage {
  bool has_type = false;
  int type = 0;
  int status = 0;
  std::string from;
  std::string to;
  std::string content;
  std::uint64_t seconds = 0;
  std::uint64_t svr_id = 0;
  std::uint64_t svr_fallback = 0;
  std::uint64_t seq = 0;
  std::uint64_t create_ms = 0;
  int flag = 0;
  std::string msgsource;
  int inline_type = 0;
  bool has_from = false;
  bool has_to = false;
  std::vector<std::uint8_t> inline_bytes;
  std::vector<std::string> media_ids;
  std::vector<int> media_types;
  std::vector<std::uint8_t> raw;
};

class BakReader {
 public:
  BakReader(boost::filesystem::path root, std::string_view key) : root_(std::move(root)), stream_(key) {}

  template <typename Sink>
  void read_range(const std::string& name, std::uint64_t offset, std::uint64_t length, Sink&& sink) const {
    require_piece_name(name);
    stream_.read_range(root_ / name, offset, length, std::forward<Sink>(sink));
  }

 private:
  boost::filesystem::path root_;
  BakStreamReader stream_;

  static void require_piece_name(const std::string& name) {
    require(!name.empty() && name != "." && name != ".." && name.find('/') == std::string::npos &&
                name.find('\\') == std::string::npos && name.find("..") == std::string::npos,
            "invalid slice filename");
  }
};

bool is_sqlite_file(const boost::filesystem::path& path) {
  boost::nowide::ifstream input(host_open_path(path), std::ios::binary);
  require(static_cast<bool>(input), "missing Backup.db");
  char header[sizeof(kSqliteMagic)] = {};
  input.read(header, static_cast<std::streamsize>(sizeof(header)));
  return input.gcount() == static_cast<std::streamsize>(sizeof(header)) &&
         std::memcmp(header, kSqliteMagic, sizeof(kSqliteMagic)) == 0;
}

std::string column_text(const SQLite::Column& column) {
  if (column.isNull()) return {};
  return column.getString();
}

std::uint64_t column_u64(const SQLite::Column& column, const char* what) {
  require(!column.isNull(), std::string(what) + " is NULL");
  const auto value = column.getInt64();
  require(value >= 0, std::string(what) + " is negative");
  return static_cast<std::uint64_t>(value);
}

SQLite::Statement prepare_index(SQLite::Database& db, const char* sql) {
  try {
    return SQLite::Statement(db, sql);
  } catch (const SQLite::Exception& error) {
    throw std::runtime_error(std::string("failed to prepare backup index query: ") + error.what());
  }
}

bool next_row(SQLite::Statement& statement) {
  try {
    return statement.executeStep();
  } catch (const SQLite::Exception& error) {
    throw std::runtime_error(std::string("failed to read backup index: ") + error.what());
  }
}

std::vector<std::uint8_t> inline_bytes(const std::vector<std::uint8_t>& message) {
  ProtoReader reader(message.data(), message.size());
  ProtoField field;
  bool have_length = false;
  std::uint64_t declared = 0;
  std::vector<std::uint8_t> bytes;
  bool have_bytes = false;
  while (reader.next(field)) {
    if (field.id == 1 && field.wire == 0) {
      declared = field.varint;
      have_length = true;
    } else if (field.id == 2 && field.wire == 2) {
      bytes = field.bytes;
      have_bytes = true;
    }
  }
  if (!have_bytes) return {};
  require(!have_length || declared == bytes.size(), "inline media length mismatch");
  return bytes;
}

LegacyMessage parse_legacy_message(const std::vector<std::uint8_t>& message) {
  LegacyMessage parsed;
  ProtoReader reader(message.data(), message.size());
  ProtoField field;
  while (reader.next(field)) {
    switch (field.id) {
      case 1:
        require(field.wire == 0, "unexpected wire type for message type");
        parsed.type = as_int32(field.varint);
        parsed.has_type = true;
        break;
      case 3:
        require(field.wire == 2, "unexpected wire type for sender");
        parsed.from = utf8_field1(field.bytes, "sender");
        parsed.has_from = true;
        break;
      case 4:
        require(field.wire == 2, "unexpected wire type for receiver");
        parsed.to = utf8_field1(field.bytes, "receiver");
        parsed.has_to = true;
        break;
      case 5:
        require(field.wire == 2, "unexpected wire type for message content");
        parsed.content = utf8_field1(field.bytes, "message content");
        break;
      case 6:
        require(field.wire == 0, "unexpected wire type for message status");
        parsed.status = as_int32(field.varint);
        break;
      case 7:
        require(field.wire == 0, "unexpected wire type for message timestamp seconds");
        parsed.seconds = field.varint;
        break;
      case 8:
        require(field.wire == 2, "unexpected wire type for msgsource");
        parsed.msgsource = proto_utf8(field.bytes, "msgsource");
        break;
      case 9:
        require(field.wire == 0, "unexpected wire type for fallback svr_id");
        parsed.svr_fallback = field.varint;
        break;
      case 10:
      case 14:
      case 17:
      case 19:
        require(field.wire == 0, "unexpected wire type for integer message field");
        if (field.id == 17) parsed.seq = field.varint;
        if (field.id == 19) parsed.flag = as_int32(field.varint);
        break;
      case 11:
        require(field.wire == 2, "unexpected wire type for media id");
        parsed.media_ids.push_back(utf8_field1(field.bytes, "media id"));
        break;
      case 12:
        require(field.wire == 2, "unexpected wire type for media type");
        parsed.media_types.push_back(as_int32(varint_field1(field.bytes, "media type")));
        break;
      case 13:
        require(field.wire == 2, "unexpected wire type for inline media");
        parsed.inline_bytes = inline_bytes(field.bytes);
        break;
      case 15:
        require(field.wire == 0, "unexpected wire type for inline media type");
        parsed.inline_type = as_int32(field.varint);
        break;
      case 16:
        require(field.wire == 0, "unexpected wire type for svr_id");
        parsed.svr_id = field.varint;
        break;
      case 18:
        require(field.wire == 0, "unexpected wire type for message create_ms");
        parsed.create_ms = field.varint;
        break;
      default:
        break;
    }
  }
  require(parsed.has_type, "message is missing type");
  require(parsed.has_from, "message is missing sender");
  require(parsed.has_to, "message is missing receiver");
  require(parsed.media_ids.size() == parsed.media_types.size(), "media id count does not match media type count");
  if (parsed.svr_id == 0 && parsed.svr_fallback != 0) parsed.svr_id = parsed.svr_fallback;
  if (parsed.create_ms == 0) {
    require(parsed.seconds <= (std::numeric_limits<std::uint64_t>::max)() / 1000, "message timestamp out of range");
    parsed.create_ms = parsed.seconds * 1000;
  }
  return parsed;
}

std::vector<LegacyMessage> parse_segment(const std::vector<std::uint8_t>& body) {
  ProtoReader reader(body.data(), body.size());
  ProtoField field;
  bool seen_tag = false;
  std::uint64_t declared = 0;
  std::vector<LegacyMessage> messages;
  while (reader.next(field)) {
    if (field.id == 1 && field.wire == 0) {
      require(!seen_tag, "duplicate outer count tag in text segment");
      declared = field.varint;
      seen_tag = true;
    } else if (field.id == 2 && field.wire == 2) {
      require(seen_tag, "message appeared before outer count tag in text segment");
      auto item = parse_legacy_message(field.bytes);
      item.raw = field.bytes;
      messages.push_back(std::move(item));
    } else {
      throw std::runtime_error("unsupported outer field " + std::to_string(field.id) + " in text segment");
    }
  }
  require(seen_tag, "text segment missing outer count tag");
  require(declared == messages.size(), "text segment message count does not match tag");
  return messages;
}

std::uint64_t assemble_file(const std::vector<MediaSlice>& slices, const BakReader& reader,
                            const boost::filesystem::path& destination, std::string* sha256_out = nullptr) {
  require(!slices.empty(), "MsgFileSegment missing media slices");
  std::uint64_t cursor = 0;
  std::uint64_t written = 0;
  std::array<std::uint8_t, 16> tail{};
  std::size_t tail_len = 0;
  std::unique_ptr<Sha256Hasher> hasher;
  if (sha256_out != nullptr) hasher = std::make_unique<Sha256Hasher>();

  const auto total = slices.front().total;
  {
    boost::nowide::ofstream output(host_open_path(destination), std::ios::binary);
    require(static_cast<bool>(output), "failed to create file: " + path_text(destination));
    const auto write_chunk = [&](const std::uint8_t* data, std::size_t size) {
      if (size == 0) return;
      if (hasher) hasher->update(data, size);
      output.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(size));
      require(static_cast<bool>(output), "failed to write BAK slice");
      written += size;
    };
    const auto on_bytes = [&](const std::uint8_t* data, std::size_t size) {
      if (size == 0) return;
      constexpr std::size_t kKeep = 16;
      if (tail_len + size <= kKeep) {
        std::memcpy(tail.data() + tail_len, data, size);
        tail_len += size;
        return;
      }
      if (size >= kKeep) {
        if (tail_len > 0) write_chunk(tail.data(), tail_len);
        const std::size_t flush_from_data = size - kKeep;
        if (flush_from_data > 0) write_chunk(data, flush_from_data);
        std::memcpy(tail.data(), data + flush_from_data, kKeep);
        tail_len = kKeep;
      } else {
        const std::size_t flush_from_tail = tail_len + size - kKeep;
        write_chunk(tail.data(), flush_from_tail);
        const std::size_t remain_tail = tail_len - flush_from_tail;
        std::memmove(tail.data(), tail.data() + flush_from_tail, remain_tail);
        std::memcpy(tail.data() + remain_tail, data, size);
        tail_len = kKeep;
      }
    };

    for (const auto& slice : slices) {
      require(slice.total == total, "media slice total length mismatch");
      require(slice.inner == cursor, "media slices are not contiguous");
      require(slice.length > 0, "media slice has zero length");
      require(cursor <= (std::numeric_limits<std::uint64_t>::max)() - slice.length, "media slice length overflow");
      reader.read_range(slice.file, slice.offset, slice.length, on_bytes);
      cursor += slice.length;
    }
    require(cursor == total, "media slice length does not match total length");
    require(tail_len > 0, "PKCS7 data is empty");
    const auto pad = tail[tail_len - 1];
    require(pad >= 1 && pad <= 16 && tail_len >= pad, "invalid PKCS7 padding length");
    require(std::all_of(tail.data() + tail_len - pad, tail.data() + tail_len,
                        [pad](std::uint8_t byte) { return byte == pad; }),
            "invalid PKCS7 padding bytes");
    if (tail_len > pad) write_chunk(tail.data(), tail_len - pad);
    output.close();
    require(static_cast<bool>(output), "failed to write BAK slice");
  }
  if (hasher) *sha256_out = hasher->finish_hex();
  return written;
}

struct LegacyIndex {
  std::vector<std::pair<std::string, std::string>> contacts;
  std::vector<TextSegment> segments;
  std::map<std::string, std::string> media_key_by_id;
  std::map<std::string, std::vector<MediaSlice>> slices_by_key;
};

LegacyIndex load_index(SQLite::Database& db) {
  LegacyIndex index;
  {
    auto names = prepare_index(db, "SELECT UsrName FROM Name2ID");
    while (next_row(names)) index.contacts.emplace_back(column_text(names.getColumn(0)), "");
  }
  {
    auto sessions = prepare_index(db, "SELECT talker, NickName FROM Session");
    while (next_row(sessions)) {
      auto talker = column_text(sessions.getColumn(0));
      auto nickname = column_text(sessions.getColumn(1));
      require(!talker.empty(), "Session is missing talker");
      index.contacts.emplace_back(std::move(talker), std::move(nickname));
    }
  }
  {
    auto segments = prepare_index(db, "SELECT OffSet, Length, UsrName, FilePath FROM MsgSegments ORDER BY OffSet, SegmentId");
    while (next_row(segments)) {
      TextSegment segment;
      segment.offset = column_u64(segments.getColumn(0), "segment offset");
      segment.length = column_u64(segments.getColumn(1), "segment length");
      segment.username = column_text(segments.getColumn(2));
      segment.file = column_text(segments.getColumn(3));
      require(!segment.username.empty(), "segment is missing username");
      require(!segment.file.empty(), "segment is missing file path");
      index.segments.push_back(std::move(segment));
    }
  }
  {
    std::map<std::int64_t, std::string> talker_by_media;
    auto media = prepare_index(db, "SELECT MediaId, MediaIdStr, talker FROM MsgMedia");
    while (next_row(media)) {
      const auto media_id = media.getColumn(0).getInt64();
      require(media_id >= 0, "MediaId is negative");
      const auto media_text = column_text(media.getColumn(1));
      const auto talker = column_text(media.getColumn(2));
      if (media_text.empty()) continue;
      const auto key = std::to_string(media_id);
      const auto seen = talker_by_media.find(media_id);
      if (seen == talker_by_media.end()) {
        talker_by_media.emplace(media_id, talker);
      } else {
        require(seen->second == talker, "duplicate MediaId across different conversations");
      }
      const auto inserted = index.media_key_by_id.emplace(media_text, key);
      require(inserted.second || inserted.first->second == key, "duplicate MediaIdStr in MsgMedia");
    }
  }
  {
    auto files = prepare_index(db, R"sql(
      SELECT MapKey, InnerOffSet, Length, TotalLen, OffSet, FileName
      FROM MsgFileSegment
      ORDER BY MapKey, InnerOffSet
    )sql");
    while (next_row(files)) {
      MediaSlice slice;
      const auto key = column_text(files.getColumn(0));
      slice.inner = column_u64(files.getColumn(1), "slice inner offset");
      slice.length = column_u64(files.getColumn(2), "slice length");
      slice.total = column_u64(files.getColumn(3), "slice total length");
      slice.offset = column_u64(files.getColumn(4), "slice file offset");
      slice.file = column_text(files.getColumn(5));
      require(!key.empty(), "media slice missing MapKey");
      require(!slice.file.empty(), "media slice missing FileName");
      index.slices_by_key[key].push_back(std::move(slice));
    }
  }
  return index;
}

std::vector<std::uint8_t> segment_body(const TextSegment& segment, const BakReader& reader) {
  require(segment.length > 0, "text segment length is zero");
  require(segment.length <= (std::numeric_limits<std::size_t>::max)(), "text segment length out of range");
  std::vector<std::uint8_t> body;
  body.reserve(static_cast<std::size_t>(segment.length));
  reader.read_range(segment.file, segment.offset, segment.length,
                    [&](const std::uint8_t* data, std::size_t size) { body.insert(body.end(), data, data + size); });
  return strip_pkcs7(std::move(body));
}

BackupMessage to_backup_message(const LegacyMessage& parsed, const LegacyIndex& index, const BakReader& reader,
                                TempFilePool& temp_pool, CatalogStore* analysis = nullptr) {
  BackupMessage message;
  message.type = parsed.type;
  message.status = parsed.status;
  message.from = parsed.from;
  message.to = parsed.to;
  message.content = parsed.content;
  message.msgsource = parsed.msgsource;
  message.create_ms = parsed.create_ms;
  message.svr_id = parsed.svr_id;
  message.seq = parsed.seq;
  message.flag = parsed.flag;
  std::set<int> replaced;
  if (parsed.inline_type != 0 && !parsed.inline_bytes.empty()) replaced.insert(parsed.inline_type);
  for (std::size_t i = 0; i < parsed.media_ids.size(); ++i) {
    const auto media_type = parsed.media_types[i];
    if (replaced.count(media_type) != 0) continue;
    boost::filesystem::path scratch_to_clean;
    try {
      const auto found = index.media_key_by_id.find(parsed.media_ids[i]);
      require(found != index.media_key_by_id.end(), "referenced media missing from MsgMedia");
      const auto slices = index.slices_by_key.find(found->second);
      require(slices != index.slices_by_key.end(), "MsgFileSegment missing media slices");
      MediaBlob blob;
      blob.media_type = media_type;
      blob.media_id = parsed.media_ids[i];
      const auto path = analysis != nullptr ? analysis->scratch_file() : temp_pool.next_path();
      if (analysis != nullptr) scratch_to_clean = path;
      std::string sha256;
      blob.byte_size = assemble_file(slices->second, reader, path, analysis != nullptr ? &sha256 : nullptr);
      if (analysis != nullptr) {
        if (blob.byte_size > 0) {
          blob.sha256 = std::move(sha256);
          blob.temp_file_path = path_text(path);
        } else {
          boost::system::error_code error;
          boost::filesystem::remove(host_open_path(path), error);
        }
      } else if (blob.byte_size > 0) {
        blob.temp_file_path = path_text(path);
      }
      message.media.push_back(std::move(blob));
    } catch (const std::exception& error) {
      if (!scratch_to_clean.empty()) {
        boost::system::error_code ec;
        boost::filesystem::remove(host_open_path(scratch_to_clean), ec);
      }
      WARN_SKIPPED("legacy media processing failed", parsed.media_ids[i], error);
    }
  }
  if (parsed.inline_type != 0 && !parsed.inline_bytes.empty()) {
    MediaBlob blob;
    blob.media_type = parsed.inline_type;
    blob.bytes = parsed.inline_bytes;
    message.media.push_back(std::move(blob));
  }
  return message;
}

std::string config_account(SQLite::Database& db) {
  auto rows = prepare_index(db, "SELECT Buf FROM Config");
  std::string account;
  bool found = false;
  while (next_row(rows)) {
    if (rows.getColumn(0).isNull() || rows.getColumn(0).getBytes() <= 0) continue;
    const auto* data = static_cast<const std::uint8_t*>(rows.getColumn(0).getBlob());
    const auto size = static_cast<std::size_t>(rows.getColumn(0).getBytes());
    ProtoReader reader(data, size);
    ProtoField field;
    while (reader.next(field)) {
      if (field.id != 1) continue;
      require(field.wire == 2, "unexpected wire type for Config username");
      auto name = proto_utf8(field.bytes, "Config username");
      if (name.empty()) continue;
      require(!found || account == name, "Config contains multiple distinct self usernames");
      account = std::move(name);
      found = true;
    }
  }
  require(found, "Config is missing self username");
  return account;
}

void project_legacy_catalog(const LegacyInput& input, SQLite::Database& db, const boost::filesystem::path& plain_db,
                            const LegacyIndex& index, const BakReader& reader, const std::string& self,
                            TempFilePool& temp_pool) {
  CatalogInfo info;
  info.format = "legacy";
  info.format_version = std::to_string(db.execAndGet("PRAGMA user_version").getInt());
  info.backup_name = backup_dir_name(input.backup_dir);
  info.account = self;
  info.export_native = input.export_native;
  CatalogStore store(input.output_dir, std::move(info), false);
  for (const auto& contact : index.contacts) store.add_identity(contact.first, contact.second);

  BackupFile backup_db;
  backup_db.relative_path = "Backup.db";
  backup_db.file_kind = "backup_db";
  backup_db.format_version = std::to_string(db.execAndGet("PRAGMA user_version").getInt());
  backup_db.auth_ok = 1;
  backup_db.decrypt_ok = 1;
  backup_db.structure_ok = 1;
  backup_db.plain_byte_size = static_cast<std::int64_t>(boost::filesystem::file_size(host_open_path(plain_db)));
  store.add_backup_file(backup_db);
  store.copy_native(plain_db, "Backup.db");

  std::map<std::string, std::int64_t> backup_file_ids;
  const auto backup_file_for = [&](const std::string& file, const char* file_kind, int structure) {
    const auto found = backup_file_ids.find(file);
    if (found != backup_file_ids.end()) return found->second;
    BackupFile backup_file;
    backup_file.relative_path = file;
    backup_file.file_kind = file_kind;
    backup_file.auth_ok = -1;
    backup_file.decrypt_ok = 1;
    backup_file.structure_ok = structure;
    const auto id = store.add_backup_file(backup_file);
    backup_file_ids.emplace(file, id);
    return id;
  };

  bool got_message = false;
  int failed_units = 0;
  for (const auto& segment : index.segments) {
    const auto seg_label = segment.file + ":" + std::to_string(segment.offset);
    std::vector<std::uint8_t> body;
    std::vector<LegacyMessage> parsed_messages;
    std::int64_t text_file_id = 0;
    try {
      body = segment_body(segment, reader);
      text_file_id = backup_file_for(segment.file, "bak_text", 1);
      store.write_native(segment.file + "/" + std::to_string(segment.offset), body.data(), body.size());
      parsed_messages = parse_segment(body);
    } catch (const std::exception& error) {
      WARN_SKIPPED("text segment processing failed", seg_label, error);
      ++failed_units;
      continue;
    }
    for (const auto& parsed : parsed_messages) {
      try {
        auto message = to_backup_message(parsed, index, reader, temp_pool, &store);
        require(resolve_conversation_key(message.from, message.to, self) == segment.username,
                "message conversation does not match segment tag");
        for (auto& blob : message.media) {
          const auto found = index.media_key_by_id.find(blob.media_id);
          if (found != index.media_key_by_id.end()) {
            const auto slices = index.slices_by_key.find(found->second);
            if (slices != index.slices_by_key.end() && !slices->second.empty()) {
              const auto media_file_id = backup_file_for(slices->second.front().file, "bak_media", -1);
              blob.source_file_id = media_file_id;
              blob.source_locator =
                  std::to_string(slices->second.front().offset) + ":" + std::to_string(slices->second.front().length);
              if (store.keeps_native()) {
                const auto relative = slices->second.front().file + "/" + std::to_string(slices->second.front().offset);
                if (!blob.temp_file_path.empty()) store.copy_native(utf8_path(blob.temp_file_path), relative);
                else store.write_native(relative, blob.bytes.data(), blob.bytes.size());
              }
            }
          }
          if (!blob.temp_file_path.empty()) {
            store.commit_scratch_blob(utf8_path(blob.temp_file_path), blob.sha256);
            blob.temp_file_path.clear();
          }
        }
        MessageProvenance provenance;
        provenance.source_file_id = text_file_id;
        provenance.raw = &parsed.raw;
        store.add_message(message, provenance);
        got_message = true;
      } catch (const std::exception& error) {
        WARN_SKIPPED("legacy message skipped", seg_label, error);
        ++failed_units;
      }
      temp_pool.clear();
    }
  }
  if (!got_message && failed_units > 0) throw std::runtime_error("no writable messages read");
  store.commit();
}

}  // namespace

void project_legacy(const LegacyInput& input) {
  require(boost::filesystem::is_directory(host_open_path(input.backup_dir)),
          "backup directory does not exist: " + path_text(input.backup_dir));
  require_separate_dirs(input.backup_dir, input.output_dir);
  const auto source_db = input.backup_dir / "Backup.db";
  require(boost::filesystem::is_regular_file(host_open_path(source_db)), "missing Backup.db");
  require(input.passphrase.size() >= 16, "passphrase shorter than 16 bytes; cannot derive BAK key");
  require(!is_sqlite_file(source_db), "Backup.db is already plaintext");

  OutputDirGuard guard(input.output_dir, input.output_dir / ".scratch");
  TempFilePool temp_pool(input.output_dir / ".scratch");
  const auto plain_db = temp_pool.next_path();
  decrypt_sqlcipher3(source_db, plain_db, input.passphrase);

  std::unique_ptr<SQLite::Database> db;
  try {
    db = std::make_unique<SQLite::Database>(path_text(host_open_path(plain_db)), SQLite::OPEN_READONLY);
  } catch (const SQLite::Exception& error) {
    throw std::runtime_error("failed to open Backup.db: " + std::string(error.what()));
  }
  const auto self = config_account(*db);
  auto index = load_index(*db);
  BakReader reader(input.backup_dir, input.passphrase.substr(0, 16));
  if (input.analysis) {
    project_legacy_catalog(input, *db, plain_db, index, reader, self, temp_pool);
    guard.dismiss();
    return;
  }

  PhoneStore store(input.output_dir, self, false);
  for (const auto& contact : index.contacts) store.add_contact(contact.first, contact.second);
  bool got_message = false;
  int failed_units = 0;
  for (const auto& segment : index.segments) {
    const auto seg_label = segment.file + ":" + std::to_string(segment.offset);
    std::vector<LegacyMessage> parsed_messages;
    try {
      parsed_messages = parse_segment(segment_body(segment, reader));
    } catch (const std::exception& error) {
      WARN_SKIPPED("text segment processing failed", seg_label, error);
      ++failed_units;
      continue;
    }
    for (const auto& parsed : parsed_messages) {
      try {
        auto message = to_backup_message(parsed, index, reader, temp_pool);
        require(resolve_conversation_key(message.from, message.to, self) == segment.username,
                "message conversation does not match segment tag");
        store.add_message(message, true);
        got_message = true;
      } catch (const std::exception& error) {
        WARN_SKIPPED("legacy message skipped", seg_label, error);
        ++failed_units;
      }
      temp_pool.clear();
    }
  }
  if (!got_message && failed_units > 0) throw std::runtime_error("no writable messages read");
  store.commit();
  guard.dismiss();
}

#include "catalog_store.hpp"

#include "common.hpp"
#include "crypto.hpp"
#include "twx_xml.hpp"

#include <SQLiteCpp/SQLiteCpp.h>
#include <spdlog/spdlog.h>

#include <boost/nowide/fstream.hpp>

#include <algorithm>
#include <memory>
#include <sstream>
#include <utility>

namespace {

constexpr int kSchemaVersion = 1;
constexpr const char* kParserVersion = "1";
constexpr std::uint64_t kCommitBatchSize = 1000;

const char* kSchema = R"sql(
PRAGMA user_version = 1;
CREATE TABLE meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
-- One file from the backup. Not a message.
CREATE TABLE backup_file (
  id INTEGER PRIMARY KEY,
  relative_path TEXT NOT NULL,
  file_kind TEXT NOT NULL,
  format_version TEXT,
  auth_ok INTEGER,
  decrypt_ok INTEGER NOT NULL,
  structure_ok INTEGER,
  plain_byte_size INTEGER,
  extra_json TEXT
);
CREATE INDEX backup_file_path ON backup_file (relative_path);
CREATE TABLE identity (
  username TEXT PRIMARY KEY,
  display_name TEXT,
  identity_kind TEXT NOT NULL,
  extra_json TEXT
);
CREATE TABLE conversation (
  id INTEGER PRIMARY KEY,
  conversation_key TEXT NOT NULL UNIQUE,
  conversation_kind TEXT NOT NULL,
  display_name TEXT
);
CREATE TABLE conversation_member (
  conversation_id INTEGER NOT NULL,
  username TEXT NOT NULL,
  member_origin TEXT NOT NULL,
  PRIMARY KEY (conversation_id, username, member_origin)
);
CREATE TABLE message (
  id INTEGER PRIMARY KEY,
  conversation_id INTEGER NOT NULL,
  first_source_file_id INTEGER,
  msg_svr_id INTEGER,
  create_time_ms INTEGER,
  msg_type INTEGER,
  status INTEGER,
  is_send INTEGER,
  from_username TEXT,
  to_username TEXT,
  body TEXT,
  msg_source_xml TEXT,
  seq INTEGER,
  flag INTEGER,
  raw_record BLOB,
  extra_json TEXT
);
CREATE UNIQUE INDEX message_reliable_id ON message (conversation_id, msg_svr_id) WHERE msg_svr_id IS NOT NULL;
CREATE INDEX message_conversation_time ON message (conversation_id, create_time_ms);
-- Every backup_file that held this message record (chat_package in 4.0, bak_text in pre-4.0).
CREATE TABLE message_source_file (
  message_id INTEGER NOT NULL,
  source_file_id INTEGER NOT NULL,
  PRIMARY KEY (message_id, source_file_id)
);
-- display_file_name is the name shown in chat, copied from the message.
-- NULL means the chat shows no name, or the message does not contain one.
-- It is not unique. media_id remains the backup media id.
CREATE TABLE attachment (
  id INTEGER PRIMARY KEY,
  attachment_kind TEXT NOT NULL,
  media_type INTEGER NOT NULL,
  media_id TEXT,
  blob_sha256 TEXT,
  byte_size INTEGER NOT NULL,
  display_file_name TEXT,
  extra_json TEXT
);
CREATE INDEX attachment_blob ON attachment (blob_sha256);
-- source_file_id is the backup_file this attachment edge was read from (media_file, media_tar, or bak_media).
-- source_locator identifies the member or byte range inside that file when applicable.
CREATE TABLE message_attachment (
  message_id INTEGER NOT NULL,
  attachment_id INTEGER NOT NULL,
  role TEXT NOT NULL,
  source_file_id INTEGER,
  source_locator TEXT,
  PRIMARY KEY (message_id, attachment_id, role)
);
CREATE INDEX message_attachment_message ON message_attachment (message_id);
CREATE INDEX message_attachment_source_file ON message_attachment (source_file_id);
-- raw_bytes is a backup payload (file or item) that failed structural validation.
CREATE TABLE unparsed_file (
  id INTEGER PRIMARY KEY,
  backup_file_id INTEGER,
  item_kind TEXT NOT NULL,
  locator TEXT,
  error_reason TEXT,
  raw_bytes BLOB NOT NULL
);
CREATE VIRTUAL TABLE message_fts USING fts5(body, content='message', content_rowid='id');
)sql";

std::string json_escape(const std::string& text) {
  std::string out;
  out.reserve(text.size());
  for (const unsigned char ch : text) {
    switch (ch) {
      case '\\': out += "\\\\"; break;
      case '"': out += "\\\""; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (ch < 0x20) {
          constexpr char kHex[] = "0123456789abcdef";
          out += "\\u00";
          out += kHex[ch >> 4];
          out += kHex[ch & 0x0f];
        } else {
          out += static_cast<char>(ch);
        }
        break;
    }
  }
  return out;
}

void bind_tri(SQLite::Statement& statement, int index, int value) {
  if (value < 0) statement.bind(index);
  else statement.bind(index, value);
}

void bind_optional_size(SQLite::Statement& statement, int index, std::int64_t value) {
  if (value < 0) statement.bind(index);
  else statement.bind(index, static_cast<long long>(value));
}

struct MediaRole {
  const char* attachment_kind;
  const char* role;
};

MediaRole media_role(int type) {
  switch (type) {
    case 1: return {"image", "thumb"};
    case 2: return {"image", "main"};
    case 3: return {"image", "hd"};
    case 4: return {"emoji", "thumb"};
    case 5: return {"emoji", "main"};
    case 6: return {"file", "thumb"};
    case 7:
    case 8: return {"file", "main"};
    case 9: return {"voice", "main"};
    case 10:
    case 12: return {"video", "main"};
    case 11:
    case 13: return {"video", "thumb"};
    case 17: return {"video", "hd"};
    default: return {"unknown", "unknown"};
  }
}

}  // namespace

struct CatalogStore::Impl {
  boost::filesystem::path output_dir;
  boost::filesystem::path work_dir;
  boost::filesystem::path partial;
  CatalogInfo info;
  bool created_output = false;
  bool committed = false;
  std::uint64_t written = 0;
  std::uint64_t attachments = 0;
  std::uint64_t scratch_seq = 0;
  std::unique_ptr<SQLite::Database> db;
  std::unique_ptr<SQLite::Transaction> transaction;
  std::unique_ptr<SQLite::Statement> backup_file_stmt;
  std::unique_ptr<SQLite::Statement> backup_file_structure_stmt;
  std::unique_ptr<SQLite::Statement> identity_stmt;
  std::unique_ptr<SQLite::Statement> identity_name_stmt;
  std::unique_ptr<SQLite::Statement> conversation_find_stmt;
  std::unique_ptr<SQLite::Statement> conversation_stmt;
  std::unique_ptr<SQLite::Statement> member_stmt;
  std::unique_ptr<SQLite::Statement> message_find_stmt;
  std::unique_ptr<SQLite::Statement> message_stmt;
  std::unique_ptr<SQLite::Statement> message_source_file_stmt;
  std::unique_ptr<SQLite::Statement> attachment_find_stmt;
  std::unique_ptr<SQLite::Statement> attachment_stmt;
  std::unique_ptr<SQLite::Statement> attachment_name_stmt;
  std::unique_ptr<SQLite::Statement> attachment_edge_stmt;
  std::unique_ptr<SQLite::Statement> unparsed_file_stmt;

  explicit Impl(boost::filesystem::path directory, CatalogInfo catalog, bool check_empty)
      : output_dir(std::move(directory)), info(std::move(catalog)) {
    require(!info.account.empty(), "missing self username");
    require(!info.format.empty() && !info.backup_name.empty(), "catalog is missing backup metadata");
    const auto opened = host_open_path(output_dir);
    created_output = check_empty && !boost::filesystem::exists(opened);
    if (check_empty) ensure_empty_output(output_dir);
    struct Guard {
      boost::filesystem::path directory;
      bool created = false;
      bool dismiss = false;
      ~Guard() {
        if (dismiss || !created) return;
        boost::system::error_code error;
        boost::filesystem::remove_all(host_open_path(directory), error);
      }
    } guard;
    guard.directory = output_dir;
    guard.created = created_output;
    boost::filesystem::create_directories(opened);
    work_dir = output_dir / ".work";
    boost::filesystem::create_directories(host_open_path(work_dir));
    partial = work_dir / "catalog.sqlite.partial";
    try {
      db = std::make_unique<SQLite::Database>(path_text(host_open_path(partial)),
                                              SQLite::OPEN_READWRITE | SQLite::OPEN_CREATE);
      db->exec("PRAGMA page_size=8192");
      db->exec("PRAGMA journal_mode=DELETE");
      db->exec("PRAGMA synchronous=NORMAL");
      db->exec("PRAGMA temp_store=MEMORY");
      db->exec("PRAGMA cache_size=-131072");
      db->exec("PRAGMA locking_mode=EXCLUSIVE");
      db->exec(kSchema);
      insert_meta();
      transaction = std::make_unique<SQLite::Transaction>(*db);
      prepare();
    } catch (const SQLite::Exception& error) {
      throw std::runtime_error(std::string("failed to create catalog database: ") + error.what());
    }
    add_identity(info.account, "");
    guard.dismiss = true;
  }

  void rotate_transaction() {
    try {
      transaction->commit();
      transaction = std::make_unique<SQLite::Transaction>(*db);
    } catch (const SQLite::Exception& error) {
      throw std::runtime_error(std::string("failed to commit catalog database: ") + error.what());
    }
  }

  ~Impl() {
    close_db();
    boost::system::error_code error;
    if (!committed && created_output) {
      boost::filesystem::remove_all(host_open_path(output_dir), error);
    } else if (!committed) {
      boost::filesystem::remove_all(host_open_path(work_dir), error);
    }
  }

  void close_db() {
    backup_file_stmt.reset();
    backup_file_structure_stmt.reset();
    identity_stmt.reset();
    identity_name_stmt.reset();
    conversation_find_stmt.reset();
    conversation_stmt.reset();
    member_stmt.reset();
    message_find_stmt.reset();
    message_stmt.reset();
    message_source_file_stmt.reset();
    attachment_find_stmt.reset();
    attachment_stmt.reset();
    attachment_name_stmt.reset();
    attachment_edge_stmt.reset();
    unparsed_file_stmt.reset();
    transaction.reset();
    db.reset();
  }

  std::unique_ptr<SQLite::Statement> prepare(const char* sql) const {
    try {
      return std::make_unique<SQLite::Statement>(*db, sql);
    } catch (const SQLite::Exception& error) {
      throw std::runtime_error(std::string("failed to prepare catalog statement: ") + error.what());
    }
  }

  void prepare() {
    backup_file_stmt = prepare(
        "INSERT INTO backup_file (relative_path, file_kind, format_version, auth_ok, decrypt_ok, "
        "structure_ok, plain_byte_size, extra_json) VALUES (?,?,?,?,?,?,?,?)");
    backup_file_structure_stmt = prepare("UPDATE backup_file SET structure_ok = ? WHERE id = ?");
    identity_stmt = prepare(
        "INSERT INTO identity (username, display_name, identity_kind) VALUES (?,?,?) "
        "ON CONFLICT(username) DO UPDATE SET display_name = CASE "
        "WHEN excluded.display_name IS NULL OR excluded.display_name = '' THEN identity.display_name "
        "ELSE excluded.display_name END");
    identity_name_stmt = prepare("SELECT display_name FROM identity WHERE username = ?");
    conversation_find_stmt = prepare("SELECT id FROM conversation WHERE conversation_key = ?");
    conversation_stmt = prepare(
        "INSERT INTO conversation (conversation_key, conversation_kind, display_name) VALUES (?,?,?)");
    member_stmt = prepare(
        "INSERT OR IGNORE INTO conversation_member (conversation_id, username, member_origin) VALUES (?,?,?)");
    message_find_stmt = prepare("SELECT id FROM message WHERE conversation_id = ? AND msg_svr_id = ?");
    message_stmt = prepare(
        "INSERT INTO message (conversation_id, first_source_file_id, msg_svr_id, create_time_ms, msg_type, status, "
        "is_send, from_username, to_username, body, msg_source_xml, seq, flag, raw_record) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)");
    message_source_file_stmt = prepare(
        "INSERT OR IGNORE INTO message_source_file (message_id, source_file_id) VALUES (?,?)");
    attachment_find_stmt = prepare(
        "SELECT id FROM attachment WHERE attachment_kind = ? AND media_type = ? AND media_id IS ? AND blob_sha256 IS ?");
    attachment_stmt = prepare(
        "INSERT INTO attachment (attachment_kind, media_type, media_id, blob_sha256, byte_size, display_file_name) "
        "VALUES (?,?,?,?,?,?)");
    attachment_name_stmt = prepare(
        "UPDATE attachment SET display_file_name = ? WHERE id = ? AND display_file_name IS NULL");
    attachment_edge_stmt = prepare(
        "INSERT OR IGNORE INTO message_attachment (message_id, attachment_id, role, source_file_id, source_locator) "
        "VALUES (?,?,?,?,?)");
    unparsed_file_stmt = prepare(
        "INSERT INTO unparsed_file (backup_file_id, item_kind, locator, error_reason, raw_bytes) VALUES (?,?,?,?,?)");
  }

  void insert_meta() {
    SQLite::Statement statement(*db, "INSERT INTO meta (key, value) VALUES (?,?)");
    const auto put = [&](const char* key, const std::string& value) {
      statement.bind(1, key);
      statement.bind(2, value);
      statement.exec();
      statement.reset();
      statement.clearBindings();
    };
    put("schema_version", std::to_string(kSchemaVersion));
    put("parser_version", kParserVersion);
    put("format", info.format);
    put("format_version", info.format_version);
    put("backup_name", info.backup_name);
    put("account", info.account);
    put("has_native_export", info.export_native ? "1" : "0");
  }

  void run(SQLite::Statement& statement) {
    try {
      statement.exec();
      statement.reset();
      statement.clearBindings();
    } catch (const SQLite::Exception& error) {
      throw std::runtime_error(std::string("failed to write catalog database: ") + error.what());
    }
  }

  std::int64_t step_id(SQLite::Statement& statement) {
    std::int64_t id = 0;
    bool found = false;
    try {
      if (statement.executeStep()) {
        id = statement.getColumn(0).getInt64();
        found = true;
      }
      statement.reset();
      statement.clearBindings();
    } catch (const SQLite::Exception& error) {
      throw std::runtime_error(std::string("failed to query catalog database: ") + error.what());
    }
    return found ? id : 0;
  }

  void add_identity(std::string username, std::string display_name) {
    if (username.empty()) return;
    auto& statement = *identity_stmt;
    statement.bind(1, username);
    if (display_name.empty()) statement.bind(2);
    else statement.bind(2, display_name);
    statement.bind(3, is_group_name(username) ? "chatroom" : "person");
    run(statement);
  }

  std::string display_name(const std::string& username) {
    auto& statement = *identity_name_stmt;
    statement.bind(1, username);
    std::string name;
    try {
      if (statement.executeStep() && !statement.getColumn(0).isNull()) name = statement.getColumn(0).getString();
      statement.reset();
      statement.clearBindings();
    } catch (const SQLite::Exception& error) {
      throw std::runtime_error(std::string("failed to query catalog database: ") + error.what());
    }
    return name;
  }

  std::int64_t conversation_id(const BackupMessage& message) {
    const auto key = resolve_conversation_key(message.from, message.to, info.account);
    require(!key.empty(), "message is missing conversation key");
    conversation_find_stmt->bind(1, key);
    if (const auto existing = step_id(*conversation_find_stmt); existing != 0) return existing;
    const auto name = display_name(key);
    conversation_stmt->bind(1, key);
    conversation_stmt->bind(2, is_group_name(key) ? "group" : "direct");
    if (name.empty()) conversation_stmt->bind(3);
    else conversation_stmt->bind(3, name);
    run(*conversation_stmt);
    return db->getLastInsertRowid();
  }

  void remember_member(std::int64_t conversation, const std::string& username) {
    if (username.empty() || is_group_name(username)) return;
    add_identity(username, "");
    member_stmt->bind(1, static_cast<long long>(conversation));
    member_stmt->bind(2, username);
    member_stmt->bind(3, "observed_sender");
    run(*member_stmt);
  }

  boost::filesystem::path blob_location(const std::string& hash) const {
    return work_dir / "blobs" / hash.substr(0, 2) / hash.substr(2, 2) / hash;
  }

  std::string put_blob(const std::vector<std::uint8_t>& bytes) {
    const auto hash = sha256_hex(bytes.data(), bytes.size());
    const auto path = blob_location(hash);
    if (!boost::filesystem::exists(host_open_path(path))) write_file(path, bytes.data(), bytes.size());
    return hash;
  }

  std::string put_blob_file(const boost::filesystem::path& plain_file) {
    const auto hash = sha256_file(plain_file);
    const auto path = blob_location(hash);
    const auto opened = host_open_path(path);
    if (!boost::filesystem::exists(opened)) {
      boost::filesystem::create_directories(opened.parent_path());
      try {
        boost::filesystem::copy_file(host_open_path(plain_file), opened);
      } catch (...) {
        boost::system::error_code error;
        boost::filesystem::remove(opened, error);
        throw;
      }
    }
    return hash;
  }

  boost::filesystem::path scratch_path() {
    const auto dir = work_dir / "scratch";
    boost::filesystem::create_directories(host_open_path(dir));
    return dir / ("s_" + std::to_string(scratch_seq++));
  }

  std::string ingest_stream(std::istream& input, std::uint64_t length) {
    require(length > 0, "failed to read attachment");
    Sha256Hasher hasher;
    const auto incoming = scratch_path();
    struct DropFile {
      boost::filesystem::path path;
      bool keep = false;
      ~DropFile() {
        if (keep || path.empty()) return;
        boost::system::error_code error;
        boost::filesystem::remove(host_open_path(path), error);
      }
    } drop{incoming, false};
    {
      boost::nowide::ofstream output(host_open_path(incoming), std::ios::binary);
      require(static_cast<bool>(output), "failed to create scratch file: " + path_text(incoming));
      std::vector<std::uint8_t> buffer(1 << 20);
      auto left = length;
      while (left > 0) {
        const auto chunk = static_cast<std::size_t>(std::min<std::uint64_t>(left, buffer.size()));
        input.read(reinterpret_cast<char*>(buffer.data()), static_cast<std::streamsize>(chunk));
        const auto got = input.gcount();
        require(got == static_cast<std::streamsize>(chunk), "failed to read tar stream for " + path_text(incoming));
        input.clear();
        hasher.update(buffer.data(), chunk);
        output.write(reinterpret_cast<const char*>(buffer.data()), static_cast<std::streamsize>(chunk));
        require(static_cast<bool>(output), "failed to write scratch file: " + path_text(incoming));
        left -= chunk;
      }
      output.flush();
      require(static_cast<bool>(output), "failed to flush scratch file: " + path_text(incoming));
    }
    const auto hash = hasher.finish_hex();
    commit_blob_from_scratch(incoming, hash);
    drop.keep = true;
    return hash;
  }

  void commit_blob_from_scratch(const boost::filesystem::path& scratch_file, const std::string& hash) {
    const auto dest = blob_location(hash);
    const auto opened_dest = host_open_path(dest);
    if (boost::filesystem::exists(opened_dest)) {
      boost::filesystem::remove(host_open_path(scratch_file));
    } else {
      boost::filesystem::create_directories(opened_dest.parent_path());
      boost::filesystem::rename(host_open_path(scratch_file), opened_dest);
    }
  }

  void add_attachment(std::int64_t message_id, const MediaBlob& blob, const std::string& display_file_name) {
    const auto role = media_role(blob.media_type);
    std::string hash;
    std::uint64_t size = 0;
    try {
      if (!blob.sha256.empty()) {
        hash = blob.sha256;
        size = blob.byte_size;
      } else if (!blob.temp_file_path.empty()) {
        hash = put_blob_file(utf8_path(blob.temp_file_path));
        size = blob.byte_size;
      } else if (!blob.bytes.empty()) {
        hash = put_blob(blob.bytes);
        size = blob.bytes.size();
      }
    } catch (const std::exception& error) {
      WARN_SKIPPED("catalog blob store failed", blob.media_id, error);
      return;
    }
    attachment_find_stmt->bind(1, role.attachment_kind);
    attachment_find_stmt->bind(2, blob.media_type);
    if (blob.media_id.empty()) attachment_find_stmt->bind(3);
    else attachment_find_stmt->bind(3, blob.media_id);
    if (hash.empty()) attachment_find_stmt->bind(4);
    else attachment_find_stmt->bind(4, hash);
    auto attachment_id = step_id(*attachment_find_stmt);
    if (attachment_id == 0) {
      attachment_stmt->bind(1, role.attachment_kind);
      attachment_stmt->bind(2, blob.media_type);
      if (blob.media_id.empty()) attachment_stmt->bind(3);
      else attachment_stmt->bind(3, blob.media_id);
      if (hash.empty()) attachment_stmt->bind(4);
      else attachment_stmt->bind(4, hash);
      attachment_stmt->bind(5, static_cast<long long>(size));
      if (display_file_name.empty()) attachment_stmt->bind(6);
      else attachment_stmt->bind(6, display_file_name);
      run(*attachment_stmt);
      attachment_id = db->getLastInsertRowid();
    } else if (!display_file_name.empty()) {
      attachment_name_stmt->bind(1, display_file_name);
      attachment_name_stmt->bind(2, static_cast<long long>(attachment_id));
      run(*attachment_name_stmt);
    }
    attachment_edge_stmt->bind(1, static_cast<long long>(message_id));
    attachment_edge_stmt->bind(2, static_cast<long long>(attachment_id));
    attachment_edge_stmt->bind(3, role.role);
    if (blob.source_file_id > 0) attachment_edge_stmt->bind(4, static_cast<long long>(blob.source_file_id));
    else attachment_edge_stmt->bind(4);
    if (blob.source_locator.empty()) attachment_edge_stmt->bind(5);
    else attachment_edge_stmt->bind(5, blob.source_locator);
    run(*attachment_edge_stmt);
    ++attachments;
  }

  boost::filesystem::path native_path(const std::string& relative) const {
    boost::filesystem::path path = work_dir / "native";
    std::string part;
    const auto push = [&](std::string component) {
      require(!component.empty() && component != "." && component != "..", "invalid native path");
      path /= utf8_path(path_basename(std::move(component)));
    };
    for (const char ch : relative) {
      if (ch == '/' || ch == '\\') {
        if (!part.empty()) push(std::move(part));
        part.clear();
      } else {
        part.push_back(ch);
      }
    }
    if (!part.empty()) push(std::move(part));
    require(path != work_dir / "native", "empty native path");
    return path;
  }

  void check_blobs() {
    SQLite::Statement statement(*db, "SELECT blob_sha256, byte_size FROM attachment WHERE blob_sha256 IS NOT NULL");
    while (statement.executeStep()) {
      const auto hash = statement.getColumn(0).getString();
      require(hash.size() == 64, "invalid attachment hash length");
      const auto path = work_dir / "blobs" / hash.substr(0, 2) / hash.substr(2, 2) / hash;
      require(boost::filesystem::is_regular_file(host_open_path(path)), "catalog blob missing");
      const auto size = boost::filesystem::file_size(host_open_path(path));
      require(static_cast<long long>(size) == statement.getColumn(1).getInt64(), "catalog blob size mismatch");
    }
  }

  void write_manifest() const {
    std::ostringstream out;
    out << "{\n"
        << "  \"schema_version\": " << kSchemaVersion << ",\n"
        << "  \"parser_version\": \"" << kParserVersion << "\",\n"
        << "  \"format\": \"" << json_escape(info.format) << "\",\n"
        << "  \"format_version\": \"" << json_escape(info.format_version) << "\",\n"
        << "  \"backup_name\": \"" << json_escape(info.backup_name) << "\",\n"
        << "  \"account\": \"" << json_escape(info.account) << "\",\n"
        << "  \"has_native_export\": " << (info.export_native ? "true" : "false") << "\n"
        << "}\n";
    const auto text = out.str();
    write_file(work_dir / "manifest.json", reinterpret_cast<const std::uint8_t*>(text.data()), text.size());
  }

  void publish() {
    const auto move = [&](const char* name) {
      const auto from = work_dir / name;
      if (!boost::filesystem::exists(host_open_path(from))) return;
      boost::filesystem::rename(host_open_path(from), host_open_path(output_dir / name));
    };
    move("catalog.sqlite");
    move("manifest.json");
    move("blobs");
    move("native");
    committed = true;
    boost::system::error_code error;
    boost::filesystem::remove_all(host_open_path(work_dir), error);
  }
};

CatalogStore::CatalogStore(boost::filesystem::path output_dir, CatalogInfo info, bool check_empty)
    : impl_(std::make_unique<Impl>(std::move(output_dir), std::move(info), check_empty)) {}

CatalogStore::~CatalogStore() = default;

bool CatalogStore::keeps_native() const { return impl_->info.export_native; }

std::int64_t CatalogStore::add_backup_file(const BackupFile& backup_file) {
  require(!backup_file.relative_path.empty() && !backup_file.file_kind.empty(), "backup file missing path");
  auto& statement = *impl_->backup_file_stmt;
  statement.bind(1, backup_file.relative_path);
  statement.bind(2, backup_file.file_kind);
  if (backup_file.format_version.empty()) statement.bind(3);
  else statement.bind(3, backup_file.format_version);
  bind_tri(statement, 4, backup_file.auth_ok);
  statement.bind(5, backup_file.decrypt_ok == 0 ? 0 : 1);
  bind_tri(statement, 6, backup_file.structure_ok);
  bind_optional_size(statement, 7, backup_file.plain_byte_size);
  if (backup_file.extra_json.empty()) statement.bind(8);
  else statement.bind(8, backup_file.extra_json);
  impl_->run(statement);
  return impl_->db->getLastInsertRowid();
}

void CatalogStore::update_backup_file_structure(std::int64_t file_id, int structure_ok) {
  auto& statement = *impl_->backup_file_structure_stmt;
  bind_tri(statement, 1, structure_ok);
  statement.bind(2, static_cast<long long>(file_id));
  impl_->run(statement);
}

void CatalogStore::add_identity(std::string username, std::string display_name) {
  impl_->add_identity(std::move(username), std::move(display_name));
}

void CatalogStore::add_message(const BackupMessage& message, const MessageProvenance& provenance) {
  const auto conversation = impl_->conversation_id(message);
  if (message.svr_id != 0) {
    impl_->message_find_stmt->bind(1, static_cast<long long>(conversation));
    impl_->message_find_stmt->bind(2, static_cast<long long>(message.svr_id));
    if (const auto existing = impl_->step_id(*impl_->message_find_stmt); existing != 0) {
      if (provenance.source_file_id > 0) {
        impl_->message_source_file_stmt->bind(1, static_cast<long long>(existing));
        impl_->message_source_file_stmt->bind(2, static_cast<long long>(provenance.source_file_id));
        impl_->run(*impl_->message_source_file_stmt);
      }
      return;
    }
  }
  auto& statement = *impl_->message_stmt;
  statement.bind(1, static_cast<long long>(conversation));
  if (provenance.source_file_id > 0) statement.bind(2, static_cast<long long>(provenance.source_file_id));
  else statement.bind(2);
  if (message.svr_id == 0) statement.bind(3);
  else statement.bind(3, static_cast<long long>(message.svr_id));
  statement.bind(4, static_cast<long long>(message.create_ms));
  statement.bind(5, message.type);
  if (provenance.has_status) statement.bind(6, message.status);
  else statement.bind(6);
  statement.bind(7, message.from == impl_->info.account ? 1 : 0);
  statement.bind(8, message.from);
  statement.bind(9, message.to);
  statement.bind(10, message.content);
  statement.bind(11, message.msgsource);
  statement.bind(12, static_cast<long long>(message.seq));
  if (provenance.has_flag) statement.bind(13, message.flag);
  else statement.bind(13);
  if (provenance.raw == nullptr) statement.bind(14);
  else statement.bind(14, provenance.raw->data(), static_cast<int>(provenance.raw->size()));
  impl_->run(statement);
  const auto message_id = impl_->db->getLastInsertRowid();
  if (provenance.source_file_id > 0) {
    impl_->message_source_file_stmt->bind(1, static_cast<long long>(message_id));
    impl_->message_source_file_stmt->bind(2, static_cast<long long>(provenance.source_file_id));
    impl_->run(*impl_->message_source_file_stmt);
  }
  for (const auto& blob : message.media) impl_->add_attachment(message_id, blob, chat_file_name(message, blob));
  if (is_group_name(resolve_conversation_key(message.from, message.to, impl_->info.account))) {
    impl_->remember_member(conversation, message.from);
    impl_->remember_member(conversation, message.to);
    impl_->remember_member(conversation, observed_group_sender(message));
  } else {
    impl_->add_identity(message.from, "");
    impl_->add_identity(message.to, "");
  }
  ++impl_->written;
  if (impl_->written % kCommitBatchSize == 0) {
    impl_->rotate_transaction();
    SPDLOG_INFO("written {} messages", impl_->written);
  }
}

void CatalogStore::add_unparsed_file(std::int64_t backup_file_id, const std::uint8_t* data, std::size_t size,
                                     const std::string& item_kind, const std::string& locator,
                                     const std::string& error_reason) {
  require(data != nullptr, "cannot store null unparsed payload");
  if (backup_file_id > 0) impl_->unparsed_file_stmt->bind(1, static_cast<long long>(backup_file_id));
  else impl_->unparsed_file_stmt->bind(1);
  impl_->unparsed_file_stmt->bind(2, item_kind.empty() ? "container" : item_kind);
  if (locator.empty()) impl_->unparsed_file_stmt->bind(3);
  else impl_->unparsed_file_stmt->bind(3, locator);
  if (error_reason.empty()) impl_->unparsed_file_stmt->bind(4);
  else impl_->unparsed_file_stmt->bind(4, error_reason);
  impl_->unparsed_file_stmt->bind(5, data, static_cast<int>(size));
  impl_->run(*impl_->unparsed_file_stmt);
}

void CatalogStore::write_native(const std::string& relative, const std::uint8_t* data, std::size_t size) {
  if (!impl_->info.export_native) return;
  write_file(impl_->native_path(relative), data, size);
}

void CatalogStore::copy_native(const boost::filesystem::path& plain_file, const std::string& relative) {
  if (!impl_->info.export_native) return;
  const auto destination = impl_->native_path(relative);
  const auto opened = host_open_path(destination);
  boost::filesystem::create_directories(opened.parent_path());
  boost::system::error_code error;
  boost::filesystem::remove(opened, error);
  boost::filesystem::copy_file(host_open_path(plain_file), opened);
}

std::string CatalogStore::ingest_stream(std::istream& input, std::uint64_t length) {
  return impl_->ingest_stream(input, length);
}

void CatalogStore::commit_scratch_blob(const boost::filesystem::path& scratch_file, const std::string& sha256) {
  impl_->commit_blob_from_scratch(scratch_file, sha256);
}

boost::filesystem::path CatalogStore::scratch_file() { return impl_->scratch_path(); }

void CatalogStore::commit() {
  require(impl_->db != nullptr && !impl_->committed, "catalog database already closed");
  try {
    impl_->db->exec("INSERT INTO message_fts(message_fts) VALUES('rebuild')");
    const auto check = impl_->db->execAndGet("PRAGMA integrity_check").getString();
    require(check == "ok", "catalog integrity_check failed");
  } catch (const SQLite::Exception& error) {
    throw std::runtime_error(std::string("catalog validation failed: ") + error.what());
  }
  impl_->check_blobs();
  const auto conversations = impl_->db->execAndGet("SELECT count(*) FROM conversation").getInt64();
  try {
    impl_->transaction->commit();
  } catch (const SQLite::Exception& error) {
    throw std::runtime_error(std::string("failed to commit catalog database: ") + error.what());
  }
  impl_->close_db();
  boost::filesystem::rename(host_open_path(impl_->partial), host_open_path(impl_->work_dir / "catalog.sqlite"));
  impl_->write_manifest();
  impl_->publish();
  SPDLOG_INFO("done: {} messages, attachments {}, conversations {}", impl_->written, impl_->attachments, conversations);
}

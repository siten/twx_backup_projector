#pragma once

#include "backup_message.hpp"

#include <boost/filesystem.hpp>

#include <cstdint>
#include <istream>
#include <memory>
#include <string>

// One backup file, plus the checks recorded for it.
// auth_ok and structure_ok are tri-state: < 0 stores NULL (step not applicable),
// 0 is a failed check, and > 0 is a check that passed.
// decrypt_ok is boolean (NOT NULL): 0 is failed/skipped, non-zero is stored as 1.
struct BackupFile {
  std::string relative_path;
  std::string file_kind;
  std::string format_version;
  int auth_ok = -1;
  int decrypt_ok = 0;
  int structure_ok = -1;
  std::int64_t plain_byte_size = -1;
  std::string extra_json;
};

struct CatalogInfo {
  std::string format;
  std::string format_version;
  std::string backup_name;
  std::string account;
  bool export_native = false;
};

// Where a stored message record was read from. raw is that one record.
// source_file_id is the backup_file that held the record. 0 means none.
struct MessageProvenance {
  std::int64_t source_file_id = 0;
  const std::vector<std::uint8_t>* raw = nullptr;
  // Roam packages have no status or flag fields. Leaving these false stores NULL.
  bool has_status = true;
  bool has_flag = true;
};

// catalog.sqlite, content-addressed blobs/, and optional native/.
// Files stay in a work directory until commit checks them and moves them into place.
class CatalogStore {
 public:
  CatalogStore(boost::filesystem::path output_dir, CatalogInfo info, bool check_empty = true);
  ~CatalogStore();
  CatalogStore(const CatalogStore&) = delete;
  CatalogStore& operator=(const CatalogStore&) = delete;

  bool keeps_native() const;
  std::int64_t add_backup_file(const BackupFile& backup_file);
  void update_backup_file_structure(std::int64_t file_id, int structure_ok);
  void add_identity(std::string username, std::string display_name);
  void add_message(const BackupMessage& message, const MessageProvenance& provenance);
  void add_unparsed_file(std::int64_t backup_file_id, const std::uint8_t* data, std::size_t size,
                         const std::string& item_kind = "container", const std::string& locator = "",
                         const std::string& error_reason = "");
  void write_native(const std::string& relative, const std::uint8_t* data, std::size_t size);
  void copy_native(const boost::filesystem::path& plain_file, const std::string& relative);
  // Reads exactly length bytes from the current position and stores the blob.
  std::string ingest_stream(std::istream& input, std::uint64_t length);
  // Moves a scratch file (whose SHA-256 was already computed) into blobs/ without re-reading or copying.
  void commit_scratch_blob(const boost::filesystem::path& scratch_file, const std::string& sha256);
  // Empty path under the work directory. The caller creates and deletes the file.
  boost::filesystem::path scratch_file();
  void commit();

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

#pragma once

#include "backup_message.hpp"

#include <boost/filesystem.hpp>

#include <cstdint>
#include <memory>
#include <string>

struct StoreStats {
  std::uint64_t written = 0;
  std::uint64_t images = 0;
  std::uint64_t voices = 0;
  std::uint64_t videos = 0;
  std::uint64_t files = 0;
  std::uint64_t emoji = 0;
  std::uint64_t dropped_empty = 0;
  std::uint64_t dropped_svr = 0;
  std::uint64_t dropped_type = 0;
  std::uint64_t missing_media = 0;
};

// Writes a plaintext Android 8.0.80 store: phone_store.db plus the flag-off attachment dirs.
// The database is renamed into place only after commit. Destruction before commit
// removes the partial database.
class PhoneStore {
 public:
  PhoneStore(boost::filesystem::path output_dir, std::string self_username, bool check_empty = true);
  ~PhoneStore();
  PhoneStore(const PhoneStore&) = delete;
  PhoneStore& operator=(const PhoneStore&) = delete;

  // Returns true when the message was stored. Dropped messages return false and are counted.
  bool add_message(const BackupMessage& message, bool allow_move = false);
  void add_contact(std::string username, std::string nickname);
  void commit();
  const StoreStats& stats() const;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

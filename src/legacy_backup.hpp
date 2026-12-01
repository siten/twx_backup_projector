#pragma once

#include <boost/filesystem.hpp>

#include <string>

struct LegacyInput {
  boost::filesystem::path backup_dir;
  boost::filesystem::path output_dir;
  // Full passphrase for SQLCipher3 Backup.db. The BAK AES-128-ECB key is its first 16 bytes.
  std::string passphrase;
  bool analysis = false;
  // When set with analysis, also write decrypted bytes under native/.
  bool export_native = false;
};

void project_legacy(const LegacyInput& input);

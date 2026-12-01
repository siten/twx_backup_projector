#pragma once

#include <boost/filesystem.hpp>

#include <cstdint>
#include <string>

// 4.0 roam backup. ChatPackage plaintext is AffRoamChatPackage.
// A missing key skips that file. A GCM failure stops the import on the phone path.
struct RoamInput {
  boost::filesystem::path backup_dir;
  boost::filesystem::path key_file;
  boost::filesystem::path output_dir;
  bool analysis = false;
  // When set with analysis, also write decrypted bytes under native/.
  bool export_native = false;
};

void project_roam(const RoamInput& input);

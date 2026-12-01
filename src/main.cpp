#include "common.hpp"
#include "legacy_backup.hpp"
#include "roam_backup.hpp"

#include <spdlog/spdlog.h>

#include <exception>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <shellapi.h>
#endif

namespace {

void init_log() {
#ifdef _WIN32
  SetConsoleOutputCP(CP_UTF8);
  SetConsoleCP(CP_UTF8);
#endif
  spdlog::set_pattern("%Y-%m-%d %H:%M:%S.%e [%^%l%$] [%s:%#] %v");
  spdlog::flush_on(spdlog::level::info);
}

std::vector<boost::filesystem::path> arguments(int argc, char** argv) {
  std::vector<boost::filesystem::path> args;
#ifdef _WIN32
  int count = 0;
  LPWSTR* wide = CommandLineToArgvW(GetCommandLineW(), &count);
  if (wide != nullptr) {
    args.reserve(static_cast<std::size_t>(count));
    for (int i = 0; i < count; ++i) args.emplace_back(wide[i]);
    LocalFree(wide);
    return args;
  }
#endif
  args.reserve(static_cast<std::size_t>(argc));
  for (int i = 0; i < argc; ++i) args.emplace_back(argv[i]);
  return args;
}

std::string read_passphrase(const boost::filesystem::path& path) {
  const auto bytes = read_file(path);
  std::string text(reinterpret_cast<const char*>(bytes.data()), bytes.size());
  if (text.size() >= 3 && static_cast<unsigned char>(text[0]) == 0xef && static_cast<unsigned char>(text[1]) == 0xbb &&
      static_cast<unsigned char>(text[2]) == 0xbf) {
    text.erase(0, 3);
  }
  const auto line = text.find_first_of("\r\n");
  if (line != std::string::npos) text.resize(line);
  return trim_line(std::move(text));
}

bool wants_native(const std::vector<boost::filesystem::path>& args, std::size_t index) {
  if (args.size() == index) return false;
  if (args.size() == index + 1 && path_text(args[index]) == "native") return true;
  throw std::runtime_error("unrecognized argument");
}

void print_usage() {
  std::cout
      << "Usage:\n"
      << "  twx_backup_projector legacy <backup_dir> <passphrase_file> <output_dir>\n"
      << "  twx_backup_projector roam <backup_dir> <key_file> <output_dir>\n"
      << "  twx_backup_projector legacy-analyze <backup_dir> <passphrase_file> <output_dir> [native]\n"
      << "  twx_backup_projector roam-analyze <backup_dir> <key_file> <output_dir> [native]\n"
      << "\n"
      << "legacy        Decrypt pre-4.0 Backup.db and BAK slices into a plaintext Android 8.0.80 store.\n"
      << "roam          Decrypt 4.0 ChatPackage and Media files into an Android 8.0.80 store.\n"
      << "*-analyze     Use the same decryption pipeline to build catalog.sqlite, blobs/, and manifest.json.\n"
      << "              Append 'native' to also export decrypted plaintext files under native/.\n"
      << "\n"
      << "The output directory must be empty and must not overlap with the backup directory.\n";
  std::cout.flush();
}

int run_command(const std::vector<boost::filesystem::path>& args) {
  if (args.size() < 2) {
    print_usage();
    return 1;
  }
  const auto command = path_text(args[1]);
  if (command == "legacy" && args.size() >= 5) {
    if (args.size() != 5) throw std::runtime_error("unrecognized argument");
    LegacyInput input;
    input.backup_dir = args[2];
    input.output_dir = args[4];
    input.passphrase = read_passphrase(args[3]);
    project_legacy(input);
    return 0;
  }
  if (command == "roam" && args.size() >= 5) {
    if (args.size() != 5) throw std::runtime_error("unrecognized argument");
    RoamInput input;
    input.backup_dir = args[2];
    input.key_file = args[3];
    input.output_dir = args[4];
    project_roam(input);
    return 0;
  }
  if (command == "legacy-analyze" && args.size() >= 5) {
    LegacyInput input;
    input.analysis = true;
    input.export_native = wants_native(args, 5);
    input.backup_dir = args[2];
    input.output_dir = args[4];
    input.passphrase = read_passphrase(args[3]);
    project_legacy(input);
    return 0;
  }
  if (command == "roam-analyze" && args.size() >= 5) {
    RoamInput input;
    input.analysis = true;
    input.export_native = wants_native(args, 5);
    input.backup_dir = args[2];
    input.key_file = args[3];
    input.output_dir = args[4];
    project_roam(input);
    return 0;
  }
  print_usage();
  return 1;
}

}  // namespace

int main(int argc, char** argv) {
  init_log();
  try {
    return run_command(arguments(argc, argv));
  } catch (const std::exception& error) {
    SPDLOG_ERROR("{}", error.what());
    return 1;
  }
}

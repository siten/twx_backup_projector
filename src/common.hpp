#pragma once

#include <boost/filesystem.hpp>

#include <cstdint>
#include <exception>
#include <string>
#include <string_view>
#include <vector>

std::string path_text(const boost::filesystem::path& path);
std::string slash_path(const boost::filesystem::path& path);
// boost::filesystem::path(std::string) uses the ANSI code page. Message titles are UTF-8.
boost::filesystem::path utf8_path(std::string_view text);

// Leaf stored in the phone database and written on disk.
// Windows replaces characters NTFS rejects and strips a trailing space or dot.
// Linux and Android keep the phone string, including '?'.
std::string sanitize_filename(std::string name);
// Last path component. Windows also splits on '\\'. '/' is a separator on every system.
std::string path_basename(std::string name);
// Path for this operating system's file APIs. A Windows path that does not fit in
// MAX_PATH is opened with the \\?\ prefix. That prefix is not stored in the database.
boost::filesystem::path host_open_path(const boost::filesystem::path& path);

void require(bool condition, const std::string& message);

std::vector<std::uint8_t> read_file(const boost::filesystem::path& path);
void write_file(const boost::filesystem::path& path, const std::uint8_t* data, std::size_t size);

// Removed when destroyed. Moving clears the source so only one owner deletes the file.
class TempFile {
 public:
  TempFile() = default;
  ~TempFile();
  TempFile(const TempFile&) = delete;
  TempFile& operator=(const TempFile&) = delete;
  TempFile(TempFile&& other) noexcept;
  TempFile& operator=(TempFile&& other) noexcept;
  boost::filesystem::path path;
};

// Ensures output_dir starts empty, creates it, and cleans up on failure unless dismissed.
class OutputDirGuard {
 public:
  explicit OutputDirGuard(boost::filesystem::path output_dir, boost::filesystem::path scratch_dir = {});
  ~OutputDirGuard();
  OutputDirGuard(const OutputDirGuard&) = delete;
  OutputDirGuard& operator=(const OutputDirGuard&) = delete;
  void dismiss() { dismissed_ = true; }

 private:
  boost::filesystem::path output_dir_;
  boost::filesystem::path scratch_dir_;
  bool created_output_ = false;
  bool dismissed_ = false;
};

// Directory of temporary files owned by this process inside output_dir. clear() drops created files.
class TempFilePool {
 public:
  explicit TempFilePool(boost::filesystem::path dir);
  ~TempFilePool();
  TempFilePool(const TempFilePool&) = delete;
  TempFilePool& operator=(const TempFilePool&) = delete;
  boost::filesystem::path next_path();
  void clear();

 private:
  boost::filesystem::path dir_;
  std::uint64_t seq_ = 0;
  std::vector<boost::filesystem::path> files_;
};

std::string trim_line(std::string text);
bool ends_with(std::string_view text, std::string_view suffix);
bool is_group_name(std::string_view name);
// Directory name used as the backup label. A trailing slash is not part of the name.
std::string backup_dir_name(const boost::filesystem::path& path);
// Drop a Windows \\?\ or \\?\UNC\ prefix. '/' and '\\' are both accepted. The rest is unchanged.
std::string strip_extended_prefix(std::string text);
void warn_skipped_at(const char* file, int line, const char* action, std::string_view context,
                     const std::exception& error);
#define WARN_SKIPPED(action, context, error) warn_skipped_at(__FILE__, __LINE__, action, context, error)
std::string md5_hex(std::string_view data);

// The output directory must not already contain a partial result.
void ensure_empty_output(const boost::filesystem::path& directory);
// A backup tree and the output directory must not be the same directory.
void require_separate_dirs(const boost::filesystem::path& backup_dir, const boost::filesystem::path& output_dir);

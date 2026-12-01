#include "common.hpp"

#include <boost/nowide/convert.hpp>
#include <boost/nowide/fstream.hpp>

#include <spdlog/spdlog.h>

#include <openssl/evp.h>

#include <cctype>
#include <iomanip>
#include <sstream>
#include <stdexcept>

namespace {

boost::filesystem::path logical_absolute(const boost::filesystem::path& path) {
  if (path.empty()) return {};
  const auto absolute = path.is_absolute() ? path : boost::filesystem::current_path() / path;
  return absolute.lexically_normal();
}

}  // namespace

std::string path_text(const boost::filesystem::path& path) {
  return boost::nowide::narrow(path.wstring());
}

std::string slash_path(const boost::filesystem::path& path) {
  auto text = path_text(path);
  for (auto& ch : text) {
    if (ch == '\\') ch = '/';
  }
  return text;
}

boost::filesystem::path utf8_path(std::string_view text) {
  return boost::filesystem::path(boost::nowide::widen(std::string(text)));
}

std::string sanitize_filename(std::string name) {
#if defined(_WIN32)
  // NTFS rejects these ASCII bytes. Continuation bytes are 0x80 and above, so this does not split UTF-8.
  for (auto& ch : name) {
    const auto byte = static_cast<unsigned char>(ch);
    if (byte < 32 || ch == '<' || ch == '>' || ch == ':' || ch == '"' || ch == '|' || ch == '?' || ch == '*') ch = '_';
  }
  while (!name.empty() && (name.back() == ' ' || name.back() == '.')) name.pop_back();
#endif
  return name;
}

std::string path_basename(std::string name) {
#if defined(_WIN32)
  while (!name.empty() && (name.back() == '/' || name.back() == '\\')) name.pop_back();
  const auto slash = name.find_last_of("/\\");
#else
  while (!name.empty() && name.back() == '/') name.pop_back();
  const auto slash = name.rfind('/');
#endif
  if (slash != std::string::npos) name = name.substr(slash + 1);
  return name;
}

boost::filesystem::path host_open_path(const boost::filesystem::path& path) {
  if (path.empty()) return {};
#if !defined(_WIN32)
  return path;
#else
  const std::wstring incoming = path.wstring();
  if (incoming.size() >= 4 && incoming.compare(0, 4, L"\\\\?\\") == 0) return path;
  const auto absolute = logical_absolute(path);
  std::wstring wide = absolute.wstring();
  for (auto& ch : wide) {
    if (ch == L'/') ch = L'\\';
  }
  while (wide.size() > 3 && wide.back() == L'\\') wide.pop_back();
  // MAX_PATH counts the terminating NUL, so a path of 260 wide characters does not fit.
  if (wide.size() < 260) return absolute;
  if (wide.size() >= 2 && wide[0] == L'\\' && wide[1] == L'\\') {
    return boost::filesystem::path(std::wstring(L"\\\\?\\UNC\\") + wide.substr(2));
  }
  return boost::filesystem::path(std::wstring(L"\\\\?\\") + wide);
#endif
}

void require(bool condition, const std::string& message) {
  if (!condition) throw std::runtime_error(message);
}

std::vector<std::uint8_t> read_file(const boost::filesystem::path& path) {
  boost::nowide::ifstream input(host_open_path(path), std::ios::binary);
  require(static_cast<bool>(input), "failed to open file: " + path_text(path));
  input.seekg(0, std::ios::end);
  const auto size = input.tellg();
  require(size >= 0, "failed to get file size: " + path_text(path));
  input.seekg(0);
  std::vector<std::uint8_t> data(static_cast<std::size_t>(size));
  if (!data.empty()) {
    input.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(data.size()));
    require(static_cast<bool>(input), "failed to read file: " + path_text(path));
  }
  return data;
}

void write_file(const boost::filesystem::path& path, const std::uint8_t* data, std::size_t size) {
  const auto opened = host_open_path(path);
  boost::filesystem::create_directories(opened.parent_path());
  boost::nowide::ofstream output(opened, std::ios::binary);
  require(static_cast<bool>(output), "failed to create file: " + path_text(path));
  if (size > 0) {
    output.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(size));
    require(static_cast<bool>(output), "failed to write file: " + path_text(path));
  }
}

std::string trim_line(std::string text) {
  while (!text.empty() && (text.back() == '\n' || text.back() == '\r' || text.back() == ' ' || text.back() == '\t')) {
    text.pop_back();
  }
  std::size_t start = 0;
  while (start < text.size() && (text[start] == ' ' || text[start] == '\t')) ++start;
  return text.substr(start);
}

bool ends_with(std::string_view text, std::string_view suffix) {
  return text.size() >= suffix.size() && text.substr(text.size() - suffix.size()) == suffix;
}

bool is_group_name(std::string_view name) {
  return ends_with(name, "@chatroom") || ends_with(name, "@im.chatroom");
}

namespace {
bool is_separator(char ch) { return ch == '/' || ch == '\\'; }

bool starts_unc(const std::string& text) {
  if (text.size() < 4 || !is_separator(text[3])) return false;
  const auto fold = [](unsigned char ch) {
    return ch >= 'A' && ch <= 'Z' ? static_cast<unsigned char>(ch - 'A' + 'a') : ch;
  };
  return fold(static_cast<unsigned char>(text[0])) == 'u' && fold(static_cast<unsigned char>(text[1])) == 'n' &&
         fold(static_cast<unsigned char>(text[2])) == 'c';
}
}  // namespace

std::string strip_extended_prefix(std::string text) {
  if (text.size() < 4 || !is_separator(text[0]) || !is_separator(text[1]) || text[2] != '?' || !is_separator(text[3])) {
    return text;
  }
  const char slash = text[0];
  text.erase(0, 4);
  // \\?\UNC\server\share and //?/UNC/server/share both become a normal UNC path.
  if (starts_unc(text)) {
    text.erase(0, 3);
    text.insert(text.begin(), slash);
  }
  return text;
}

std::string backup_dir_name(const boost::filesystem::path& path) {
  // lexically_normal keeps a trailing separator as a "." element, so strip separators first.
  // The root slash of C:\ is not a trailing separator, and filename() of that root is not a directory name.
  auto trimmed = path;
  for (;;) {
    auto next = trimmed;
    next.remove_trailing_separator();
    if (next == trimmed) break;
    trimmed = std::move(next);
  }
  const auto normal = trimmed.lexically_normal();
  const auto leaf = path_text(normal.filename());
  const bool bad = leaf.empty() || leaf == "." || leaf == ".." || leaf.find('/') != std::string::npos ||
                   leaf.find('\\') != std::string::npos || leaf.find(':') != std::string::npos ||
                   normal == normal.root_path();
  require(!bad, "invalid backup directory name");
  return leaf;
}

namespace {
std::string redact_accounts(std::string text) {
  std::size_t pos = 0;
  while ((pos = text.find("wxid_", pos)) != std::string::npos) {
    std::size_t end = pos + 5;
    while (end < text.size() &&
           (std::isalnum(static_cast<unsigned char>(text[end])) || text[end] == '_' || text[end] == '-')) {
      ++end;
    }
    text.replace(pos, end - pos, "<account>");
    pos += 9;
  }
  return text;
}
}  // namespace

void warn_skipped_at(const char* file, int line, const char* action, std::string_view context,
                     const std::exception& error) {
  const auto reason = redact_accounts(error.what());
  const spdlog::source_loc loc{file, line, ""};
  if (context.empty()) {
    spdlog::default_logger_raw()->log(loc, spdlog::level::warn, "{}, skipped: {}", action, reason);
  } else {
    spdlog::default_logger_raw()->log(loc, spdlog::level::warn, "{} ({}), skipped: {}", action, context, reason);
  }
}

void ensure_empty_output(const boost::filesystem::path& directory) {
  const auto opened = host_open_path(directory);
  if (!boost::filesystem::exists(opened)) return;
  require(boost::filesystem::is_directory(opened), "output path is not a directory: " + path_text(directory));
  const boost::filesystem::directory_iterator end;
  require(boost::filesystem::directory_iterator(opened) == end, "output directory is not empty: " + path_text(directory));
}

namespace {
std::string fold_path(const boost::filesystem::path& path) {
  auto text = strip_extended_prefix(path_text(logical_absolute(path)));
  for (auto& ch : text) {
    if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
    if (ch == '/') ch = '\\';
  }
  while (text.size() > 1 && (text.back() == '\\' || text.back() == '/')) text.pop_back();
  return text;
}

bool path_contains(const std::string& parent, const std::string& child) {
  if (child.size() < parent.size() || child.compare(0, parent.size(), parent) != 0) return false;
  return child.size() == parent.size() || child[parent.size()] == '\\';
}
}  // namespace

void require_separate_dirs(const boost::filesystem::path& backup_dir, const boost::filesystem::path& output_dir) {
  const auto backup = fold_path(backup_dir);
  const auto output = fold_path(output_dir);
  require(!path_contains(backup, output) && !path_contains(output, backup),
          "output directory must not overlap with backup directory");
}

std::string md5_hex(std::string_view data) {
  unsigned char digest[EVP_MAX_MD_SIZE];
  unsigned int length = 0;
  require(EVP_Digest(data.data(), data.size(), digest, &length, EVP_md5(), nullptr) == 1, "MD5 failed");
  std::ostringstream out;
  out << std::hex << std::setfill('0');
  for (unsigned int i = 0; i < length; ++i) {
    out << std::setw(2) << static_cast<int>(digest[i]);
  }
  return out.str();
}

namespace {
void remove_path(const boost::filesystem::path& path) {
  if (path.empty()) return;
  boost::system::error_code error;
  boost::filesystem::remove(host_open_path(path), error);
}
}  // namespace

TempFile::~TempFile() { remove_path(path); }

TempFile::TempFile(TempFile&& other) noexcept : path(std::move(other.path)) { other.path.clear(); }

TempFile& TempFile::operator=(TempFile&& other) noexcept {
  if (this != &other) {
    remove_path(path);
    path = std::move(other.path);
    other.path.clear();
  }
  return *this;
}

OutputDirGuard::OutputDirGuard(boost::filesystem::path output_dir, boost::filesystem::path scratch_dir)
    : output_dir_(std::move(output_dir)), scratch_dir_(std::move(scratch_dir)) {
  ensure_empty_output(output_dir_);
  created_output_ = !boost::filesystem::exists(host_open_path(output_dir_));
  boost::filesystem::create_directories(host_open_path(output_dir_));
}

OutputDirGuard::~OutputDirGuard() {
  if (dismissed_) return;
  boost::system::error_code error;
  if (created_output_) {
    boost::filesystem::remove_all(host_open_path(output_dir_), error);
  } else if (!scratch_dir_.empty()) {
    boost::filesystem::remove_all(host_open_path(scratch_dir_), error);
  }
}

TempFilePool::TempFilePool(boost::filesystem::path dir) : dir_(std::move(dir)) {
  boost::filesystem::create_directories(host_open_path(dir_));
}

TempFilePool::~TempFilePool() {
  if (dir_.empty()) return;
  boost::system::error_code error;
  boost::filesystem::remove_all(host_open_path(dir_), error);
}

boost::filesystem::path TempFilePool::next_path() {
  auto path = dir_ / (std::to_string(seq_++) + ".bin");
  files_.push_back(path);
  return path;
}

void TempFilePool::clear() {
  if (files_.empty()) return;
  boost::system::error_code error;
  for (const auto& path : files_) boost::filesystem::remove(host_open_path(path), error);
  files_.clear();
}

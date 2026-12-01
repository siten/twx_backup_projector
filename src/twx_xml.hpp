#pragma once

#include "backup_message.hpp"

#include <pugixml.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// Java/Kotlin compatibility helpers used by XML / twx message parsing.
int java_decode(std::string_view text, int fallback);
std::optional<std::int64_t> parse_java_number(std::string_view text, bool narrow);
std::optional<int> java_integer(std::string_view text);
bool java_blank(std::string_view text);
std::string java_trim(std::string text);
std::uint32_t java_hash(std::string_view text, const char* what = "string");
std::size_t java_utf16_length(std::string_view text);
bool trimmed_null(std::string_view text);
std::string xml_escape(std::string_view text);
std::string cdata_text(std::string_view text);

struct AppFields {
  int type = 0;
  int show = 0;
  int item_show = 0;
  int template_show = 0;
  int newaa = 0;
  int bubble = 0;
  int weapp = 0;
  bool weapp_dynamic = false;
  bool weapp_updatable = false;
  bool weapp_chattool = false;
  bool mp_video = false;
  int finder_type = -1;
  std::string appid;
  bool appid_present = false;
};

struct RecordItem {
  int datatype = 0;
  std::string data_id;
  std::string title;
  std::string format;
};

bool load_xml(std::string_view text, pugi::xml_document& document);
pugi::xml_node first_named(pugi::xml_node node, const char* name);
std::string element_text(const pugi::xml_node& node);
std::string joined_text(const pugi::xml_node& node);
std::string app_body_xml(const std::string& text);
std::string strip_dotdot(std::string text);

AppFields read_app(const pugi::xml_node& app);
int stored_app_type(const AppFields& app);
bool is_stored_app_type(int stored_type);
bool is_file_app_type(int app_type);

std::vector<RecordItem> parse_record_items(const std::string& xml);
bool load_notice_document(const std::string& announcement, pugi::xml_document& document);
std::string saved_xml(const pugi::xml_document& document);
bool write_announcement(std::string& content, const std::string& inner);

// Display file name shown in chat, copied from the message XML.
// Empty when the message has no such name (images, voices, videos, or unnamed files).
std::string chat_file_name(const BackupMessage& message, const MediaBlob& blob);

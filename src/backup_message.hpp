#pragma once

#include "common.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

// One media payload already removed from its backup container.
struct MediaBlob {
  int media_type = 0;
  // Backup media id. Image recovery shares one leaf name when the mid and hd ids are equal.
  std::string media_id;
  std::vector<std::uint8_t> bytes;
  // Absolute path when the payload is spilled to disk instead of kept in bytes.
  std::string temp_file_path;
  // Byte length for temp_file_path or an already-ingested sha256 blob.
  std::uint64_t byte_size = 0;
  // Set when those bytes are already in the analysis blob store.
  std::string sha256;
  // backup_file id when the bytes were read from a backup media file/tar/slice. 0 means none.
  std::int64_t source_file_id = 0;
  // Optional location inside source_file_id (e.g. tar member name or "offset:length").
  std::string source_locator;
};

inline std::uint64_t media_nbytes(const MediaBlob& blob) {
  if (!blob.temp_file_path.empty() || !blob.sha256.empty()) return blob.byte_size;
  return blob.bytes.size();
}

inline bool media_present(const MediaBlob& blob) {
  return media_nbytes(blob) > 0;
}

// Normalized message record shared by pre-4.0 BAK records and 4.0 ChatPackage records.
// Both PhoneStore and CatalogStore consume it.
struct BackupMessage {
  int type = 0;
  int status = 0;
  std::string from;
  std::string to;
  std::string content;
  std::string msgsource;
  std::uint64_t create_ms = 0;
  std::uint64_t svr_id = 0;
  std::uint64_t seq = 0;
  int flag = 0;
  std::vector<MediaBlob> media;
};

// True when (from, to) can be unambiguously assigned to a conversation for self.
inline bool has_valid_endpoints(std::string_view from, std::string_view to, std::string_view self) {
  const bool from_room = is_group_name(from);
  const bool to_room = is_group_name(to);
  if (from_room || to_room) return !from_room || !to_room || from == to;
  return from == self || to == self;
}

// Conversation key (group id or peer username). Empty when neither endpoint matches self or a group.
inline std::string resolve_conversation_key(const std::string& from, const std::string& to, const std::string& self) {
  const bool from_room = is_group_name(from);
  const bool to_room = is_group_name(to);
  if (from_room || to_room) {
    if (from_room && to_room && from != to) return {};
    return from_room ? from : to;
  }
  if (from == self) return to;
  if (to == self) return from;
  return {};
}

// Index of the ':' separating a group sender prefix from the message body. -1 when absent.
inline int group_sender_colon(std::string_view text) {
  const auto colon = text.find(':');
  if (colon == std::string_view::npos) return -1;
  if (text.find('<', 0) < colon) return -1;
  return static_cast<int>(colon);
}

// Sender username observed in a group message's "<sender>:\n<body>" prefix.
inline std::string observed_group_sender(const BackupMessage& message) {
  if (!is_group_name(message.from)) return {};
  const auto colon = group_sender_colon(message.content);
  if (colon <= 0) return {};
  auto name = message.content.substr(0, static_cast<std::size_t>(colon));
  if (name.find('\n') != std::string::npos || name.find('\r') != std::string::npos) return {};
  return name;
}

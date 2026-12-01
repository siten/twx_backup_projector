#pragma once

#include "backup_message.hpp"

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

// name_millis is the last millisecond handed to an image, voice, or file-fallback name.
// The next call uses a later value when the wall clock has not moved.
// video_counter keeps two videos in the same millisecond apart.
struct NameClock {
  std::int64_t name_millis = 0;
  std::uint64_t video_counter = 1;
};

enum class PhoneRowKind { Plain, Image, Voice, Video, File, Emoji };

struct OutFile {
  std::string relative;
  std::vector<std::uint8_t> bytes;
  // Relative path inside the output directory when copying an existing account file.
  std::string copy_from_relative;
  // Emoji writes use z6.S, which replaces a file that is already there.
  bool replace = false;
  // External source file path copied instead of bytes.
  std::string source_file_path;
  // Leading bytes to skip when copying from source_file_path (e.g. #!AMR header).
  std::uint64_t skip_bytes = 0;
};

// Columns ImgInfo2 actually writes. Omitted optionals stay at the SQL default.
struct ImageRow {
  std::optional<std::int64_t> msg_svr_id;
  std::optional<std::int64_t> offset;
  std::optional<std::int64_t> total_len;
  std::string big_path;
  std::string thumb_path;
  std::int64_t create_sec = 0;
  int compress_type = 0;
  std::string talker;
  std::optional<std::string> reserved3;
  bool reserved1_from_previous = false;
};

// Columns videoinfo2 writes when the bitmask is forced to -1, plus the two talker fields.
struct VideoRow {
  std::string filename;
  std::string clientid;
  std::int64_t msg_svr_id = 0;
  int net_offset = 0;
  int file_now_size = 0;
  int total_len = 0;
  int thumb_net_offset = 0;
  int thumb_len = 0;
  int status = 111;
  std::int64_t create_ms = 0;
  std::int64_t modify_sec = 0;
  std::int64_t download_time = 0;
  int video_length = 0;
  std::int64_t msg_local_id = 0;
  bool use_message_id = false;
  int net_times = 0;
  int camera_type = 0;
  std::string user;
  std::string human;
  int reserved1 = 0;
  int reserved2 = 0;
  std::string reserved3;
  std::string reserved4;
  int video_func_flag = 0;
  std::int64_t mass_send_id = 0;
  std::string mass_send_list;
  std::string video_md5;
  std::string statext;
  int download_scene = 0;
  int preload_size = 0;
  int video_format = 0;
  std::int64_t forward_local_id = 0;
  std::string forward_talker;
  std::optional<std::string> origin_file_name;
  std::string msg_talker;
};

// appattach columns the recover constructor marks dirty. fullXml stays null.
// type stays 0: lt1.e.e never assigns field_type.
struct AppRow {
  std::optional<std::string> app_id;
  int sdk_ver = 0;
  std::optional<std::string> media_svr_id;
  int type = 0;
  std::int64_t total_len = 0;
  std::int64_t offset = 0;
  int status = 101;
  int is_upload = 0;
  std::int64_t create_time = 0;
  std::int64_t last_modify = 0;
  std::string file_full_path;
  std::int64_t net_times = 0;
  int is_use_cdn = 0;
  std::string talker;
};

// ChatroomNoticeAttachIndex. msgId is the message row id, filled at insert.
struct NoticeRow {
  std::string data_id;
  std::string data_path;
  std::string thumb_path;
  std::int64_t size = 0;
};

// Columns m.b fills on a new EmojiInfo. Unset optionals are SQL NULL.
struct EmojiRow {
  std::string md5;
  std::string svrid;
  int type = 1;
  int size = 0;
  std::string group_id;
  std::string designer_id;
  std::string thumb_url;
  std::optional<std::string> cdn_url;
  std::optional<std::string> encrypt_url;
  std::optional<std::string> aeskey;
  int width = 0;
  int height = 0;
  std::optional<std::string> extern_url;
  std::optional<std::string> extern_md5;
  std::string activity_id;
  std::string tpurl;
  std::string tpauthkey;
  std::string attached_text;
  std::string lens_id;
  std::string attach_text_color;
  std::string link_id;
  int store_unique = 0;
};

struct PhoneRow {
  std::string table = "message";
  bool has_seq_and_flag = true;
  bool bottle = false;
  std::string image_table = "ImgInfo2";
  std::string video_table = "videoinfo2";
  int type = 0;
  int status = 0;
  int is_send = 0;
  std::string talker;
  std::string content;
  // Unset means the column is left null. An empty string is a value the writer stored.
  std::optional<std::string> img_path;
  std::optional<std::string> reserved;
  std::optional<std::vector<std::uint8_t>> lvbuffer;
  std::vector<OutFile> files;
  std::vector<ImageRow> images;
  std::vector<VideoRow> videos;
  std::optional<AppRow> app;
  std::vector<NoticeRow> notice_rows;
  std::optional<EmojiRow> emoji;
  bool missing_media = false;
  PhoneRowKind kind = PhoneRowKind::Plain;
  bool conversation_eligible = true;
  int unread_add = 0;
};

// nullopt means the Android writer returned a value other than 1, so the message is not inserted.
// exists reports whether a relative attachment path is already taken.
// local_id is the msgId the message row will use. Record files embed that id.
std::optional<PhoneRow> build_phone_row(const BackupMessage& message, const std::string& self,
                                        const std::string& talker, std::int64_t create_ms, std::int64_t local_id,
                                        NameClock& clock, const std::function<bool(const std::string&)>& exists);

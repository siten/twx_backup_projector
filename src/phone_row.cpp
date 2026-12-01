#include "phone_row.hpp"

#include "common.hpp"
#include "jpeg_thumb.hpp"
#include "twx_xml.hpp"

#include <boost/algorithm/string.hpp>
#include <boost/filesystem.hpp>
#include <boost/nowide/fstream.hpp>
#include <fmt/format.h>
#include <pugixml.hpp>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <ctime>
#include <limits>
#include <sstream>

namespace {

namespace fs = boost::filesystem;

constexpr std::uint64_t kViewMax = 64ull * 1024 * 1024;

// --- assets/emojiconf (iPhone MD5 -> Android MD5) ---

constexpr char kEmojiConf[] = R"conf([Total]
imgcount=21
[img0]
name = icon_001.gif
iphonemd50=73f29b6a9811d7b732f4d0542ca87e1e
androidmd50=44682e637b75a3f5d6747d61dbd23a15
[img1]
name = icon_002.gif
iphonemd50=de8dccef837276c0fb6860993ccc36b8
androidmd50=c0059fa4f781a2a500ec03fade10e9b1
iphonemd51=846f30447c5c4c9beefeb5a61bec0ba3
[img2]
name = icon_006.gif
iphonemd50=05e7ad22bf225e3a8009131bd10102db
androidmd50=86cb157e9c44b2c9934e4e430790776d
[img3]
name = icon_007.gif
iphonemd50=44112fcae89b480b5fdecb1fd3c19345
androidmd50=e6f269a19ff2fb61fdb847b39c86ebca
iphonemd51=5883b606506766a8733afde516166dad
[img4]
name = icon_009.gif
iphonemd50=20d7b45854c4bc601ee9bc13362460a2
androidmd50=ea675fef6e28b0244c4577c6d5a2e5c9
[img5]
name = icon_010.gif
iphonemd50=648dccd4a8b375a632a67e60c34fee7a
androidmd50=d629cb3c544fb719405f2b9f16ed6e6c
iphonemd51=b25b5a719caeaca7525dd9d0ef0be4bb
[img6]
name = icon_012.gif
iphonemd50=d92d1bddd27c035768b947f2c5f9b749
androidmd50=e2e2e96798bfbd55b35c3111d89b2e17
iphonemd51=8690f2ec5676b9d2d70f7cba012e772e
[img7]
name = icon_013.gif
iphonemd50=fe8ea4d625b219cca120acb1279a60b5
androidmd50=d13e21be9fd71777f727e0c34b0d3994
iphonemd51=5ce1249c690762727b97efa75b685e2b
[img8]
name = icon_018.gif
iphonemd50=008a0edc2728bfa1966c7fd6b287fb2f
androidmd50=68f9864ca5c0a5d823ed7184e113a4aa
iphonemd51=b51826394461eb67e2ecbdd8900a25d9
[img9]
name = icon_019.gif
iphonemd50=b4f1bd38a04ad5a5b7209c2b2818db1b
androidmd50=1483ce786912099e29551915e0bc2125
iphonemd51=a13aac17bb8c649dc7797dd5ad0bf97f
[img10]
name = icon_020.gif
iphonemd50=a5f3a3ac4b56bd8312fcb5dabfc3211f
androidmd50=bb82ce58f5ed6fdd2b5e34fc2a8e347a
iphonemd51=9cf03d450b27e8011bba02a652bc357a
[img11]
name = icon_021.gif
iphonemd50=a2b3b584596e9cade185cd8f67647676
androidmd50=31574013280aac3897722cc7e3e49ee4
iphonemd51=5462d752e528d1635816e38469ce4151
[img12]
name = icon_022.gif
iphonemd50=80b83040770bdf36fc873de607892251
androidmd50=a00d1de64298d9eaa145ec848a9cc8af
iphonemd51=601b430a7d38e8f0dcc230b2269844a8
iphonemd52=ed18d9a312413ea32838bb4d7bb8317c
[img13]
name = icon_024.gif
iphonemd50=1a5f0099586b6cd494446c214e808448
androidmd50=6257411b26d5aa873762490769625bb9
iphonemd51=3cdca9051658348b5a11ba14dc6a3aca
[img14]
name = icon_027.gif
iphonemd50=6fcac485ee5089fca34b90fcfd83c806
androidmd50=5a7fc462d63ef845e6d99c1523bbc91e
iphonemd51=0e1dcfa77dbbdfe984edd644cfb5da79
[img15]
name = icon_028.gif
iphonemd50=df047285bc947720b5fcca66f8cac66d
androidmd50=3a4dc10bc33c74726f46ba1eacd97391
[img16]
name = icon_029.gif
iphonemd50=13fca8c7eb49e7dac4578d99a97b50c2
androidmd50=72ebfa527add152c6872219044b151c3
iphonemd51=7590a6e186522063b994eaf8f45673bf
[img17]
name = icon_030.gif
iphonemd50=8cf2ec784ecde102f1cd64d9af50c9c7
androidmd50=6a9284bc5ce0bf059375e970a49fa2c5
iphonemd51=1280edfca8cb1dcf78e44789358e35d6
[img18]
name = icon_033.gif
iphonemd50=656845ceba65ab252b7c8c7ab77aa2df
androidmd50=2c4597ce27b24af08652be6bea644c32
[img19]
name = icon_035.gif
iphonemd50=8a27babc0546d1cd6b7c7442e06c3349
androidmd50=6ae79b62bab61132981f1e85ad7070c4
iphonemd51=c6345f716d706b8b9df53b0b6fff82cd
[img20]
name = icon_040.gif
iphonemd50=f0cf2ed72031b79c0e172361a8f34662
androidmd50=aab84584b5a3f262286cb38bb107b53e
iphonemd51=ca17f472025f0943917b443faeaee999
)conf";

bool conf_starts_with(const std::string& line, const char* prefix) {
  const auto size = std::char_traits<char>::length(prefix);
  return line.size() >= size && line.compare(0, size, prefix) == 0;
}

std::vector<std::pair<std::string, std::string>> load_emoji_rows() {
  std::vector<std::pair<std::string, std::string>> rows;
  std::istringstream input(kEmojiConf);
  std::string line;
  auto next = [&]() {
    if (!std::getline(input, line)) return false;
    if (!line.empty() && line.back() == '\r') line.pop_back();
    return true;
  };
  while (next()) {
    if (line.find("icon_") == std::string::npos) continue;
    std::vector<std::string> iphones;
    std::string android;
    while (next()) {
      if (line.find("img") != std::string::npos) break;
      const auto eq = line.find('=');
      if (eq == std::string::npos) {
        if (line.empty()) break;
        continue;
      }
      if (eq + 1 >= line.size()) break;
      const auto value = line.substr(eq + 1);
      if (conf_starts_with(line, "iphone")) iphones.push_back(value);
      else if (conf_starts_with(line, "android")) android = value;
    }
    if (!android.empty()) {
      for (auto& iphone : iphones) rows.emplace_back(std::move(iphone), android);
    }
  }
  return rows;
}

std::optional<std::string> emoji_android_md5(std::string_view iphone_md5) {
  if (iphone_md5.empty()) return std::nullopt;
  static const auto rows = load_emoji_rows();
  for (const auto& row : rows) {
    if (row.first == iphone_md5) return row.second;
  }
  return std::nullopt;
}

// --- lvbuffer & extcommoninfo serialization ---

void append_u16(std::vector<std::uint8_t>& out, std::uint16_t value) {
  out.push_back(static_cast<std::uint8_t>(value >> 8));
  out.push_back(static_cast<std::uint8_t>(value));
}

void append_u32(std::vector<std::uint8_t>& out, std::uint32_t value) {
  out.push_back(static_cast<std::uint8_t>(value >> 24));
  out.push_back(static_cast<std::uint8_t>(value >> 16));
  out.push_back(static_cast<std::uint8_t>(value >> 8));
  out.push_back(static_cast<std::uint8_t>(value));
}

void append_text(std::vector<std::uint8_t>& out, std::string_view text) {
  require(text.size() <= 65535, "lvbuffer string too long");
  append_u16(out, static_cast<std::uint16_t>(text.size()));
  out.insert(out.end(), text.begin(), text.end());
}

std::vector<std::uint8_t> make_lvbuffer(std::string_view slot_g, int width, int height) {
  require(width >= 0 && height >= 0, "negative thumbnail size");
  std::vector<std::uint8_t> body;
  body.reserve(74 + slot_g.size());
  append_text(body, "");
  append_u32(body, 0);
  append_text(body, slot_g);
  append_u32(body, static_cast<std::uint32_t>(width));
  append_u32(body, static_cast<std::uint32_t>(height));
  for (int index = 0; index < 4; ++index) append_u32(body, 0);
  append_text(body, "");
  append_text(body, "");
  append_text(body, "");
  append_u32(body, 0);
  append_text(body, "");
  append_u16(body, 0);
  append_text(body, "");
  append_text(body, "");
  for (int index = 0; index < 5; ++index) append_u32(body, 0);
  append_text(body, "");
  require(body.size() + 2 <= 1048576, "lvbuffer exceeds 1MB");
  body.insert(body.begin(), static_cast<std::uint8_t>(0x7B));
  body.push_back(static_cast<std::uint8_t>(0x7D));
  return body;
}

std::string pull_text(const pugi::xml_node& node) {
  std::string run;
  std::string last;
  bool in_run = false;
  bool any = false;
  for (auto child = node.first_child(); child; child = child.next_sibling()) {
    const auto type = child.type();
    if (type == pugi::node_pcdata || type == pugi::node_cdata) {
      if (!in_run) run.clear();
      run += child.value();
      in_run = true;
    } else if (type == pugi::node_element) {
      if (in_run) {
        last = std::move(run);
        run.clear();
        any = true;
        in_run = false;
      }
    }
  }
  if (in_run) return run;
  return any ? last : std::string{};
}

void xml_open(std::string& out, const char* name) {
  out.push_back('<');
  out += name;
  out.push_back('>');
}

void xml_close(std::string& out, const char* name) {
  out += "</";
  out += name;
  out.push_back('>');
}

void write_string_field(std::string& out, const pugi::xml_node& parent, const char* name, bool cdata, bool keep) {
  const auto child = parent.child(name);
  if (!child) return;
  const auto text = pull_text(child);
  if (!keep && trimmed_null(text)) return;
  xml_open(out, name);
  out += cdata ? cdata_text(text) : xml_escape(text);
  xml_close(out, name);
}

void write_number_field(std::string& out, const pugi::xml_node& parent, const char* name, bool narrow, bool keep) {
  const auto child = parent.child(name);
  const auto parsed = child ? parse_java_number(pull_text(child), narrow) : std::nullopt;
  const auto value = parsed.value_or(0);
  if (!keep && value == 0) return;
  xml_open(out, name);
  out += std::to_string(value);
  xml_close(out, name);
}

std::string write_partial(const pugi::xml_node& node) {
  std::string body;
  write_string_field(body, node, "start", true, true);
  write_string_field(body, node, "end", true, true);
  write_number_field(body, node, "startindex", true, true);
  write_number_field(body, node, "endindex", true, true);
  write_string_field(body, node, "quotemd5", false, true);
  return body;
}

std::string write_refermsg(const pugi::xml_node& node) {
  std::string body;
  write_number_field(body, node, "svrid", false, false);
  write_string_field(body, node, "signature", false, false);
  write_string_field(body, node, "strid", false, false);
  write_number_field(body, node, "createtime", false, false);
  if (const auto child = node.child("partialtext")) {
    const auto inner = write_partial(child);
    if (!inner.empty()) {
      body += "<partialtext>";
      body += inner;
      body += "</partialtext>";
    }
  }
  return body;
}

std::string write_group(const pugi::xml_node& node) {
  std::string body;
  write_string_field(body, node, "id", false, false);
  write_number_field(body, node, "count", true, false);
  write_number_field(body, node, "type", true, false);
  return body;
}

std::string write_button(const pugi::xml_node& node) {
  std::string body;
  write_string_field(body, node, "type", false, false);
  write_string_field(body, node, "label", false, false);
  write_string_field(body, node, "callback_buf", false, false);
  write_string_field(body, node, "style", false, false);
  write_string_field(body, node, "url", false, false);
  return body;
}

std::string write_item(const pugi::xml_node& node) {
  std::string body;
  write_string_field(body, node, "lang", false, false);
  write_string_field(body, node, "value", false, false);
  return body;
}

std::string write_tail(const pugi::xml_node& node) {
  std::string body;
  write_number_field(body, node, "biztype", true, false);
  if (const auto wording = node.child("wording")) {
    std::string items;
    int count = 0;
    for (auto item = wording.child("item"); item; item = item.next_sibling("item")) {
      items += "<item>";
      items += write_item(item);
      items += "</item>";
      ++count;
    }
    if (count != 0) {
      body += "<wording>";
      body += items;
      body += "</wording>";
    }
  }
  return body;
}

std::string write_buttons(const pugi::xml_node& node) {
  if (!node) return {};
  std::string items;
  int count = 0;
  for (auto button = node.child("button"); button; button = button.next_sibling("button")) {
    items += "<button>";
    items += write_button(button);
    items += "</button>";
    ++count;
  }
  if (count == 0) return {};
  return "<interact_options>" + items + "</interact_options>";
}

std::string write_extcommoninfo(const pugi::xml_node& node) {
  std::string body;
  if (const auto child = node.child("refermsg")) {
    const auto inner = write_refermsg(child);
    if (!inner.empty()) {
      body += "<refermsg>";
      body += inner;
      body += "</refermsg>";
    }
  }
  write_number_field(body, node, "media_expire_at", false, false);
  if (const auto child = node.child("groupinfo")) {
    const auto inner = write_group(child);
    if (!inner.empty()) {
      body += "<groupinfo>";
      body += inner;
      body += "</groupinfo>";
    }
  }
  body += write_buttons(node.child("interact_options"));
  if (const auto child = node.child("commontail")) {
    const auto inner = write_tail(child);
    if (!inner.empty()) {
      body += "<commontail>";
      body += inner;
      body += "</commontail>";
    }
  }
  return "<extcommoninfo>" + body + "</extcommoninfo>";
}

std::string colon_swap(std::string text) {
  std::string out;
  out.reserve(text.size());
  for (const char unit : text) {
    if (unit == ':') out += "*#*";
    else out.push_back(unit);
  }
  return out;
}

std::string emoji_refer_xml(std::string_view content) {
  const auto start = content.find('<');
  if (start == std::string_view::npos) return {};
  pugi::xml_document document;
  const auto flags = pugi::parse_default | pugi::parse_ws_pcdata;
  const auto body = content.substr(start);
  if (!document.load_buffer(body.data(), body.size(), flags)) return {};
  const auto ext = document.child("msg").child("extcommoninfo");
  if (!ext || !ext.child("refermsg")) return {};
  return colon_swap(write_extcommoninfo(ext));
}

std::int64_t wall_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
      .count();
}

std::int64_t wall_sec() {
  return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
}

std::string voice_body(const std::string& text) {
  const auto colon = group_sender_colon(text);
  if (colon < 0) return text;
  const auto from = static_cast<std::size_t>(colon) + 2;
  if (from >= text.size()) return text;
  return text.substr(from);
}

const MediaBlob* media_of(const BackupMessage& message, int media_type) {
  for (const auto& blob : message.media) {
    if (blob.media_type == media_type) return &blob;
  }
  return nullptr;
}

bool has_bytes(const BackupMessage& message, int media_type) {
  const auto* blob = media_of(message, media_type);
  return blob != nullptr && media_present(*blob);
}

int narrow_len(std::uint64_t size) {
  if (size > static_cast<std::uint64_t>((std::numeric_limits<int>::max)())) return (std::numeric_limits<int>::max)();
  return static_cast<int>(size);
}

struct ByteView {
  const std::uint8_t* data = nullptr;
  std::size_t size = 0;
  std::vector<std::uint8_t> owned;
};

ByteView media_view(const MediaBlob& blob, std::uint64_t max_bytes) {
  ByteView view;
  if (!blob.bytes.empty()) {
    view.data = blob.bytes.data();
    view.size = blob.bytes.size();
    return view;
  }
  if (blob.temp_file_path.empty() || blob.byte_size == 0 || blob.byte_size > max_bytes) return view;
  view.owned = read_file(utf8_path(blob.temp_file_path));
  view.data = view.owned.empty() ? nullptr : view.owned.data();
  view.size = view.owned.size();
  return view;
}

OutFile media_out(std::string relative, const MediaBlob& blob, bool replace = false) {
  OutFile file;
  file.relative = std::move(relative);
  file.replace = replace;
  if (!blob.temp_file_path.empty()) file.source_file_path = blob.temp_file_path;
  else file.bytes = blob.bytes;
  return file;
}

std::string media_id_of(const BackupMessage& message, int media_type) {
  const auto* blob = media_of(message, media_type);
  return blob == nullptr ? std::string() : blob->media_id;
}

struct PhoneTables {
  const char* table = "message";
  bool has_seq_and_flag = true;
  bool bottle = false;
  const char* image_table = "ImgInfo2";
  const char* video_table = "videoinfo2";
};

PhoneTables phone_tables(const std::string& talker) {
  PhoneTables tables;
  if (boost::algorithm::ends_with(talker, "@t.qq.com")) {
    tables.table = "tmessage";
    tables.has_seq_and_flag = false;
  } else if (boost::algorithm::ends_with(talker, "@qqim")) {
    tables.table = "qmessage";
    tables.has_seq_and_flag = false;
  } else if (boost::algorithm::contains(talker, "@bottle:") || boost::algorithm::ends_with(talker, "@bottle")) {
    tables.table = "bottlemessage";
    tables.has_seq_and_flag = false;
    tables.bottle = true;
  } else if (boost::algorithm::ends_with(talker, "@app")) {
    tables.table = "appbrandmessage";
    tables.has_seq_and_flag = false;
  } else if (boost::algorithm::iequals(talker, "appbrand_notify_message")) {
    tables.table = "appbrandnotifymessage";
    tables.has_seq_and_flag = false;
  } else if (boost::algorithm::ends_with(talker, "@gamelifesess")) {
    tables.table = "gamelifemessage";
    tables.image_table = "gamelife_img_info_table";
    tables.video_table = "gamelifevideoinfo";
  } else if (boost::algorithm::ends_with(talker, "@bizfansmsg")) {
    tables.table = "bizfansmessage";
    tables.image_table = "bizfans_img_info_table";
    tables.video_table = "bizfansvideoinfo";
  } else if (boost::algorithm::ends_with(talker, "@status")) {
    tables.table = "textstatusmessage";
    tables.video_table = "textstatusvideoinfo";
  } else if (boost::algorithm::ends_with(talker, "@findermsg")) {
    tables.table = "findermessage006";
    tables.image_table = "finder_img_info_table";
    tables.video_table = "findervideoinfo";
  } else if (boost::algorithm::ends_with(talker, "@picfansmsg")) {
    tables.table = "picfansmsg";
    tables.image_table = "biz_photo_fans_img_info_table";
    tables.video_table = "bizphotofansvideoinfo";
  }
  if (boost::algorithm::ends_with(talker, "@zhugemsg")) {
    tables.image_table = "w1w_img_info_table";
    tables.video_table = "zhugemsgvideoinfo";
  }
  return tables;
}

std::tm local_parts(std::int64_t millis) {
  const auto seconds = static_cast<std::time_t>(millis / 1000);
  std::tm parts{};
  require(localtime_s(&parts, &seconds) == 0, "failed to read local time");
  return parts;
}

std::string legacy_voice_name(const std::string& user, std::int64_t now_ms) {
  const auto parts = local_parts(now_ms);
  auto body = fmt::format("{:02}{:02}{:02}{:02}{:02}{:02}", parts.tm_sec, parts.tm_hour, parts.tm_min, parts.tm_mon + 1,
                          parts.tm_mday, parts.tm_year % 100);
  body += user.size() <= 1 ? "fffffff" : md5_hex(user).substr(0, 7);
  const auto fraction = fmt::format("{:04x}", static_cast<unsigned>(now_ms % 65535));
  return std::string("amr_") + body + fraction + std::to_string(static_cast<int>(now_ms % 7) + 100);
}

std::string video_short_name(const std::string& seed, std::int64_t now_ms, std::uint64_t counter) {
  const auto parts = local_parts(now_ms);
  const auto date = fmt::format("{:02}{:02}{:02}{:02}{:02}{:02}", parts.tm_year % 100, parts.tm_mon + 1, parts.tm_mday,
                                parts.tm_hour, parts.tm_min, parts.tm_sec);
  const auto millis = std::to_string(now_ms);
  const auto last3 = millis.size() >= 3 ? millis.substr(millis.size() - 3) : millis;
  std::string name = date + last3 + std::to_string(counter);
  const auto at = seed.rfind('@');
  if (at != std::string::npos) name += seed.substr(at + 1);
  return name;
}

std::int64_t next_name_ms(NameClock& clock) {
  auto now = wall_ms();
  if (now <= clock.name_millis) {
    require(clock.name_millis < (std::numeric_limits<std::int64_t>::max)(), "attachment timestamp overflow");
    now = clock.name_millis + 1;
  }
  clock.name_millis = now;
  return now;
}

std::string image_leaf(NameClock& clock) { return md5_hex(std::to_string(next_name_ms(clock))); }

fs::path image_file(const std::string& filename) {
  require(filename.size() > 4, "image filename too short");
  return fs::path("image2") / filename.substr(0, 2) / filename.substr(2, 2) / filename;
}

fs::path thumb_file(const std::string& digest) {
  require(digest.size() == 32, "invalid thumbnail digest length");
  return fs::path("image2") / digest.substr(0, 2) / digest.substr(2, 2) / ("th_" + digest);
}

std::size_t voice_prefix(const std::uint8_t* data, std::size_t size) {
  static constexpr std::uint8_t kWrapped[] = {35, 33, 65, 77, 82, 10, 2, 35, 33};
  static constexpr std::uint8_t kPlain[] = {35, 33, 65, 77, 82, 10, 35, 33};
  if (size >= sizeof(kWrapped) && std::memcmp(data, kWrapped, sizeof(kWrapped)) == 0) return 6;
  if (size >= sizeof(kPlain) && std::memcmp(data, kPlain, sizeof(kPlain)) == 0) return 6;
  return 0;
}

void normalize_voice(std::vector<std::uint8_t>& bytes) {
  const auto drop = voice_prefix(bytes.data(), bytes.size());
  if (drop > 0) bytes.erase(bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(drop));
}

std::string attachment_path(const std::string& title, const std::string& extension, NameClock& clock,
                            const std::function<bool(const std::string&)>& exists) {
  const fs::path root("attachment");
  auto named = [&](std::string leaf) {
    if (!extension.empty() && !boost::algorithm::ends_with(leaf, extension)) leaf += "." + extension;
    return leaf;
  };
  auto fallback = [&]() {
    const auto leaf = "da_" + std::to_string(next_name_ms(clock));
    if (!extension.empty()) {
      const auto with_ext = sanitize_filename(leaf + "." + extension);
      const fs::path chosen = root / utf8_path(with_ext);
      if (!with_ext.empty() && chosen.parent_path() == root) return slash_path(chosen);
    }
    return slash_path(root / leaf);
  };
  if (title.empty()) return fallback();
  const auto leaf = sanitize_filename(named(title));
  if (leaf.empty()) return fallback();
  fs::path chosen = root / utf8_path(leaf);
  if (exists(slash_path(chosen))) {
    auto found = false;
    for (int index = 1; index < 20; ++index) {
      fs::path candidate = root / utf8_path(std::to_string(index) + "_" + leaf);
      if (!exists(slash_path(candidate))) {
        chosen = candidate;
        found = true;
        break;
      }
    }
    if (!found) return fallback();
  }
  if (chosen.parent_path() != root) return fallback();
  return slash_path(chosen);
}

ImageRow image_row(const std::string& leaf, int length, bool hd, std::uint64_t svr, const std::string& thumb,
                   const std::string& talker, const std::string& content, std::int64_t now_sec) {
  ImageRow row;
  row.big_path = leaf;
  row.thumb_path = thumb;
  row.create_sec = now_sec;
  row.compress_type = hd ? 1 : 0;
  row.talker = talker;
  if (!hd && svr != 0) row.msg_svr_id = static_cast<std::int64_t>(svr);
  if (!leaf.empty()) {
    row.offset = length;
    row.total_len = length;
  }
  if (!content.empty()) row.reserved3 = content;
  return row;
}

const MediaBlob* bubble_blob(const BackupMessage& message) {
  if (const auto* thumb = media_of(message, 1); thumb != nullptr && media_present(*thumb)) return thumb;
  if (const auto* mid = media_of(message, 2); mid != nullptr && media_present(*mid)) return mid;
  if (const auto* origin = media_of(message, 3); origin != nullptr && media_present(*origin)) return origin;
  return nullptr;
}

std::optional<PhoneRow> place_image(PhoneRow out, const BackupMessage& message, NameClock& clock) {
  pugi::xml_document document;
  auto hd = has_bytes(message, 3);
  if (load_xml(message.content, document)) {
    const auto length = document.child("msg").child("img").attribute("hdlength").as_llong(0);
    if (length > 0) hd = true;
  }
  auto origin_id = media_id_of(message, 3);
  auto mid_id = media_id_of(message, 2);
  if (mid_id.empty()) mid_id = origin_id;
  std::string origin_leaf;
  std::string mid_leaf;
  if (hd) {
    const auto shared = origin_id == mid_id;
    const auto first = image_leaf(clock);
    origin_leaf = first + ".jpg";
    mid_leaf = (shared ? first : image_leaf(clock)) + ".jpg";
  } else {
    mid_leaf = image_leaf(clock) + ".jpg";
  }
  if (hd) {
    if (const auto* origin = media_of(message, 3); origin != nullptr && media_present(*origin)) {
      out.files.push_back(media_out(slash_path(image_file(origin_leaf)), *origin));
    }
  }
  int mid_length = 0;
  if (const auto* mid = media_of(message, 2); mid != nullptr && media_present(*mid)) {
    mid_length = narrow_len(media_nbytes(*mid));
    out.files.push_back(media_out(slash_path(image_file(mid_leaf)), *mid));
  } else if (const auto* origin = media_of(message, 3); origin != nullptr) {
    mid_length = narrow_len(media_nbytes(*origin));
  }
  const auto digest = md5_hex("SERVERID://" + std::to_string(message.svr_id));
  const auto thumb_column = "THUMBNAIL_DIRPATH://th_" + digest;
  auto width = 0;
  auto height = 0;
  out.img_path = "";
  if (const auto* source = bubble_blob(message)) {
    const auto view = media_view(*source, kViewMax);
    if (view.data != nullptr && view.size > 0) {
      if (const auto scaled = chat_thumbnail(view.data, view.size)) {
        out.img_path = thumb_column;
        width = scaled->width;
        height = scaled->height;
        out.files.push_back({slash_path(thumb_file(digest)), scaled->jpeg});
      }
    }
  }
  out.lvbuffer = make_lvbuffer("", width, height);
  const auto now = wall_sec();
  int origin_length = 0;
  if (const auto* origin = media_of(message, 3)) origin_length = narrow_len(media_nbytes(*origin));
  if (hd) {
    out.images.push_back(
        image_row(origin_leaf, origin_length, true, message.svr_id, thumb_column, out.talker, message.content, now));
  }
  auto mid_row = image_row(mid_leaf, mid_length, false, message.svr_id, thumb_column, out.talker, message.content, now);
  if (hd) mid_row.reserved1_from_previous = true;
  out.images.push_back(std::move(mid_row));
  out.missing_media = !has_bytes(message, 2) && !has_bytes(message, 3);
  out.kind = PhoneRowKind::Image;
  out.type = 3;
  return out;
}

void place_voice(PhoneRow& out, const BackupMessage& message, NameClock& clock) {
  auto xml = message.content;
  if (is_group_name(message.from)) xml = voice_body(xml);
  pugi::xml_document document;
  if (load_xml(xml, document) && document.child("msg")) {
    const auto node = document.child("msg").child("voicemsg");
    const auto from = node.attribute("fromusername");
    const std::string who = from ? std::string(from.value()) : "null";
    const auto length = node.attribute("voicelength").as_int(0);
    const auto played = node.attribute("isPlayed").as_int(1) == 1;
    out.content = who + ":" + std::to_string(length) + ":" + (played ? "1" : "0") + "\n";
  }
  const auto short_name = legacy_voice_name(message.from, next_name_ms(clock));
  out.img_path = short_name;
  out.type = 34;
  out.kind = PhoneRowKind::Voice;
  if (const auto* voice = media_of(message, 9); voice != nullptr && media_present(*voice)) {
    const auto digest = md5_hex(short_name);
    require(digest.size() == 32 && short_name.size() > 4, "voice filename too short");
    const auto relative =
        slash_path(fs::path("voice2") / digest.substr(0, 2) / digest.substr(2, 2) / ("msg_" + short_name + ".amr"));
    if (voice->temp_file_path.empty() || voice->byte_size <= kViewMax) {
      auto bytes = voice->temp_file_path.empty() ? voice->bytes : read_file(utf8_path(voice->temp_file_path));
      normalize_voice(bytes);
      if (!bytes.empty()) out.files.push_back({relative, std::move(bytes)});
    } else {
      boost::nowide::ifstream input(host_open_path(utf8_path(voice->temp_file_path)), std::ios::binary);
      require(static_cast<bool>(input), "failed to read attachment");
      std::uint8_t head[16] = {};
      input.read(reinterpret_cast<char*>(head), static_cast<std::streamsize>(sizeof(head)));
      const auto got = static_cast<std::size_t>(input.gcount() > 0 ? input.gcount() : 0);
      const auto drop = voice_prefix(head, got);
      if (voice->byte_size > drop) {
        auto file = media_out(relative, *voice);
        file.skip_bytes = drop;
        out.files.push_back(std::move(file));
      }
    }
  } else {
    out.missing_media = true;
  }
}

VideoRow blank_video(const std::string& filename, std::int64_t create_ms, std::int64_t modify_sec) {
  VideoRow row;
  row.filename = filename;
  row.create_ms = create_ms;
  row.modify_sec = modify_sec;
  return row;
}

void place_video(PhoneRow& out, const BackupMessage& message, std::int64_t create_ms, NameClock& clock) {
  const auto sight = message.type == 62;
  out.type = sight ? 62 : 43;
  auto total = 0;
  auto play = 0;
  auto reserved1 = 0;
  std::string human;
  std::string reserved4;
  pugi::xml_document document;
  if (load_xml(message.content, document) && document.child("msg")) {
    const auto node = document.child("msg").child("videomsg");
    total = node.attribute("length").as_int(0);
    play = node.attribute("playlength").as_int(0);
    if (const auto from = node.attribute("fromusername")) human = from.value();
    reserved1 = node.attribute("type").as_int(0) == 44 ? 1 : 0;
    reserved4 = message.content;
  }
  out.content = human + ":0:0\n";
  const auto now = wall_ms();
  const auto now_sec = wall_sec();
  const auto seed = out.is_send != 0 ? message.to : message.from;
  const auto short_name = video_short_name(seed, now, clock.video_counter++);
  out.img_path = short_name;
  const auto thumb_type = sight ? 13 : 11;
  const auto body_type = sight ? 12 : 10;
  if (const auto* thumb = media_of(message, thumb_type); thumb != nullptr && media_present(*thumb)) {
    out.files.push_back(media_out(slash_path(fs::path("video") / (short_name + ".jpg")), *thumb));
  }
  const auto body_ready = has_bytes(message, 10) || has_bytes(message, 12);
  if (const auto* body = media_of(message, body_type); body != nullptr && media_present(*body)) {
    out.files.push_back(media_out(slash_path(fs::path("video") / (short_name + ".mp4")), *body));
  } else {
    out.missing_media = true;
  }
  auto main = blank_video(short_name, create_ms, now_sec);
  main.msg_svr_id = static_cast<std::int64_t>(message.svr_id);
  main.total_len = total;
  main.video_length = play;
  main.status = body_ready ? 199 : 111;
  main.use_message_id = true;
  main.user = seed;
  main.human = human;
  main.reserved1 = reserved1;
  main.reserved4 = reserved4;
  main.msg_talker = out.talker;
  if (!sight && media_of(message, 17) != nullptr) {
    const auto origin_name = short_name + "origin";
    main.origin_file_name = origin_name;
    if (const auto* origin = media_of(message, 17); origin != nullptr && media_present(*origin)) {
      out.files.push_back(media_out(slash_path(fs::path("video") / (origin_name + ".mp4")), *origin));
    }
    auto extra = blank_video(origin_name, create_ms, now_sec);
    extra.total_len = total;
    extra.video_length = play;
    extra.status = has_bytes(message, 17) ? 199 : 111;
    out.videos.push_back(std::move(extra));
  }
  out.videos.insert(out.videos.begin(), std::move(main));
  out.kind = PhoneRowKind::Video;
}

bool emoji_builtin(const std::string& md5) {
  return md5 == "9bd1281af3a31710a45b84d736363691" || md5 == "08f223fa83f1ca34e143d1e580252c7c";
}

std::string emoji_keep(const pugi::xml_attribute& attr) {
  if (!attr) return "";
  const std::string value = attr.value();
  if (value.empty()) return "";
  return value;
}

std::optional<int> emoji_number(const pugi::xml_attribute& attr) {
  if (!attr) return 0;
  return java_integer(attr.value());
}

std::optional<std::string> emoji_text(const pugi::xml_attribute& attr) {
  if (!attr) return std::nullopt;
  return std::string(attr.value());
}

std::optional<PhoneRow> place_emoji(PhoneRow out, const BackupMessage& message,
                                    const std::function<bool(const std::string&)>& exists) {
  pugi::xml_document document;
  if (!load_xml(message.content, document)) return std::nullopt;
  const auto node = document.child("msg").child("emoji");
  if (!node) return std::nullopt;
  std::string field_md5;
  const bool android_present = static_cast<bool>(node.attribute("androidmd5"));
  if (android_present) field_md5 = node.attribute("androidmd5").value();
  else if (const auto md5 = node.attribute("md5")) field_md5 = md5.value();
  if (!field_md5.empty()) boost::algorithm::to_lower(field_md5);
  auto digest = field_md5;
  if (!android_present) {
    if (const auto mapped = emoji_android_md5(digest)) digest = *mapped;
  }
  const auto type_attribute = node.attribute("type");
  const auto emoji_type = type_attribute ? java_integer(type_attribute.value()) : std::nullopt;
  if (digest.empty() || field_md5.empty() || !emoji_type) return std::nullopt;
  std::string product;
  if (const auto product_id = node.attribute("productid")) product = product_id.value();
  if (product == "." || product == ".." || boost::algorithm::contains(product, "/") ||
      boost::algorithm::contains(product, "\\") || boost::algorithm::contains(product, "..")) {
    throw std::runtime_error("emoji productid cannot be used as path");
  }
  const auto from = node.attribute("fromusername");
  const std::string who = from ? std::string(from.value()) : "null";
  const char* const present = (*emoji_type == 2 || *emoji_type == 10) ? "0" : "1";
  out.content = who + ":0:" + present + ":" + digest + ":" + emoji_refer_xml(message.content) + ":0\n";
  out.img_path = digest;
  out.type = 47;
  out.kind = PhoneRowKind::Emoji;

  int emoji_size = 0;
  if (const auto android_len = node.attribute("androidlen")) {
    const auto parsed = java_integer(android_len.value());
    if (!parsed) return std::nullopt;
    emoji_size = *parsed;
  } else if (const auto len = node.attribute("len")) {
    const auto parsed = java_integer(len.value());
    if (!parsed) return std::nullopt;
    emoji_size = *parsed;
  }
  const auto width = emoji_number(node.attribute("width"));
  const auto height = emoji_number(node.attribute("height"));
  const auto game = document.child("msg").child("gameext");
  const auto game_type = game.attribute("type") ? java_integer(game.attribute("type").value()) : std::optional<int>(0);
  const auto game_content =
      game.attribute("content") ? java_integer(game.attribute("content").value()) : std::optional<int>(0);
  if (!width || !height || !game_type || !game_content) return std::nullopt;
  int store_unique = 0;
  if (const auto store = document.child("msg").child("storeunique")) {
    const auto parsed = java_integer(store.text().get());
    if (!parsed) return std::nullopt;
    store_unique = *parsed;
  }
  if (java_utf16_length(field_md5) == 32) {
    EmojiRow row;
    row.md5 = field_md5;
    row.svrid = emoji_keep(node.attribute("idbuffer"));
    row.type = *emoji_type;
    row.size = emoji_size;
    row.group_id = product;
    row.designer_id = emoji_keep(node.attribute("designerid"));
    row.thumb_url = emoji_keep(node.attribute("thumburl"));
    row.activity_id = emoji_keep(node.attribute("activityid"));
    row.tpurl = emoji_keep(node.attribute("tpurl"));
    row.tpauthkey = emoji_keep(node.attribute("tpauthkey"));
    row.attached_text = emoji_keep(node.attribute("attachedtext"));
    row.lens_id = emoji_keep(node.attribute("lensid"));
    row.attach_text_color = emoji_keep(node.attribute("attachedtextcolor"));
    row.link_id = emoji_keep(node.attribute("linkid"));
    row.width = *width;
    row.height = *height;
    row.store_unique = store_unique;
    const auto cdn = emoji_text(node.attribute("cdnurl"));
    const auto encrypt = emoji_text(node.attribute("encrypturl"));
    const auto extern_url = emoji_text(node.attribute("externurl"));
    const auto filled = [](const std::optional<std::string>& value) { return value && !value->empty(); };
    if (row.tpurl.empty()) {
      row.cdn_url = cdn;
      row.encrypt_url = encrypt;
      row.extern_url = extern_url;
      row.extern_md5 = emoji_text(node.attribute("externmd5"));
      row.aeskey = emoji_text(node.attribute("aeskey"));
    } else if (!filled(cdn) && !filled(encrypt) && !filled(extern_url)) {
      row.aeskey = emoji_text(node.attribute("aeskey"));
    }
    out.emoji = std::move(row);
  }

  const fs::path field_root =
      (product.empty() || product == "capture") ? fs::path("emoji") : fs::path("emoji") / product;
  const auto field_body = slash_path(field_root / field_md5);
  const auto flat_body = slash_path(fs::path("emoji") / field_md5);
  if (emoji_builtin(field_md5) || exists(field_body)) {
    out.missing_media = false;
    return out;
  }
  if (field_body != flat_body && exists(flat_body)) {
    out.files.push_back({field_body, {}, flat_body, false});
    out.missing_media = false;
    return out;
  }

  const fs::path root = product.empty() ? fs::path("emoji") : fs::path("emoji") / product;
  const auto thumb_name = product.empty() ? digest + "_thumb" : digest + "_cover";
  auto wrote = false;
  if (const auto* thumb = media_of(message, 4); thumb != nullptr && media_present(*thumb)) {
    out.files.push_back(media_out(slash_path(root / thumb_name), *thumb, true));
    wrote = true;
  }
  if (const auto* body = media_of(message, 5); body != nullptr && media_present(*body)) {
    out.files.push_back(media_out(slash_path(root / digest), *body, true));
    wrote = true;
  }
  out.missing_media = !wrote;
  return out;
}

std::string file_leaf(std::string name) {
  name = sanitize_filename(path_basename(std::move(name)));
  require(!name.empty() && name != "." && name != "..", "record file name cannot be used as path");
  return name;
}

bool notice_safe(const std::string& name) {
  return !name.empty() && name != "." && name != ".." && name.find("..") == std::string::npos &&
         name.find('/') == std::string::npos && name.find('\\') == std::string::npos &&
         name.find(':') == std::string::npos;
}

std::string notice_file(const std::string& key, const std::string& filename) {
  if (!notice_safe(key) || !notice_safe(filename)) return {};
  const auto safe_name = sanitize_filename(filename);
  if (!notice_safe(safe_name)) return {};
  const auto bucket = std::to_string(java_hash(key, "dataId") & 255u);
  return slash_path(fs::path("chatroom_notice") / bucket / utf8_path(safe_name));
}

bool notice_id_kept(const std::string& data_id) { return java_utf16_length(data_id) >= 32 && notice_safe(data_id); }

std::string pinned_notice_id(const std::string& data_id, int datatype, const std::string& title,
                             const std::string& format, const std::string& thumb_url, const std::string& data_url,
                             std::size_t ordinal) {
  if (notice_id_kept(data_id)) return data_id;
  std::string material = data_id;
  material.push_back('\n');
  material += std::to_string(datatype);
  material.push_back('\n');
  material += title;
  material.push_back('\n');
  material += format;
  material.push_back('\n');
  material += thumb_url;
  material.push_back('\n');
  material += data_url;
  material.push_back('\n');
  material += std::to_string(ordinal);
  return md5_hex(material);
}

std::string notice_body(int datatype, const std::string& data_id, const std::string& title, const std::string& format) {
  if (!notice_id_kept(data_id)) return {};
  if ((datatype == 8 || datatype == 10130) && !title.empty() && notice_safe(title)) {
    return notice_file(data_id, title);
  }
  auto name = data_id;
  const auto ext = java_trim(format);
  if (!ext.empty()) {
    if (!notice_safe(ext)) return {};
    name += "." + ext;
  }
  return notice_file(data_id, name);
}

std::string notice_thumb(const std::string& data_id) {
  if (!notice_id_kept(data_id)) return {};
  const auto name = data_id + "_t";
  return notice_file(name, name);
}

const MediaBlob* notice_blob(const BackupMessage& message, const std::string& suffix) {
  const MediaBlob* listed = nullptr;
  for (const auto& blob : message.media) {
    if (blob.media_type != 7 || !media_present(blob)) continue;
    if (blob.media_id.empty()) return &blob;
    if (listed == nullptr && boost::algorithm::ends_with(blob.media_id, suffix)) listed = &blob;
  }
  return listed;
}

void place_announcement(PhoneRow& out, const BackupMessage& message, const std::string& announcement) {
  if (java_blank(announcement)) return;
  pugi::xml_document document;
  if (!load_notice_document(announcement, document)) return;
  const auto datalist = first_named(document, "datalist");
  if (!datalist) return;
  struct Item {
    int datatype = 0;
    std::string data_id;
    std::string pinned;
    std::string title;
    std::string format;
    std::string thumb_url;
    std::string data_url;
    std::int64_t full_size = 0;
    std::int64_t thumb_size = 0;
  };
  std::vector<Item> items;
  auto changed = false;
  for (auto child = datalist.first_child(); child; child = child.next_sibling()) {
    if (child.type() != pugi::node_element || std::strcmp(child.name(), "dataitem") != 0) continue;
    Item item;
    item.datatype = child.attribute("datatype").as_int(0);
    item.data_id = child.attribute("dataid").as_string();
    item.title = element_text(child.child("datatitle"));
    item.format = element_text(child.child("datafmt"));
    item.thumb_url = element_text(child.child("cdn_thumburl"));
    item.data_url = element_text(child.child("cdn_dataurl"));
    item.full_size = child.child("fullsize").text().as_llong(0);
    item.thumb_size = child.child("thumbfullsize").text().as_llong(0);
    item.pinned = pinned_notice_id(item.data_id, item.datatype, item.title, item.format, item.thumb_url, item.data_url,
                                   items.size());
    if (item.pinned != item.data_id) {
      auto attr = child.attribute("dataid");
      if (!attr) attr = child.append_attribute("dataid");
      attr.set_value(item.pinned.c_str());
      changed = true;
    }
    items.push_back(std::move(item));
  }
  const auto wrote = !changed || write_announcement(out.content, saved_xml(document));
  std::vector<std::string> paths;
  for (auto& item : items) {
    if (wrote) item.data_id = item.pinned;
    if (!item.thumb_url.empty()) paths.push_back(notice_thumb(item.data_id));
    if (!item.data_url.empty()) paths.push_back(notice_body(item.datatype, item.data_id, item.title, item.format));
    if (item.datatype == 2 || item.datatype == 4 || item.datatype == 8 || item.datatype == 10130) {
      NoticeRow row;
      row.data_id = item.data_id;
      row.data_path = notice_body(item.datatype, item.data_id, item.title, item.format);
      row.thumb_path = notice_thumb(item.data_id);
      row.size = item.full_size + item.thumb_size;
      out.notice_rows.push_back(std::move(row));
    }
  }
  for (std::size_t index = 0; index < paths.size(); ++index) {
    if (paths[index].empty()) continue;
    const auto* blob = notice_blob(message, "_fav." + std::to_string(index));
    if (blob == nullptr) continue;
    out.files.push_back(media_out(paths[index], *blob));
  }
}

std::string record_path(std::int64_t msg_id, const RecordItem& item) {
  fs::path dir = fs::path("record") / "record2" / ("sub" + std::to_string(msg_id / 50000)) / std::to_string(msg_id);
  std::string filename = item.data_id;
  if ((item.datatype == 8 || item.datatype == 10130) && !item.title.empty()) {
    dir /= std::to_string(java_hash(item.data_id, "dataId") & 255u);
    filename = item.title;
  } else if (!java_blank(item.format)) {
    filename += "." + item.format;
  }
  return slash_path(dir / utf8_path(file_leaf(filename)));
}

const MediaBlob* record_blob(const std::vector<const MediaBlob*>& blobs, const std::string& suffix) {
  for (const auto* blob : blobs) {
    if (blob->media_id.empty()) return blob;
  }
  for (const auto* blob : blobs) {
    if (boost::algorithm::ends_with(blob->media_id, suffix)) return blob;
  }
  return nullptr;
}

void place_record(PhoneRow& out, const BackupMessage& message, const pugi::xml_node& app, std::int64_t msg_id) {
  require(msg_id > 0, "message id out of range");
  const auto items = parse_record_items(element_text(app.child("recorditem")));
  std::vector<const MediaBlob*> blobs;
  for (const auto& blob : message.media) {
    if (blob.media_type == 7 && media_present(blob)) blobs.push_back(&blob);
  }
  for (std::size_t index = 0; index < items.size(); ++index) {
    const auto* blob = record_blob(blobs, "." + std::to_string(index));
    if (blob == nullptr) continue;
    out.files.push_back(media_out(record_path(msg_id, items[index]), *blob));
  }
}

void place_app_thumb(PhoneRow& out, const BackupMessage& message, NameClock& clock) {
  const auto* thumb = media_of(message, 6);
  if (thumb == nullptr || !media_present(*thumb)) return;
  if (!thumb->media_id.empty() && media_nbytes(*thumb) > 1048576) return;
  const auto view = media_view(*thumb, kViewMax);
  if (view.data == nullptr || view.size == 0 || !jpeg_bounds_ok(view.data, view.size)) return;
  const auto digest = image_leaf(clock);
  out.img_path = "THUMBNAIL_DIRPATH://th_" + digest;
  out.files.push_back(media_out(slash_path(thumb_file(digest)), *thumb));
}

std::optional<PhoneRow> place_app(PhoneRow out, const BackupMessage& message, NameClock& clock, std::int64_t msg_id,
                                  const std::function<bool(const std::string&)>& exists) {
  if (message.content.empty()) return std::nullopt;
  auto xml = message.content;
  if (out.is_send == 0 && is_group_name(message.from)) xml = app_body_xml(message.content);
  pugi::xml_document document;
  if (!load_xml(xml, document)) return std::nullopt;
  const auto app = document.child("msg").child("appmsg");
  if (!app) return std::nullopt;
  const auto fields = read_app(app);
  out.kind = PhoneRowKind::File;
  if (fields.type == 2000 || fields.type == 2011) {
    out.type = 419430449;
    return out;
  }
  if (fields.type == 2001) {
    out.type = 436207665;
    return out;
  }
  if (fields.type == 115) {
    out.type = -2130706383;
    return out;
  }
  if (fields.type == 19 || fields.type == 24) {
    out.type = stored_app_type(fields);
    place_record(out, message, app, msg_id);
    return out;
  }
  if (fields.type == 87) {
    out.type = stored_app_type(fields);
    out.lvbuffer = make_lvbuffer(message.msgsource, 0, 0);
    place_announcement(out, message, element_text(app.child("announcement")));
    out.reserved = out.content;
    return out;
  }
  place_app_thumb(out, message, clock);
  out.type = stored_app_type(fields);
  const MediaBlob* body = nullptr;
  if (const auto* full = media_of(message, 8); full != nullptr && media_present(*full)) body = full;
  else if (const auto* part = media_of(message, 7); part != nullptr && media_present(*part)) body = part;
  if (body == nullptr) {
    if (is_file_app_type(fields.type)) out.missing_media = true;
    return out;
  }
  const auto attach = app.child("appattach");
  std::string title = strip_dotdot(element_text(app.child("title")));
  if (fields.type == 130 || fields.type == 131) {
    const auto filename = element_text(attach.child("filename"));
    if (!filename.empty()) title = filename;
  }
  const auto extension = strip_dotdot(element_text(attach.child("fileext")));
  const auto now = wall_sec();
  const auto declared = attach.child("totallen").text().as_llong(0);
  const auto actual = static_cast<std::int64_t>(media_nbytes(*body));
  auto status = 101;
  if (declared != 0 && actual != 0) {
    if (actual >= declared) status = 199;
    else status = out.is_send != 0 ? 105 : 102;
  }
  AppRow row;
  if (fields.appid_present) row.app_id = fields.appid;
  row.sdk_ver = app.attribute("sdkver").as_int(0);
  if (attach.child("tpurl") && !element_text(attach.child("tpurl")).empty()) {
    row.media_svr_id = element_text(attach.child("tpurl"));
  } else if (attach.child("attachid")) {
    row.media_svr_id = element_text(attach.child("attachid"));
  }
  row.total_len = actual;
  row.offset = actual;
  row.status = status;
  row.create_time = now;
  row.last_modify = now;
  const auto relative = attachment_path(title, extension, clock, exists);
  row.file_full_path = "wcf://" + relative;
  row.talker = out.talker;
  out.files.push_back(media_out(relative, *body));
  out.app = std::move(row);
  return out;
}

std::string voip_wording(const std::string& content) {
  if (content == "voip_content_voice" || content == "voip_content_video") return {};
  if (content.find('<') == std::string::npos) return content;
  pugi::xml_document document;
  const auto flags = pugi::parse_default | pugi::parse_ws_pcdata | pugi::parse_comments;
  if (!document.load_string(content.c_str(), flags)) {
    const auto wrapped = "<w>" + content + "</w>";
    if (!document.load_string(wrapped.c_str(), flags)) return {};
  }
  if (const auto bubble = first_named(document, "VoIPBubbleMsg")) {
    const auto msg = joined_text(bubble.child("msg"));
    if (!msg.empty()) return msg;
  }
  const auto invite = first_named(document, "voipinvitemsg");
  const auto local = first_named(document, "voiplocalinfo");
  if (invite && local) return joined_text(local.child("diaplay_content"));
  return {};
}

}  // namespace

std::optional<PhoneRow> build_phone_row(const BackupMessage& message, const std::string& self,
                                        const std::string& talker, std::int64_t create_ms, std::int64_t local_id,
                                        NameClock& clock, const std::function<bool(const std::string&)>& exists) {
  const auto tables = phone_tables(talker);
  PhoneRow out;
  out.table = tables.table;
  out.has_seq_and_flag = tables.has_seq_and_flag;
  out.bottle = tables.bottle;
  out.image_table = tables.image_table;
  out.video_table = tables.video_table;
  out.talker = talker;
  out.is_send = message.from == self ? 1 : 0;
  out.status = out.is_send != 0 ? message.status : 4;
  out.content = message.content;
  out.type = message.type;
  out.unread_add = out.is_send == 0 && message.status == 3 ? 1 : 0;
  out.conversation_eligible = !(message.type == 10000 && out.is_send != 2);
  switch (message.type) {
    case 3:
      return place_image(std::move(out), message, clock);
    case 34:
      place_voice(out, message, clock);
      return out;
    case 43:
    case 44:
    case 62:
      place_video(out, message, create_ms, clock);
      return out;
    case 47:
      return place_emoji(std::move(out), message, exists);
    case 49:
      return place_app(std::move(out), message, clock, local_id, exists);
    case 50: {
      out.status = 6;
      const auto wording = voip_wording(out.content);
      if (!wording.empty()) out.lvbuffer = make_lvbuffer(wording, 0, 0);
      return out;
    }
    default:
      return out;
  }
}
